package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/hervehildenbrand/gtrace/internal/enrich"
	"github.com/hervehildenbrand/gtrace/internal/export"
	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/hervehildenbrand/gtrace/internal/monitor"
	"github.com/hervehildenbrand/gtrace/internal/trace"
	"github.com/hervehildenbrand/gtrace/internal/update"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"github.com/spf13/cobra"
)

// Config holds the parsed CLI configuration.
type Config struct {
	Target   string
	Targets  []string // Multiple targets for split-pane MTR
	From     string
	Protocol string
	Port     int
	MaxHops  int
	Packets  int
	Timeout  string
	Interval string // MTR mode: interval between trace cycles
	Cycles   int    // MTR mode: number of cycles (0 = infinite)
	Compare  bool
	NoLocal  bool
	View     string
	Monitor  bool
	AlertLatency string
	AlertLoss    string
	Simple   bool
	NoColor  bool
	Graph    bool // Render path graph after trace
	Output   string
	Format   string
	APIKey   string
	Offline  bool
	Verbose  bool
	DryRun   bool
	DownloadDB bool
	DBStatus   bool
	IPv4Only    bool // Force IPv4 only
	IPv6Only    bool // Force IPv6 only
	DetectNAT   bool // Enable NAT detection via TTL analysis
	ECMPFlows   int  // ECMP flow variations per hop (0=disabled)
	DiscoverMTU bool // Enable Path MTU Discovery
	ProbeSize   int  // Probe packet size in bytes
	Decode      bool // Extract transport header info from ICMP errors

	updateResult <-chan *update.CheckResult
}

var validProtocols = map[string]bool{
	"icmp": true,
	"udp":  true,
	"tcp":  true,
}

// getAddressFamily returns the AddressFamily based on config flags.
func getAddressFamily(cfg *Config) trace.AddressFamily {
	if cfg.IPv4Only {
		return trace.AddressFamilyIPv4
	}
	if cfg.IPv6Only {
		return trace.AddressFamilyIPv6
	}
	return trace.AddressFamilyAuto
}

// getIPVersion returns the IP version for GlobalPing API (4, 6, or 0 for auto).
func getIPVersion(cfg *Config) int {
	if cfg.IPv4Only {
		return 4
	}
	if cfg.IPv6Only {
		return 6
	}
	return 0 // Auto - let GlobalPing decide
}

// newEnricher creates an enricher based on configuration.
// Returns an offline enricher (local IX lookup only, no network calls) when offline is true.
func newEnricher(offline bool) enrich.EnricherInterface {
	if offline {
		return enrich.NewOfflineEnricher()
	}
	return enrich.NewEnricher()
}

// NewRootCmd creates and returns the root cobra command.
func NewRootCmd(version string) *cobra.Command {
	var cfg Config

	cmd := &cobra.Command{
		Use:           "gtrace <target> [targets...]",
		Short:         "Advanced network path analysis tool",
		SilenceErrors: true,
		SilenceUsage:  true,
		Long: `gtrace combines local traceroute with GlobalPing's distributed probe network,
featuring advanced diagnostics (MPLS, ECMP, MTU, NAT detection),
rich hop enrichment (ASN, geo, hostnames), and inline live MTR.`,
		Example: `  gtrace 8.8.8.8                                 # Live inline MTR
  gtrace 8.8.8.8 1.1.1.1                         # Split-pane live MTR
  gtrace 8.8.8.8 --simple                        # Single-shot trace
  gtrace 8.8.8.8 --graph --from "Paris;Tokyo"    # Multi-probe path graph
  gtrace 8.8.8.8 --compare --from Paris          # Compare local vs remote
  gtrace mtu 8.8.8.8                             # Per-hop path MTU discovery`,
		Args: cobra.RangeArgs(0, 5),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			// Skip validation for special commands
			if cfg.DBStatus || cfg.DownloadDB {
				return nil
			}

			// Bare invocation (no target and no flags) prints help cleanly without privileges or update check
			if len(args) == 0 && cmd.Flags().NFlag() == 0 {
				return nil
			}

			// Require at least one target for normal operation
			if len(args) == 0 {
				return fmt.Errorf("requires a target argument")
			}

			// Validate max targets
			if len(args) > 5 {
				return fmt.Errorf("too many targets: %d (maximum 5)", len(args))
			}

			// Validate protocol
			if !validProtocols[cfg.Protocol] {
				return fmt.Errorf("invalid protocol %q: must be icmp, udp, or tcp", cfg.Protocol)
			}
			if !cmd.Flags().Changed("port") {
				cfg.Port = trace.DefaultPort(trace.Protocol(cfg.Protocol))
			}

			// --compare requires --from
			if cfg.Compare && cfg.From == "" {
				return fmt.Errorf("--compare requires --from to specify remote location")
			}

			// --monitor only supports single local target
			if cfg.Monitor {
				switch {
				case cfg.From != "":
					return fmt.Errorf("--monitor cannot be combined with --from")
				case cfg.Compare:
					return fmt.Errorf("--monitor cannot be combined with --compare")
				case cfg.NoLocal:
					return fmt.Errorf("--monitor cannot be combined with --no-local")
				}
			}

			// Multiple targets are only supported in local MTR split-pane mode
			if len(args) > 1 {
				switch {
				case cfg.From != "":
					return fmt.Errorf("multiple targets cannot be combined with --from")
				case cfg.Simple:
					return fmt.Errorf("multiple targets cannot be combined with --simple")
				case cfg.Monitor:
					return fmt.Errorf("multiple targets cannot be combined with --monitor")
				case cfg.Output != "":
					return fmt.Errorf("multiple targets cannot be combined with -o/--output")
				}
			}

			// Validate --from location syntax and count
			var locations []globalping.Location
			if cfg.From != "" {
				if cmd.Flags().Changed("max-hops") {
					return fmt.Errorf("--max-hops is not supported with --from")
				}
				var err error
				locations, err = globalping.ParseLocationStrings(cfg.From)
				if err != nil {
					return fmt.Errorf("invalid --from: %w", err)
				}
				if len(locations) > globalping.MaxLocations {
					return fmt.Errorf("too many --from locations: %d (maximum %d)", len(locations), globalping.MaxLocations)
				}
			}

			// --no-local requires --from with >= 2 locations and implies --compare
			if cfg.NoLocal {
				if cfg.From == "" {
					return fmt.Errorf("--no-local requires --from to specify remote locations")
				}
				if len(locations) < 2 {
					return fmt.Errorf("--no-local requires --from with at least 2 locations")
				}
				cfg.Compare = true
			}

			// -4 and -6 are mutually exclusive
			if cfg.IPv4Only && cfg.IPv6Only {
				return fmt.Errorf("-4/--ipv4 and -6/--ipv6 are mutually exclusive")
			}

			if cfg.From != "" {
				measType := globalping.MeasurementTypeMTR
				if cfg.Simple && !cfg.Compare && !cfg.Graph {
					measType = globalping.MeasurementTypeTraceroute
				}
				if _, err := remoteMeasurementOptions(cmd, cfg, args[0], measType); err != nil {
					return err
				}
			}

			// --graph renders one-shot traces only
			if cfg.Graph && cfg.Monitor {
				return fmt.Errorf("--graph cannot be combined with --monitor")
			}
			if cfg.Graph && len(args) > 1 {
				return fmt.Errorf("--graph supports a single target (got %d)", len(args))
			}

			// Validate --cycles bounds and mode combinations
			if cfg.Cycles < 0 {
				return fmt.Errorf("--cycles must be >= 0 (got %d)", cfg.Cycles)
			}
			if cfg.Cycles > 0 {
				switch {
				case cfg.Simple:
					return fmt.Errorf("--cycles cannot be combined with --simple")
				case cfg.Monitor:
					return fmt.Errorf("--cycles cannot be combined with --monitor")
				case cfg.Graph:
					return fmt.Errorf("--cycles cannot be combined with --graph")
				case cfg.Compare:
					return fmt.Errorf("--cycles cannot be combined with --compare")
				case cfg.From != "":
					return fmt.Errorf("--cycles cannot be combined with --from")
				case cfg.Output != "":
					return fmt.Errorf("--cycles cannot be combined with -o/--output")
				}
			}

			// Validate diagnostic flags
			if cfg.ECMPFlows < 0 {
				return fmt.Errorf("--ecmp-flows must be >= 0")
			}
			if cfg.ProbeSize < 1 {
				return fmt.Errorf("--probe-size must be >= 1")
			}

			// Validate explicit export format before privilege checks or tracing
			if cfg.Format != "" {
				if err := export.ValidateFormat(export.Format(cfg.Format)); err != nil {
					return err
				}
			}

			// Validate interval upfront (including --dry-run)
			if _, err := parseInterval(cfg.Interval); err != nil {
				return err
			}

			// Validate trace config bounds and combinations (including --dry-run)
			if err := validateTraceConfig(&cfg); err != nil {
				return err
			}

			// Check privileges early for local traces
			// Skip for: --from only (GlobalPing API), --dry-run, --compare (checked at runtime)
			needsLocalTrace := (cfg.From == "" || cfg.Compare) && !cfg.NoLocal
			if needsLocalTrace && !cfg.DryRun {
				if err := trace.CheckPrivileges(); err != nil {
					return err
				}
			}

			if cfg.NoColor {
				display.DisableColors()
			}

			// Start non-blocking update check
			if os.Getenv("GTRACE_NO_UPDATE_CHECK") != "1" {
				cfg.updateResult = startUpdateCheck(version)
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			// Handle --db-status
			if cfg.DBStatus {
				fmt.Fprint(cmd.OutOrStdout(), enrich.PrintDBStatus())
				return nil
			}

			// Handle --download-db
			if cfg.DownloadDB {
				fmt.Fprintln(cmd.OutOrStdout(), "Database Download")
				fmt.Fprintln(cmd.OutOrStdout(), "")
				fmt.Fprintln(cmd.OutOrStdout(), "MaxMind GeoLite2 databases require a free license key.")
				fmt.Fprintln(cmd.OutOrStdout(), "")
				fmt.Fprintln(cmd.OutOrStdout(), "To set up GeoIP databases:")
				fmt.Fprintln(cmd.OutOrStdout(), "  1. Register at https://www.maxmind.com/en/geolite2/signup")
				fmt.Fprintln(cmd.OutOrStdout(), "  2. Download GeoLite2-City.mmdb from your account")
				fmt.Fprintln(cmd.OutOrStdout(), "  3. Place it at: "+enrich.DefaultGeoDBPath())
				fmt.Fprintln(cmd.OutOrStdout(), "")
				fmt.Fprintln(cmd.OutOrStdout(), "Current status:")
				fmt.Fprint(cmd.OutOrStdout(), enrich.PrintDBStatus())
				return nil
			}

			if len(args) == 0 {
				return cmd.Help()
			}

			cfg.Target = args[0]
			cfg.Targets = args

			if cfg.DryRun {
				// Just validate args and return
				return nil
			}

			err := runTrace(cmd, &cfg)
			printUpdateNotification(cmd.ErrOrStderr(), cfg.updateResult)
			return err
		},
	}

	// Source location flags
	cmd.Flags().StringVar(&cfg.From, "from", "", "Run from GlobalPing location(s), max 5. Simple: Paris;Tokyo;DE. Structured: city:Tokyo,asn:2497. Use 'gtrace probes' to discover locations")
	cmd.Flags().BoolVar(&cfg.Compare, "compare", false, "Compare local + remote traces")
	cmd.Flags().BoolVar(&cfg.NoLocal, "no-local", false, "Skip local trace, compare remote locations only")
	cmd.Flags().StringVar(&cfg.View, "view", "side", "Display mode: side|tabs|unified")
	_ = cmd.Flags().MarkDeprecated("view", "has no effect; compare mode uses a unified table (<=3 sources) or stacked boxes (>3 sources)")

	// Protocol flags
	cmd.Flags().StringVar(&cfg.Protocol, "protocol", "icmp", "Protocol: icmp|udp|tcp")
	cmd.Flags().IntVar(&cfg.Port, "port", 33434, "Port for TCP/UDP (80 for TCP, 33434 for UDP)")
	cmd.Flags().IntVar(&cfg.MaxHops, "max-hops", 30, "Maximum hops")
	cmd.Flags().IntVar(&cfg.Packets, "packets", 3, "Packets per hop")
	cmd.Flags().StringVar(&cfg.Timeout, "timeout", "500ms", "Per-hop timeout (MTR default: 500ms)")

	// MTR mode flags
	cmd.Flags().StringVar(&cfg.Interval, "interval", "1s", "Interval between cycles (MTR default 1s, monitor default 10s)")
	cmd.Flags().IntVar(&cfg.Cycles, "cycles", 0, "Number of cycles (0 = infinite, MTR mode)")

	// Monitoring flags
	cmd.Flags().BoolVar(&cfg.Monitor, "monitor", false, "Continuous monitoring mode")
	cmd.Flags().StringVar(&cfg.AlertLatency, "alert-latency", "", "Alert on latency threshold (e.g., 100ms)")
	cmd.Flags().StringVar(&cfg.AlertLoss, "alert-loss", "", "Alert on packet loss threshold (e.g., 5%)")

	// Display flags
	cmd.Flags().BoolVar(&cfg.Simple, "simple", false, "Single-shot trace output (non-interactive)")
	cmd.Flags().BoolVar(&cfg.NoColor, "no-color", false, "Disable ANSI colors")
	cmd.Flags().BoolVar(&cfg.Graph, "graph", false, "Render path graph after a single-shot trace")

	// Export flags
	cmd.Flags().StringVarP(&cfg.Output, "output", "o", "", "Export to file (json/csv/txt)")
	cmd.Flags().StringVar(&cfg.Format, "format", "", "Explicit export format")

	// Other flags
	cmd.Flags().StringVar(&cfg.APIKey, "api-key", "", "GlobalPing API key")
	cmd.Flags().BoolVar(&cfg.Offline, "offline", false, "Disable network enrichment lookups (keeps local IX lookup)")
	cmd.Flags().BoolVarP(&cfg.Verbose, "verbose", "v", false, "Verbose output")
	_ = cmd.Flags().MarkDeprecated("verbose", "has no effect")
	cmd.Flags().BoolVar(&cfg.DryRun, "dry-run", false, "Validate args without running trace")

	// Database management flags
	cmd.Flags().BoolVar(&cfg.DownloadDB, "download-db", false, "Show instructions to download GeoIP databases")
	_ = cmd.Flags().MarkDeprecated("download-db", "local MaxMind GeoIP lookup is not implemented; online enrichment is used by default")
	cmd.Flags().BoolVar(&cfg.DBStatus, "db-status", false, "Show GeoIP database status")
	_ = cmd.Flags().MarkDeprecated("db-status", "local MaxMind GeoIP lookup is not implemented; --offline keeps local IX lookup only")

	// IP version flags
	cmd.Flags().BoolVarP(&cfg.IPv4Only, "ipv4", "4", false, "Use IPv4 only")
	cmd.Flags().BoolVarP(&cfg.IPv6Only, "ipv6", "6", false, "Use IPv6 only")

	// Advanced diagnostics flags
	cmd.Flags().BoolVar(&cfg.DetectNAT, "detect-nat", false, "Enable NAT detection via TTL analysis")
	cmd.Flags().IntVar(&cfg.ECMPFlows, "ecmp-flows", 0, "ECMP flow variations per hop (0=disabled, 8=recommended)")
	cmd.Flags().BoolVar(&cfg.DiscoverMTU, "mtu", false, "Discover per-hop path MTU (icmp/udp only)")
	cmd.Flags().BoolVar(&cfg.DiscoverMTU, "discover-mtu", false, "Enable Path MTU Discovery")
	_ = cmd.Flags().MarkDeprecated("discover-mtu", "use --mtu instead")
	cmd.Flags().IntVar(&cfg.ProbeSize, "probe-size", 64, "Probe packet size in bytes")
	cmd.Flags().BoolVarP(&cfg.Decode, "decode", "D", false, "Decode transport headers from ICMP error bodies")

	cmd.SetHelpFunc(renderCommandHelp)

	return cmd
}

func validateTraceConfig(cfg *Config) error {
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil {
		return fmt.Errorf("invalid timeout: %w", err)
	}
	traceCfg := &trace.Config{
		Protocol:      trace.Protocol(cfg.Protocol),
		MaxHops:       cfg.MaxHops,
		PacketsPerHop: cfg.Packets,
		Timeout:       timeout,
		Port:          cfg.Port,
		DetectNAT:     cfg.DetectNAT,
		ECMPFlows:     cfg.ECMPFlows,
		DiscoverMTU:   cfg.DiscoverMTU,
		ProbeSize:     cfg.ProbeSize,
		Decode:        cfg.Decode,
	}
	return traceCfg.Validate()
}

// newGlobalPingClient creates a GlobalPing client with retry notification.
var newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
	client := globalping.NewClient(apiKey)
	client.SetRetryCallback(func(attempt int, delay time.Duration) {
		fmt.Fprintf(w, "Rate limited by GlobalPing API. Retrying in %v (attempt %d/3)...\n", delay, attempt)
	})
	return client
}

func remoteMeasurementOptions(cmd *cobra.Command, cfg Config, target string, measType globalping.MeasurementType) (globalping.MeasurementOptions, error) {
	port := 0
	if cmd.Flags().Changed("port") {
		port = cfg.Port
	}
	packets := 0
	if cmd.Flags().Changed("packets") {
		packets = cfg.Packets
	}
	return globalping.BuildOptions(measType, target, cfg.Protocol, port, packets, getIPVersion(&cfg))
}

// runTrace executes the traceroute based on configuration.
func runTrace(cmd *cobra.Command, cfg *Config) error {
	// Set up context with cancellation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	// Use monitoring mode if --monitor is set
	if cfg.Monitor {
		err := runMonitor(ctx, cmd, cfg)
		if err != nil && ctx.Err() != nil {
			fmt.Fprintln(cmd.OutOrStdout(), "\nMonitoring stopped")
			return nil
		}
		return err
	}

	// Compare mode: run local and remote traces concurrently
	if cfg.Compare && cfg.From != "" {
		return runCompareMode(ctx, cmd, cfg)
	}

	// Graph mode: one-shot trace(s) rendered as a path DAG
	if cfg.Graph {
		return runGraphMode(ctx, cmd, cfg)
	}

	var results []*hop.TraceResult
	var err error

	// Use GlobalPing if --from is specified
	if cfg.From != "" {
		results, err = runGlobalPingTrace(ctx, cmd, cfg)
	} else {
		var result *hop.TraceResult
		result, err = runLocalTrace(ctx, cmd, cfg)
		if result != nil {
			results = []*hop.TraceResult{result}
		}
	}

	if err != nil {
		if ctx.Err() != nil {
			fmt.Fprintln(cmd.OutOrStdout(), "\nTrace interrupted")
			return nil
		}
		return err
	}

	// Export if output file specified
	if cfg.Output != "" {
		format := export.Format(cfg.Format)
		if err := export.ExportToFile(cfg.Output, format, results...); err != nil {
			return fmt.Errorf("failed to export: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Results exported to %s\n", cfg.Output)
	}

	return nil
}

// runLocalTrace runs a local traceroute.
func runLocalTrace(ctx context.Context, cmd *cobra.Command, cfg *Config) (*hop.TraceResult, error) {
	// Parse timeout
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("invalid timeout: %w", err)
	}

	// Resolve target
	targetIP, err := trace.ResolveTarget(cfg.Target, getAddressFamily(cfg))
	if err != nil {
		return nil, fmt.Errorf("failed to resolve target: %w", err)
	}

	// Create enricher (unless offline mode)
	enricher := newEnricher(cfg.Offline)

	// Use single-shot mode for --simple or when exporting
	if cfg.Simple || cfg.Output != "" {
		// Create trace config for single-shot mode
		traceCfg := &trace.Config{
			Protocol:      trace.Protocol(cfg.Protocol),
			MaxHops:       cfg.MaxHops,
			PacketsPerHop: cfg.Packets,
			Timeout:       timeout,
			Port:          cfg.Port,
			DetectNAT:     cfg.DetectNAT,
			ECMPFlows:     cfg.ECMPFlows,
			DiscoverMTU:   cfg.DiscoverMTU,
			ProbeSize:     cfg.ProbeSize,
			Decode:        cfg.Decode,
		}

		// Create tracer
		tracer, err := trace.NewLocalTracer(traceCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create tracer: %w", err)
		}

		return runLocalTraceSimple(ctx, cmd, cfg, tracer, enricher, targetIP)
	}

	// Multi-target split-pane MTR
	if len(cfg.Targets) > 1 {
		return runLocalTraceMultiMTR(ctx, cmd, cfg, enricher, timeout)
	}

	// MTR mode is the default for TUI
	return runLocalTraceMTR(ctx, cmd, cfg, enricher, targetIP, timeout)
}

// newEnrichLookup wraps an enricher in a callback suitable for display.EnrichmentPool.
func newEnrichLookup(enricher enrich.EnricherInterface) func(context.Context, net.IP) hop.Enrichment {
	if enricher == nil {
		return nil
	}
	return func(ctx context.Context, ip net.IP) hop.Enrichment {
		e, err := enricher.EnrichIP(ctx, ip)
		if err != nil || e == nil {
			return hop.Enrichment{}
		}
		return *e
	}
}

func probeResultToMsg(pr trace.ProbeResult) display.ProbeResultMsg {
	return display.ProbeResultMsg{
		TTL:           pr.TTL,
		IP:            pr.IP,
		RTT:           pr.RTT,
		Timeout:       pr.Timeout,
		MPLS:          pr.MPLS,
		ICMPType:      pr.ICMPType,
		ICMPCode:      pr.ICMPCode,
		OriginalTTL:   pr.OriginalTTL,
		FlowID:        pr.FlowID,
		TransportInfo: pr.TransportInfo,
		MTU:           pr.MTU,
		MTUBlackhole:  pr.MTUBlackhole,
		NAT:           pr.NAT,
	}
}

// runLocalTraceMTR runs a continuous MTR-style trace with the TUI.
func runLocalTraceMTR(ctx context.Context, cmd *cobra.Command, cfg *Config, enricher enrich.EnricherInterface, targetIP net.IP, timeout time.Duration) (*hop.TraceResult, error) {
	// Parse interval
	interval, err := time.ParseDuration(cfg.Interval)
	if err != nil {
		return nil, fmt.Errorf("invalid interval: %w", err)
	}

	// Create trace config for MTR mode (1 packet per hop for faster cycles)
	traceCfg := &trace.Config{
		Protocol:      trace.Protocol(cfg.Protocol),
		MaxHops:       cfg.MaxHops,
		PacketsPerHop: 1, // MTR-style: 1 probe per hop per cycle
		Timeout:       timeout,
		Port:          cfg.Port,
		DetectNAT:     cfg.DetectNAT,
		ECMPFlows:     cfg.ECMPFlows,
		DiscoverMTU:   cfg.DiscoverMTU,
		ProbeSize:     cfg.ProbeSize,
		Decode:        cfg.Decode,
	}

	// Create tracer
	tracer, err := trace.NewLocalTracer(traceCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create tracer: %w", err)
	}

	// Create continuous tracer
	ct := trace.NewContinuousTracer(traceCfg, tracer, interval)
	ct.Cycles = cfg.Cycles
	var paused atomic.Bool
	ct.Paused = &paused

	mtrCtx, cancel := context.WithCancel(ctx)
	events := make(chan display.Event, 128)
	tuiDone := make(chan struct{})
	tracerDone := make(chan struct{})

	// Bounded async enrichment pool (max 8 workers, one lookup per unique IP)
	enrichPool := display.NewEnrichmentPool(mtrCtx, events, 8, newEnrichLookup(enricher))

	// Run continuous tracer in background
	go func() {
		defer close(tracerDone)
		defer close(events)

		probeCallback := func(pr trace.ProbeResult) {
			msg := probeResultToMsg(pr)

			select {
			case events <- msg:
			case <-mtrCtx.Done():
				return
			}

			if !pr.Timeout && pr.IP != nil {
				enrichPool.Enqueue(pr.IP)
			}
		}

		cycleCallback := func(cycle int, reached bool) {
			select {
			case events <- display.CycleCompleteMsg{Cycle: cycle, Reached: reached}:
			case <-mtrCtx.Done():
			}
		}

		runErr := ct.Run(mtrCtx, targetIP, probeCallback, cycleCallback)
		if runErr != nil {
			cancel()
		}
		enrichPool.Wait()
		select {
		case events <- display.RunDoneMsg{TargetIndex: 0, Err: runErr}:
		case <-tuiDone:
		}
	}()

	mtrOpts := display.MTROptions{
		Protocol:    cfg.Protocol,
		Port:        cfg.Port,
		DiscoverMTU: cfg.DiscoverMTU,
		DetectNAT:   cfg.DetectNAT,
		ECMPFlows:   cfg.ECMPFlows,
		NoColor:     cfg.NoColor,
	}

	// Run MTR inline UI (blocks until user quits or tracer completes/errors)
	err = display.RunMTR(cmd.OutOrStdout(), os.Stdin, cfg.Target, targetIP.String(), mtrOpts, events, &paused)
	close(tuiDone)
	cancel()
	<-tracerDone

	if err != nil {
		return nil, err
	}

	// Return nil result for MTR mode (no single trace result)
	return nil, nil
}

// runLocalTraceMultiMTR runs split-pane MTR for multiple targets.
func runLocalTraceMultiMTR(ctx context.Context, cmd *cobra.Command, cfg *Config, enricher enrich.EnricherInterface, timeout time.Duration) (*hop.TraceResult, error) {
	interval, err := time.ParseDuration(cfg.Interval)
	if err != nil {
		return nil, fmt.Errorf("invalid interval: %w", err)
	}

	// Resolve all targets
	targets := make([]net.IP, len(cfg.Targets))
	targetNames := make([]string, len(cfg.Targets))
	targetIPStrs := make([]string, len(cfg.Targets))
	for i, t := range cfg.Targets {
		ip, err := trace.ResolveTarget(t, getAddressFamily(cfg))
		if err != nil {
			return nil, fmt.Errorf("failed to resolve target %q: %w", t, err)
		}
		targets[i] = ip
		targetNames[i] = t
		targetIPStrs[i] = ip.String()
	}

	// Create tracers
	traceCfg := &trace.Config{
		Protocol:      trace.Protocol(cfg.Protocol),
		MaxHops:       cfg.MaxHops,
		PacketsPerHop: 1,
		Timeout:       timeout,
		Port:          cfg.Port,
		DetectNAT:     cfg.DetectNAT,
		ECMPFlows:     cfg.ECMPFlows,
		DiscoverMTU:   cfg.DiscoverMTU,
		ProbeSize:     cfg.ProbeSize,
		Decode:        cfg.Decode,
	}

	tracers := make([]trace.Tracer, len(targets))
	for i := range targets {
		t, err := trace.NewLocalTracer(traceCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create tracer for %s: %w", cfg.Targets[i], err)
		}
		tracers[i] = t
	}

	// Single ordered event channel and shared pause flag
	mtrCtx, cancel := context.WithCancel(ctx)
	events := make(chan display.Event, 128)
	tuiDone := make(chan struct{})
	tracerDone := make(chan struct{})
	var paused atomic.Bool

	// Bounded async enrichment pool (max 8 workers, one lookup per unique IP)
	enrichPool := display.NewEnrichmentPool(mtrCtx, events, 8, newEnrichLookup(enricher))

	// Create multi-tracer
	mct := trace.NewMultiContinuousTracer(traceCfg, tracers, targets, interval)
	mct.Cycles = cfg.Cycles
	mct.Paused = &paused

	// Run in background
	go func() {
		defer close(tracerDone)
		defer close(events)

		probeCallback := func(targetIndex int, pr trace.ProbeResult) {
			msg := display.MultiProbeResultMsg{
				TargetIndex: targetIndex,
				Probe:       probeResultToMsg(pr),
			}

			select {
			case events <- msg:
			case <-mtrCtx.Done():
				return
			}

			if !pr.Timeout && pr.IP != nil {
				enrichPool.Enqueue(pr.IP)
			}
		}

		cycleCallback := func(targetIndex int, cycle int, reached bool) {
			select {
			case events <- display.MultiCycleCompleteMsg{
				TargetIndex: targetIndex,
				Cycle:       cycle,
				Reached:     reached,
			}:
			case <-mtrCtx.Done():
			}
		}

		var doneMu sync.Mutex
		var completed []int
		doneCallback := func(targetIndex int, err error) {
			if err == nil {
				doneMu.Lock()
				completed = append(completed, targetIndex)
				doneMu.Unlock()
				return
			}
			select {
			case events <- display.RunDoneMsg{TargetIndex: targetIndex, Err: err}:
			case <-tuiDone:
			}
		}

		mct.Run(mtrCtx, probeCallback, cycleCallback, doneCallback)
		if len(completed) < len(targets) {
			cancel()
		}
		enrichPool.Wait()
		for _, targetIndex := range completed {
			select {
			case events <- display.RunDoneMsg{TargetIndex: targetIndex, Err: nil}:
			case <-tuiDone:
			}
		}
	}()

	mtrOpts := display.MTROptions{
		Protocol:    cfg.Protocol,
		Port:        cfg.Port,
		DiscoverMTU: cfg.DiscoverMTU,
		DetectNAT:   cfg.DetectNAT,
		ECMPFlows:   cfg.ECMPFlows,
		NoColor:     cfg.NoColor,
	}

	// Run split-pane inline UI
	err = display.RunSplitMTR(cmd.OutOrStdout(), os.Stdin, targetNames, targetIPStrs, mtrOpts, events, &paused)
	close(tuiDone)
	cancel()
	<-tracerDone

	if err != nil {
		return nil, err
	}

	return nil, nil
}

// runLocalTraceSimple runs a trace with simple text output.
func runLocalTraceSimple(ctx context.Context, cmd *cobra.Command, cfg *Config, tracer trace.Tracer, enricher enrich.EnricherInterface, targetIP net.IP) (*hop.TraceResult, error) {
	renderer := display.NewStyledSimpleRenderer(cmd.OutOrStdout(), cfg.NoColor)
	renderer.ShowDecode = cfg.Decode

	var flags []string
	if cfg.DiscoverMTU {
		flags = append(flags, "MTU")
	}
	if cfg.DetectNAT {
		flags = append(flags, "NAT")
	}
	if cfg.ECMPFlows > 0 {
		flags = append(flags, fmt.Sprintf("ECMP:%d", cfg.ECMPFlows))
	}
	if cfg.Decode {
		flags = append(flags, "decode")
	}

	renderer.RenderHeader(cmd.OutOrStdout(), cfg.Target, targetIP.String(), cfg.Protocol, cfg.MaxHops, flags...)

	// Run trace with real-time output
	callback := func(h *hop.Hop) {
		if enricher != nil {
			enricher.EnrichHop(ctx, h)
		}
		fmt.Fprintln(cmd.OutOrStdout(), renderer.RenderHop(h))
	}

	result, err := tracer.Trace(ctx, targetIP, callback)
	if err != nil {
		return nil, fmt.Errorf("trace failed: %w", err)
	}
	result.Target = cfg.Target

	renderer.RenderSummary(cmd.OutOrStdout(), result)

	return result, nil
}

// runGlobalPingTrace runs a traceroute via GlobalPing API.
// Uses MTR when not in simple mode for richer statistics.
func runGlobalPingTrace(ctx context.Context, cmd *cobra.Command, cfg *Config) ([]*hop.TraceResult, error) {
	// Use MTR for richer output when not in simple mode
	if !cfg.Simple {
		return runGlobalPingMTR(ctx, cmd, cfg)
	}

	return runGlobalPingTraceroute(ctx, cmd, cfg)
}

// runGlobalPingTraceroute runs a simple traceroute via GlobalPing API.
func runGlobalPingTraceroute(ctx context.Context, cmd *cobra.Command, cfg *Config) ([]*hop.TraceResult, error) {
	// Create client with retry notification
	client := newGlobalPingClient(cmd.OutOrStdout(), cfg.APIKey)

	// Parse locations
	locations, err := globalping.ParseLocationStrings(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("invalid --from: %w", err)
	}

	opts, err := remoteMeasurementOptions(cmd, *cfg, cfg.Target, globalping.MeasurementTypeTraceroute)
	if err != nil {
		return nil, err
	}

	// Create measurement request
	req := &globalping.MeasurementRequest{
		Type:              globalping.MeasurementTypeTraceroute,
		Target:            cfg.Target,
		Locations:         locations,
		Options:           opts,
		InProgressUpdates: true,
	}

	fmt.Fprintf(cmd.OutOrStdout(), "traceroute to %s from %s via GlobalPing\n",
		cfg.Target, cfg.From)
	fmt.Fprintln(cmd.OutOrStdout(), "Creating measurement...")

	// Create measurement
	resp, err := client.CreateMeasurement(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create measurement: %w", err)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Measurement ID: %s (%d probes)\n", resp.ID, resp.ProbesCount)
	fmt.Fprintln(cmd.OutOrStdout(), "Waiting for results...")

	// Wait for completion
	measurement, err := client.WaitForMeasurement(ctx, resp.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get results: %w", err)
	}

	if len(measurement.Results) == 0 {
		return nil, fmt.Errorf("no probe results")
	}

	// Create renderer
	renderer := display.NewStyledSimpleRenderer(cmd.OutOrStdout(), cfg.NoColor)
	renderer.ShowDecode = cfg.Decode

	// Display results from each probe
	results := make([]*hop.TraceResult, 0, len(measurement.Results))
	for _, pr := range measurement.Results {
		result := pr.ToTraceResult(cfg.Target)
		result.Protocol = cfg.Protocol
		results = append(results, result)

		fmt.Fprintln(cmd.OutOrStdout())
		renderer.RenderHeader(cmd.OutOrStdout(), cfg.Target, result.TargetIP, cfg.Protocol, cfg.MaxHops, "GlobalPing · "+result.Source)
		for _, h := range result.Hops {
			fmt.Fprintln(cmd.OutOrStdout(), renderer.RenderHop(h))
		}
		renderer.RenderSummary(cmd.OutOrStdout(), result)
	}

	return results, nil
}

// runGlobalPingMTR runs an MTR measurement via GlobalPing API.
func runGlobalPingMTR(ctx context.Context, cmd *cobra.Command, cfg *Config) ([]*hop.TraceResult, error) {
	// Create client with retry notification
	client := newGlobalPingClient(cmd.OutOrStdout(), cfg.APIKey)

	// Parse locations
	locations, err := globalping.ParseLocationStrings(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("invalid --from: %w", err)
	}

	opts, err := remoteMeasurementOptions(cmd, *cfg, cfg.Target, globalping.MeasurementTypeMTR)
	if err != nil {
		return nil, err
	}

	// Create MTR measurement request
	req := &globalping.MeasurementRequest{
		Type:              globalping.MeasurementTypeMTR,
		Target:            cfg.Target,
		Locations:         locations,
		Options:           opts,
		InProgressUpdates: true,
	}

	fmt.Fprintf(cmd.OutOrStdout(), "MTR to %s from %s via GlobalPing\n",
		cfg.Target, cfg.From)
	fmt.Fprintln(cmd.OutOrStdout(), "Creating measurement...")

	// Create measurement
	resp, err := client.CreateMeasurement(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create measurement: %w", err)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Measurement ID: %s (%d probes)\n", resp.ID, resp.ProbesCount)
	fmt.Fprintln(cmd.OutOrStdout(), "Waiting for results (MTR takes longer)...")

	// Wait for MTR completion
	measurement, err := client.WaitForMTRMeasurement(ctx, resp.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get results: %w", err)
	}

	if len(measurement.Results) == 0 {
		return nil, fmt.Errorf("no probe results")
	}

	// Display MTR results from each probe using the unified remote MTR table
	renderer := display.NewRemoteMTRRenderer(cmd.OutOrStdout(), cfg.NoColor)
	results := make([]*hop.TraceResult, 0, len(measurement.Results))
	for _, pr := range measurement.Results {
		result := pr.ToTraceResult(cfg.Target)
		result.Protocol = cfg.Protocol
		results = append(results, result)

		fmt.Fprintln(cmd.OutOrStdout())
		renderer.RenderProbe(cfg.Target, &pr, result)
	}

	return results, nil
}

// fitMTRHostLabel formats host + optional ASN tag within colWidth terminal cells.
// shortcut: kept for existing TestDisplayMTRHop_* coverage outside the plan's Legacy Tests table; remove when migrating those tests to display.RemoteMTRRenderer.
func fitMTRHostLabel(host string, asn uint32, colWidth int) string {
	asnTag := ""
	if asn > 0 {
		asnTag = fmt.Sprintf(" [AS%d]", asn)
	}
	maxHost := colWidth - display.DisplayWidth(asnTag)
	if maxHost > 0 && display.DisplayWidth(host) > maxHost {
		host = display.FitText(host, maxHost)
	}
	return display.FitText(host+asnTag, colWidth)
}

// displayMTRHop displays a single MTR hop with statistics.
func displayMTRHop(w io.Writer, ttl int, mh *globalping.MTRHop) {
	// Handle direct format (actual GlobalPing API response)
	if mh.ResolvedAddress != "" {
		host := mh.ResolvedAddress
		if mh.ResolvedHostname != "" && mh.ResolvedHostname != mh.ResolvedAddress {
			host = mh.ResolvedHostname
		}

		var asn uint32
		if len(mh.ASN) > 0 {
			asn = mh.ASN[0]
		}
		hostLabel := fitMTRHostLabel(host, asn, 30)

		fmt.Fprintf(w, "%3d  %s  %5.1f%%  %5d  %5d  %7.1fms  %7.1fms  %7.1fms\n",
			ttl, hostLabel,
			mh.Stats.Loss,
			mh.Stats.Total,
			mh.Stats.Rcv,
			mh.Stats.Min,
			mh.Stats.Avg,
			mh.Stats.Max)
		return
	}

	// Handle legacy format with resolvers array
	if len(mh.Resolvers) == 0 {
		fmt.Fprintf(w, "%3d  %-30s  %6s  %5s  %5s  %8s  %8s  %8s\n",
			ttl, "???", "-", "-", "-", "-", "-", "-")
		return
	}

	for _, r := range mh.Resolvers {
		host := r.Address
		if r.Hostname != "" && r.Hostname != r.Address {
			host = r.Hostname
		}
		hostLabel := fitMTRHostLabel(host, r.ASN, 30)

		fmt.Fprintf(w, "%3d  %s  %5.1f%%  %5d  %5d  %7.1fms  %7.1fms  %7.1fms\n",
			ttl, hostLabel,
			r.Stats.Loss,
			r.Stats.Total,
			r.Stats.Rcv,
			r.Stats.Min,
			r.Stats.Avg,
			r.Stats.Max)
	}
}

// runLocalCompareTrace allows tests to substitute the local trace in compare mode.
var runLocalCompareTrace = runLocalTraceForCompare

// runCompareMode runs local and remote traces concurrently and displays side-by-side.
func runCompareMode(ctx context.Context, cmd *cobra.Command, cfg *Config) error {
	if cfg.NoLocal {
		fmt.Fprintf(cmd.OutOrStdout(), "Comparing remote traces to %s from %s\n", cfg.Target, cfg.From)
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Comparing traces to %s (local vs %s)\n", cfg.Target, cfg.From)
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Running traces concurrently...")

	var localResult *hop.TraceResult
	var remoteResults []*hop.TraceResult
	var localErr, remoteErr error
	var wg sync.WaitGroup

	if cfg.NoLocal {
		// Only run remote traces
		wg.Add(1)
		go func() {
			defer wg.Done()
			remoteResults, remoteErr = runGlobalPingTraceForCompare(ctx, cmd, cfg)
		}()
	} else {
		// Run both local and remote traces concurrently
		wg.Add(2)
		go func() {
			defer wg.Done()
			localCfg := *cfg
			localCfg.Simple = true
			localCfg.From = ""
			localResult, localErr = runLocalCompareTrace(ctx, &localCfg)
		}()
		go func() {
			defer wg.Done()
			remoteResults, remoteErr = runGlobalPingTraceForCompare(ctx, cmd, cfg)
		}()
	}

	wg.Wait()

	// Check for errors
	if !cfg.NoLocal && localErr != nil && remoteErr != nil {
		return fmt.Errorf("both traces failed: local=%v, remote=%v", localErr, remoteErr)
	}
	if cfg.NoLocal && remoteErr != nil {
		return fmt.Errorf("remote traces failed: %v", remoteErr)
	}

	// Build flat list of all sources
	var sources []*hop.TraceResult

	if !cfg.NoLocal {
		if localResult == nil {
			fmt.Fprintf(cmd.OutOrStdout(), "\nLocal trace failed: %v\n", localErr)
			localResult = hop.NewTraceResult(cfg.Target, "")
			localResult.Protocol = cfg.Protocol
		}
		localResult.Source = "Local"
		sources = append(sources, localResult)
	}

	if len(remoteResults) == 0 && !cfg.NoLocal {
		fmt.Fprintf(cmd.OutOrStdout(), "\nRemote trace failed: %v\n", remoteErr)
		placeholder := hop.NewTraceResult(cfg.Target, "")
		placeholder.Protocol = cfg.Protocol
		placeholder.Source = cfg.From
		sources = append(sources, placeholder)
	} else {
		sources = append(sources, remoteResults...)
	}

	if len(sources) == 0 {
		return fmt.Errorf("no trace results available")
	}

	fmt.Fprintln(cmd.OutOrStdout())

	noColor := !display.ShouldColor(cmd.OutOrStdout(), cfg.NoColor)
	var renderErr error
	if cfg.Graph {
		renderErr = display.NewGraphRenderer(cmd.OutOrStdout(), noColor).Render(sources)
	} else {
		renderer := display.NewCompareRenderer(cmd.OutOrStdout(), noColor)
		renderErr = renderer.RenderAll(sources)
	}
	if renderErr != nil {
		return renderErr
	}

	if cfg.Output != "" {
		format := export.Format(cfg.Format)
		if err := export.ExportToFile(cfg.Output, format, sources...); err != nil {
			return fmt.Errorf("failed to export: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "\nResults exported to %s\n", cfg.Output)
	}
	return nil
}

// runGraphMode runs one-shot trace(s) and renders the path graph.
func runGraphMode(ctx context.Context, cmd *cobra.Command, cfg *Config) error {
	var sources []*hop.TraceResult

	if cfg.From != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "Tracing to %s from %s via GlobalPing...\n", cfg.Target, cfg.From)
		results, err := runGlobalPingTraceForCompare(ctx, cmd, cfg)
		if err != nil {
			if ctx.Err() != nil {
				fmt.Fprintln(cmd.OutOrStdout(), "\nTrace interrupted")
				return nil
			}
			return err
		}
		sources = results
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Tracing to %s...\n", cfg.Target)
		result, err := runLocalTraceForCompare(ctx, cfg)
		if err != nil {
			if ctx.Err() != nil {
				fmt.Fprintln(cmd.OutOrStdout(), "\nTrace interrupted")
				return nil
			}
			return err
		}
		result.Source = "Local"
		sources = []*hop.TraceResult{result}
	}

	fmt.Fprintln(cmd.OutOrStdout())
	noColor := !display.ShouldColor(cmd.OutOrStdout(), cfg.NoColor)
	if err := display.NewGraphRenderer(cmd.OutOrStdout(), noColor).Render(sources); err != nil {
		return err
	}

	if cfg.Output != "" {
		format := export.Format(cfg.Format)
		if err := export.ExportToFile(cfg.Output, format, sources...); err != nil {
			return fmt.Errorf("failed to export: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "\nResults exported to %s\n", cfg.Output)
	}
	return nil
}

// runLocalTraceForCompare runs a local trace for compare mode (simple output, no TUI).
func runLocalTraceForCompare(ctx context.Context, cfg *Config) (*hop.TraceResult, error) {
	// Parse timeout
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("invalid timeout: %w", err)
	}

	// Resolve target
	targetIP, err := trace.ResolveTarget(cfg.Target, getAddressFamily(cfg))
	if err != nil {
		return nil, fmt.Errorf("failed to resolve target: %w", err)
	}

	// Create trace config
	traceCfg := &trace.Config{
		Protocol:      trace.Protocol(cfg.Protocol),
		MaxHops:       cfg.MaxHops,
		PacketsPerHop: cfg.Packets,
		Timeout:       timeout,
		Port:          cfg.Port,
		DetectNAT:     cfg.DetectNAT,
		ECMPFlows:     cfg.ECMPFlows,
		DiscoverMTU:   cfg.DiscoverMTU,
		ProbeSize:     cfg.ProbeSize,
		Decode:        cfg.Decode,
	}

	// Create tracer
	tracer, err := trace.NewLocalTracer(traceCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create tracer: %w", err)
	}

	// Create enricher (unless offline mode)
	enricher := newEnricher(cfg.Offline)

	// Run trace silently (no output during trace)
	result, err := tracer.Trace(ctx, targetIP, func(h *hop.Hop) {
		if enricher != nil {
			enricher.EnrichHop(ctx, h)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("trace failed: %w", err)
	}

	result.Target = cfg.Target
	result.TargetIP = targetIP.String()
	return result, nil
}

// runGlobalPingTraceForCompare runs a GlobalPing trace for compare mode (returns all results).
// Uses MTR instead of traceroute to get ASN data for richer output.
func runGlobalPingTraceForCompare(ctx context.Context, cmd *cobra.Command, cfg *Config) ([]*hop.TraceResult, error) {
	// Create client with retry notification
	client := newGlobalPingClient(cmd.OutOrStdout(), cfg.APIKey)

	// Parse locations
	locations, err := globalping.ParseLocationStrings(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("invalid --from: %w", err)
	}

	opts, err := remoteMeasurementOptions(cmd, *cfg, cfg.Target, globalping.MeasurementTypeMTR)
	if err != nil {
		return nil, err
	}

	// Use MTR to get ASN data (traceroute doesn't include ASN)
	req := &globalping.MeasurementRequest{
		Type:              globalping.MeasurementTypeMTR,
		Target:            cfg.Target,
		Locations:         locations,
		Options:           opts,
		InProgressUpdates: true,
	}

	// Create measurement
	resp, err := client.CreateMeasurement(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create measurement: %w", err)
	}

	// Wait for MTR completion (takes longer than traceroute)
	measurement, err := client.WaitForMTRMeasurement(ctx, resp.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get results: %w", err)
	}

	if len(measurement.Results) == 0 {
		return nil, fmt.Errorf("no probe results")
	}

	// Convert all probe results
	results := make([]*hop.TraceResult, len(measurement.Results))
	for i, pr := range measurement.Results {
		results[i] = pr.ToTraceResult(cfg.Target)
		results[i].Protocol = cfg.Protocol
	}
	return results, nil
}

// parseLatencyThreshold parses a latency threshold string (e.g., "100ms", "1s").
func parseLatencyThreshold(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	return time.ParseDuration(s)
}

// parseLossThreshold parses a loss threshold string (e.g., "5%", "10").
func parseLossThreshold(s string) (float64, error) {
	if s == "" {
		return 0, nil
	}
	// Remove percent sign if present
	s = strings.TrimSuffix(s, "%")
	return strconv.ParseFloat(s, 64)
}

func parseInterval(s string) (time.Duration, error) {
	interval, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid interval: %w", err)
	}
	if interval <= 0 {
		return 0, fmt.Errorf("--interval must be > 0 (got %s)", s)
	}
	return interval, nil
}

func buildMonitorConfig(cmd *cobra.Command, cfg *Config) (*monitor.Config, error) {
	latencyThreshold, err := parseLatencyThreshold(cfg.AlertLatency)
	if err != nil {
		return nil, fmt.Errorf("invalid latency threshold: %w", err)
	}

	lossThreshold, err := parseLossThreshold(cfg.AlertLoss)
	if err != nil {
		return nil, fmt.Errorf("invalid loss threshold: %w", err)
	}

	monCfg := monitor.DefaultConfig()
	monCfg.LatencyThreshold = latencyThreshold
	monCfg.LossThreshold = lossThreshold

	if cmd.Flags().Changed("interval") {
		interval, err := parseInterval(cfg.Interval)
		if err != nil {
			return nil, err
		}
		monCfg.Interval = interval
	}

	return monCfg, nil
}

// runMonitor runs continuous monitoring mode.
func runMonitor(ctx context.Context, cmd *cobra.Command, cfg *Config) error {
	monCfg, err := buildMonitorConfig(cmd, cfg)
	if err != nil {
		return err
	}

	// Parse trace timeout
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil {
		return fmt.Errorf("invalid timeout: %w", err)
	}

	// Resolve target
	targetIP, err := trace.ResolveTarget(cfg.Target, getAddressFamily(cfg))
	if err != nil {
		return fmt.Errorf("failed to resolve target: %w", err)
	}

	// Create trace config
	traceCfg := &trace.Config{
		Protocol:      trace.Protocol(cfg.Protocol),
		MaxHops:       cfg.MaxHops,
		PacketsPerHop: cfg.Packets,
		Timeout:       timeout,
		Port:          cfg.Port,
		DetectNAT:     cfg.DetectNAT,
		ECMPFlows:     cfg.ECMPFlows,
		DiscoverMTU:   cfg.DiscoverMTU,
		ProbeSize:     cfg.ProbeSize,
		Decode:        cfg.Decode,
	}

	// Create tracer
	tracer, err := trace.NewLocalTracer(traceCfg)
	if err != nil {
		return fmt.Errorf("failed to create tracer: %w", err)
	}

	// Create enricher (unless offline mode)
	enricher := newEnricher(cfg.Offline)

	// Create monitor
	mon := monitor.NewMonitor(monCfg)
	p := display.NewPalette(display.ShouldColor(cmd.OutOrStdout(), cfg.NoColor))

	// Set up change callback
	mon.SetCallback(func(changes []monitor.Change) {
		for _, c := range changes {
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", p.RedBold("ALERT:"), c.String())
		}
	})

	subject := cfg.Target
	if targetIP.String() != cfg.Target {
		subject = fmt.Sprintf("%s (%s)", cfg.Target, targetIP)
	}
	meta := fmt.Sprintf("interval %v", monCfg.Interval)
	width := display.TermWidth(cmd.OutOrStdout())
	if width > 80 {
		width = 80
	}
	fmt.Fprintln(cmd.OutOrStdout(), display.RenderSubcmdHeader(p, "monitor", subject, meta, p.Green("● watching"), width))

	var fields []display.KVField
	if monCfg.LatencyThreshold > 0 {
		fields = append(fields, display.KVField{Label: "Latency alert", Value: monCfg.LatencyThreshold.String()})
	}
	if monCfg.LossThreshold > 0 {
		fields = append(fields, display.KVField{Label: "Loss alert", Value: fmt.Sprintf("%.1f%%", monCfg.LossThreshold)})
	}
	if kv := display.RenderKVBlock(p, fields); kv != "" {
		fmt.Fprint(cmd.OutOrStdout(), kv)
	}
	fmt.Fprintln(cmd.OutOrStdout(), p.Dim("  Press Ctrl+C to stop"))
	fmt.Fprintln(cmd.OutOrStdout())

	// Create trace function for monitor
	traceFn := func(ctx context.Context) (*hop.TraceResult, error) {
		result, err := tracer.Trace(ctx, targetIP, func(h *hop.Hop) {
			if enricher != nil {
				enricher.EnrichHop(ctx, h)
			}
		})
		if err != nil {
			return nil, err
		}

		tick := p.Green("✓")
		state := "reached"
		if !result.ReachedTarget {
			tick = p.Red("✕")
			state = "not reached"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s %s  %d hops · %s\n",
			tick, p.Dim("["+time.Now().Format("15:04:05")+"]"), result.TotalHops(), state)

		return result, nil
	}

	// Run monitoring loop
	return mon.Run(ctx, traceFn)
}

func startUpdateCheck(version string) <-chan *update.CheckResult {
	if version == "dev" || version == "" {
		return nil
	}
	ch := make(chan *update.CheckResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res, err := update.NewChecker().Check(ctx, version)
		if err != nil {
			ch <- nil
			return
		}
		ch <- res
	}()
	return ch
}

func printUpdateNotification(w io.Writer, ch <-chan *update.CheckResult) {
	if ch == nil {
		return
	}
	select {
	case r := <-ch:
		if r != nil && r.UpdateAvailable {
			fmt.Fprintf(w, "\nA new version of gtrace is available: %s → %s\nRun 'gtrace upgrade' or visit %s\n",
				r.CurrentVersion, r.LatestVersion, r.ReleaseURL)
		}
	default:
	}
}
