package main

import (
	"fmt"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/hervehildenbrand/gtrace/internal/trace"
	"github.com/spf13/cobra"
)

// NewMTUCmd creates the mtu subcommand: a trace with active Path MTU
// Discovery forced on, using simple output.
func NewMTUCmd() *cobra.Command {
	var cfg Config

	cmd := &cobra.Command{
		Use:   "mtu <target>",
		Short: "Discover per-hop path MTU to a target",
		Long: `Trace the path to a target with active Path MTU Discovery:
probes carry the Don't Fragment bit and vary in size to find each hop's MTU,
including PMTUD black holes (hops that silently drop oversized packets).

Equivalent to: gtrace <target> --mtu --simple`,
		Example: `  gtrace mtu 8.8.8.8                        # ICMP path MTU discovery
  gtrace mtu -6 google.com                  # IPv6 path MTU discovery
  gtrace mtu 8.8.8.8 --protocol udp -o mtu.json  # UDP discovery with JSON export`,
		Args: cobra.ExactArgs(1),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if cfg.IPv4Only && cfg.IPv6Only {
				return fmt.Errorf("-4/--ipv4 and -6/--ipv6 are mutually exclusive")
			}
			if err := validateTraceConfig(&cfg); err != nil {
				return err
			}
			if cfg.DryRun {
				return nil
			}
			return trace.CheckPrivileges()
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if cfg.NoColor {
				display.DisableColors()
			}
			cfg.Target = args[0]
			cfg.Targets = args
			if cfg.DryRun {
				return nil
			}
			return runTrace(cmd, &cfg)
		},
	}

	cfg.DiscoverMTU = true
	cfg.Simple = true
	cfg.Packets = 3
	cfg.Port = 33434
	cfg.ProbeSize = 64

	cmd.Flags().BoolVarP(&cfg.IPv4Only, "ipv4", "4", false, "Use IPv4 only")
	cmd.Flags().BoolVarP(&cfg.IPv6Only, "ipv6", "6", false, "Use IPv6 only")
	cmd.Flags().StringVar(&cfg.Protocol, "protocol", "icmp", "Protocol: icmp|udp")
	cmd.Flags().IntVar(&cfg.MaxHops, "max-hops", 30, "Maximum hops")
	cmd.Flags().StringVar(&cfg.Timeout, "timeout", "500ms", "Per-hop timeout")
	cmd.Flags().StringVarP(&cfg.Output, "output", "o", "", "Export to file (json/csv/txt)")
	cmd.Flags().BoolVar(&cfg.Offline, "offline", false, "Disable network enrichment lookups (keeps local IX lookup)")
	cmd.Flags().BoolVar(&cfg.NoColor, "no-color", false, "Disable colors")
	cmd.Flags().BoolVar(&cfg.DryRun, "dry-run", false, "Validate arguments without tracing")
	_ = cmd.Flags().MarkHidden("dry-run")

	return cmd
}
