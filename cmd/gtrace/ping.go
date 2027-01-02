package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/spf13/cobra"
)

// NewPingCmd creates the ping subcommand for distributed ping via GlobalPing.
func NewPingCmd() *cobra.Command {
	var (
		from     string
		packets  int
		protocol string
		port     int
		ipv4     bool
		ipv6     bool
		jsonOut  bool
		noColor  bool
		apiKey   string
	)

	cmd := &cobra.Command{
		Use:   "ping <target>",
		Short: "Distributed ping via GlobalPing probes",
		Long: `Run a distributed ping from remote GlobalPing probe locations worldwide.
Supports ICMP (default) and TCP ping.

Does not require root privileges. Works without an API key (rate-limited).`,
		Example: `  gtrace ping 8.8.8.8 --from Paris
  gtrace ping example.com --from "Tokyo; London" --packets 5
  gtrace ping example.com --from "city:Tokyo,asn:2497" --protocol tcp --port 443
  gtrace ping 1.1.1.1 --from "country:US@3" -4 --json`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if noColor {
				display.DisableColors()
			}
			target := args[0]

			if from == "" {
				return fmt.Errorf("--from is required (specify probe locations)")
			}

			if ipv4 && ipv6 {
				return fmt.Errorf("-4/--ipv4 and -6/--ipv6 are mutually exclusive")
			}

			if packets < 1 || packets > 16 {
				return fmt.Errorf("--packets must be between 1 and 16")
			}

			protocol = strings.ToLower(protocol)
			if protocol != "icmp" && protocol != "tcp" {
				return fmt.Errorf("--protocol must be icmp or tcp")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			locations, err := globalping.ParseLocationStrings(from)
			if err != nil {
				return fmt.Errorf("invalid --from: %w", err)
			}
			if len(locations) > globalping.MaxLocations {
				return fmt.Errorf("too many locations: %d (maximum %d)", len(locations), globalping.MaxLocations)
			}

			reqPort := 0
			if cmd.Flags().Changed("port") {
				if port < 1 || port > 65535 {
					return fmt.Errorf("port must be between 1 and 65535")
				}
				reqPort = port
			}
			reqPackets := 0
			if cmd.Flags().Changed("packets") {
				reqPackets = packets
			}
			ipVersion := 0
			if ipv4 {
				ipVersion = 4
			} else if ipv6 {
				ipVersion = 6
			}
			opts, err := globalping.BuildOptions(globalping.MeasurementTypePing, target, protocol, reqPort, reqPackets, ipVersion)
			if err != nil {
				return err
			}

			req := &globalping.MeasurementRequest{
				Type:      globalping.MeasurementTypePing,
				Target:    target,
				Locations: locations,
				Options:   opts,
			}

			client := newGlobalPingClient(cmd.ErrOrStderr(), apiKey)

			if !jsonOut {
				fmt.Fprintf(cmd.ErrOrStderr(), "Ping %s from %s via GlobalPing\n", target, from)
				fmt.Fprintln(cmd.ErrOrStderr(), "Creating measurement...")
			}

			resp, err := client.CreateMeasurement(ctx, req)
			if err != nil {
				return fmt.Errorf("failed to create measurement: %w", err)
			}

			if !jsonOut {
				fmt.Fprintf(cmd.ErrOrStderr(), "Measurement ID: %s (%d probe%s)\n",
					resp.ID, resp.ProbesCount, pluralS(resp.ProbesCount))
				fmt.Fprintln(cmd.ErrOrStderr(), "Waiting for results...")
			}

			result, err := client.WaitForPingMeasurement(ctx, resp.ID)
			if err != nil {
				return fmt.Errorf("failed to get results: %w", err)
			}

			if jsonOut {
				data, err := json.MarshalIndent(result, "", "  ")
				if err != nil {
					return fmt.Errorf("failed to marshal JSON: %w", err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(data))
				return nil
			}

			for _, pr := range result.Results {
				displayPingResult(cmd, &pr, target)
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&from, "from", "", "Probe locations (required). Simple: 'Paris; Tokyo'. Structured: 'city:Tokyo,asn:2497'")
	cmd.Flags().IntVar(&packets, "packets", 3, "Number of packets (1-16)")
	cmd.Flags().StringVar(&protocol, "protocol", "icmp", "Protocol: icmp or tcp")
	cmd.Flags().IntVar(&port, "port", 80, "Destination port (TCP only)")
	cmd.Flags().BoolVarP(&ipv4, "ipv4", "4", false, "Force IPv4 only")
	cmd.Flags().BoolVarP(&ipv6, "ipv6", "6", false, "Force IPv6 only")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output in JSON format")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "Disable colors")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "GlobalPing API key for higher rate limits")

	return cmd
}

func displayPingResult(cmd *cobra.Command, pr *globalping.PingProbeResult, target string) {
	w := cmd.OutOrStdout()
	noColor, _ := cmd.Flags().GetBool("no-color")
	p := display.NewPalette(display.ShouldColor(w, noColor))
	width := display.TermWidth(w)
	if width > 72 {
		width = 72
	}

	loc := formatPingProbeLocation(&pr.Probe)
	r := pr.Result

	fmt.Fprintln(w)
	if r.Status != "" && r.Status != string(globalping.StatusFinished) {
		fmt.Fprintln(w, display.RenderSubcmdHeader(p, "ping", target, loc, p.Red("✕ "+r.Status), width))
		fmt.Fprintf(w, "  Status: %s\n", r.Status)
		if r.RawOutput != "" {
			fmt.Fprintf(w, "  %s\n", strings.TrimSpace(r.RawOutput))
		}
		return
	}

	allLost := r.Stats.Total > 0 && r.Stats.Rcv == 0
	lossText := fmt.Sprintf("%.1f%% loss", r.Stats.Loss)
	statusStyled := p.StyleLoss(r.Stats.Loss, false, allLost, lossText)
	if r.Stats.Loss <= 0 && !allLost {
		statusStyled = p.Green(lossText)
	}

	fmt.Fprintln(w, display.RenderSubcmdHeader(p, "ping", target, loc, statusStyled, width))

	var fields []display.KVField
	if r.ResolvedHostname != "" && r.ResolvedHostname != r.ResolvedAddress {
		fields = append(fields, display.KVField{Label: "Target", Value: fmt.Sprintf("%s (%s)", r.ResolvedAddress, r.ResolvedHostname)})
	} else if r.ResolvedAddress != "" && r.ResolvedAddress != target {
		fields = append(fields, display.KVField{Label: "Target", Value: r.ResolvedAddress})
	}
	fields = append(fields, display.KVField{
		Label: "Packets",
		Value: fmt.Sprintf("%d sent, %d received", r.Stats.Total, r.Stats.Rcv),
	})
	if r.Stats.Min != nil && r.Stats.Avg != nil && r.Stats.Max != nil {
		minD := time.Duration(*r.Stats.Min * float64(time.Millisecond))
		avgD := time.Duration(*r.Stats.Avg * float64(time.Millisecond))
		maxD := time.Duration(*r.Stats.Max * float64(time.Millisecond))
		latVal := fmt.Sprintf("%s %s  %s %s  %s %s",
			p.Dim("min"), p.StyleRTT(minD, fmt.Sprintf("%.2fms", *r.Stats.Min)),
			p.Dim("avg"), p.StyleRTT(avgD, fmt.Sprintf("%.2fms", *r.Stats.Avg)),
			p.Dim("max"), p.StyleRTT(maxD, fmt.Sprintf("%.2fms", *r.Stats.Max)))
		fields = append(fields, display.KVField{Label: "Latency", Value: latVal})
	}
	if len(r.Timings) > 0 {
		parts := make([]string, len(r.Timings))
		for i, t := range r.Timings {
			d := time.Duration(t.RTT * float64(time.Millisecond))
			parts[i] = p.StyleRTT(d, fmt.Sprintf("%.2fms", t.RTT))
		}
		fields = append(fields, display.KVField{Label: "Samples", Value: strings.Join(parts, "  ")})
	}

	fmt.Fprint(w, display.RenderKVBlock(p, fields))
}

func formatPingProbeLocation(p *globalping.ProbeInfo) string {
	parts := []string{}
	if p.City != "" {
		parts = append(parts, p.City)
	}
	if p.Country != "" {
		parts = append(parts, p.Country)
	}
	loc := strings.Join(parts, ", ")
	if p.Network != "" {
		loc += fmt.Sprintf(" (%s, AS%d)", p.Network, p.ASN)
	}
	return loc
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
