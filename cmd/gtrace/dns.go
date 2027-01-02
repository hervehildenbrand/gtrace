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

// NewDNSCmd creates the dns subcommand for distributed DNS lookup via GlobalPing.
func NewDNSCmd() *cobra.Command {
	var (
		from      string
		queryType string
		resolver  string
		protocol  string
		port      int
		trace     bool
		ipv4      bool
		ipv6      bool
		jsonOut   bool
		noColor   bool
		apiKey    string
	)

	cmd := &cobra.Command{
		Use:   "dns <domain>",
		Short: "Distributed DNS lookup via GlobalPing probes",
		Long: `Query DNS records from remote GlobalPing probe locations worldwide.
Supports all common DNS record types and custom resolvers.
Use --trace to see the full delegation path from root servers.`,
		Example: `  gtrace dns example.com --from Paris
  gtrace dns example.com --from "Tokyo; London" --type MX
  gtrace dns gmail.com --from "country:US" --type MX
  gtrace dns example.com --from Paris --resolver 8.8.8.8
  gtrace dns example.com --from Paris --trace
  gtrace dns example.com --from Paris --protocol tcp --json`,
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

			validTypes := map[string]bool{
				"A": true, "AAAA": true, "ANY": true, "CNAME": true,
				"DNSKEY": true, "DS": true, "HTTPS": true, "MX": true,
				"NS": true, "NSEC": true, "PTR": true, "RRSIG": true,
				"SOA": true, "TXT": true, "SRV": true, "SVCB": true,
			}
			queryType = strings.ToUpper(queryType)
			if !validTypes[queryType] {
				return fmt.Errorf("invalid record type %q: must be one of A, AAAA, ANY, CNAME, DNSKEY, DS, HTTPS, MX, NS, NSEC, PTR, RRSIG, SOA, TXT, SRV, SVCB", queryType)
			}

			protocol = strings.ToLower(protocol)
			if protocol != "udp" && protocol != "tcp" {
				return fmt.Errorf("invalid protocol %q: must be udp or tcp", protocol)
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
			ipVersion := 0
			if ipv4 {
				ipVersion = 4
			} else if ipv6 {
				ipVersion = 6
			}
			opts, err := globalping.BuildOptions(globalping.MeasurementTypeDNS, target, protocol, reqPort, 0, ipVersion)
			if err != nil {
				return err
			}
			opts.Query = &globalping.DNSQuery{Type: queryType}
			opts.Trace = trace
			if err := globalping.SetDNSResolver(&opts, resolver, ipVersion); err != nil {
				return err
			}

			req := &globalping.MeasurementRequest{
				Type:      globalping.MeasurementTypeDNS,
				Target:    target,
				Locations: locations,
				Options:   opts,
			}

			client := newGlobalPingClient(cmd.ErrOrStderr(), apiKey)

			if !jsonOut {
				fmt.Fprintf(cmd.ErrOrStderr(), "DNS lookup %s (%s) from %s via GlobalPing\n",
					target, queryType, from)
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

			result, err := client.WaitForDNSMeasurement(ctx, resp.ID)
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
				displayDNSResult(cmd, &pr, trace)
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&from, "from", "", "Probe locations (required). Simple: 'Paris;Tokyo'. Structured: 'city:Tokyo,asn:2497'")
	cmd.Flags().StringVar(&queryType, "type", "A", "DNS record type: A, AAAA, ANY, CNAME, DNSKEY, DS, HTTPS, MX, NS, NSEC, PTR, RRSIG, SOA, TXT, SRV, SVCB")
	cmd.Flags().StringVar(&resolver, "resolver", "", "Custom DNS resolver IP or FQDN")
	cmd.Flags().StringVar(&protocol, "protocol", "udp", "Protocol: udp or tcp")
	cmd.Flags().IntVar(&port, "port", 53, "DNS server port")
	cmd.Flags().BoolVar(&trace, "trace", false, "Enable delegation path tracing")
	cmd.Flags().BoolVarP(&ipv4, "ipv4", "4", false, "Force IPv4 only")
	cmd.Flags().BoolVarP(&ipv6, "ipv6", "6", false, "Force IPv6 only")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output in JSON format")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "Disable colors")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "GlobalPing API key for higher rate limits")

	return cmd
}

func displayDNSResult(cmd *cobra.Command, pr *globalping.DNSProbeResult, traceMode bool) {
	w := cmd.OutOrStdout()
	noColor, _ := cmd.Flags().GetBool("no-color")
	p := display.NewPalette(display.ShouldColor(w, noColor))
	width := display.TermWidth(w)
	if width > 80 {
		width = 80
	}

	loc := formatPingProbeLocation(&pr.Probe)
	r := pr.Result

	fmt.Fprintln(w)
	if r.Status != "" && r.Status != string(globalping.StatusFinished) {
		fmt.Fprintln(w, display.RenderSubcmdHeader(p, "dns", loc, "", p.Red("✕ "+r.Status), width))
		fmt.Fprintf(w, "  Status: %s\n", r.Status)
		if r.RawOutput != "" {
			fmt.Fprintf(w, "  %s\n", strings.TrimSpace(r.RawOutput))
		}
		return
	}

	// For trace mode, preserve raw delegation output unchanged
	if traceMode && r.RawOutput != "" {
		fmt.Fprintln(w, display.RenderSubcmdHeader(p, "dns", loc, "trace", "", width))
		fmt.Fprintln(w, r.RawOutput)
		return
	}

	statusName := r.StatusCodeName
	if statusName == "" {
		statusName = globalping.DNSStatusCodeName(r.StatusCode)
	}
	statusPill := p.Green(statusName)
	if r.StatusCode != 0 {
		statusPill = p.Red(statusName)
	}

	fmt.Fprintln(w, display.RenderSubcmdHeader(p, "dns", loc, "", statusPill, width))

	var fields []display.KVField
	if r.Resolver != "" {
		fields = append(fields, display.KVField{Label: "Resolver", Value: r.Resolver})
	}
	fields = append(fields, display.KVField{Label: "Status", Value: fmt.Sprintf("%s (%d)", statusName, r.StatusCode)})
	if r.Timings.Total > 0 {
		d := time.Duration(r.Timings.Total * float64(time.Millisecond))
		fields = append(fields, display.KVField{
			Label: "Query time",
			Value: p.StyleRTT(d, fmt.Sprintf("%.1fms", r.Timings.Total)),
		})
	}
	fmt.Fprint(w, display.RenderKVBlock(p, fields))

	if len(r.Answers) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, p.Dim(fmt.Sprintf("  %-30s %5s  %-4s %-5s %s", "Name", "TTL", "Cls", "Type", "Value")))
		for _, a := range r.Answers {
			name := a.Name
			if w := display.DisplayWidth(name); w < 30 {
				name += strings.Repeat(" ", 30-w)
			}
			fmt.Fprintf(w, "  %s %s  %s %s %s\n",
				name,
				p.Dim(fmt.Sprintf("%5d", a.TTL)),
				p.Dim(fmt.Sprintf("%-4s", a.Class)),
				p.Cyan(fmt.Sprintf("%-5s", a.Type)),
				a.Value)
		}
	} else {
		fmt.Fprintln(w)
		fmt.Fprintln(w, p.Dim("  (No answer records)"))
	}
}
