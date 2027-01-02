package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/spf13/cobra"
)

// NewProbesCmd creates the probes subcommand for discovering GlobalPing probes.
func NewProbesCmd() *cobra.Command {
	var (
		country    string
		city       string
		asn        int
		network    string
		tag        string
		jsonOutput bool
		noColor    bool
		limit      int
		apiKey     string
	)

	cmd := &cobra.Command{
		Use:   "probes [keyword]",
		Short: "Discover available GlobalPing probe locations",
		Long: `List available GlobalPing probes worldwide with optional filtering.

Filter by country (ISO code), city, ASN, network name, or tag.
Provide a positional keyword to search across all fields.`,
		Example: `  gtrace probes                            # List probes (default limit 50)
  gtrace probes --country JP               # Filter by country
  gtrace probes --asn 13335                # Filter by ASN (Cloudflare)
  gtrace probes --city London              # Filter by city
  gtrace probes --network OVH              # Filter by network name
  gtrace probes --tag datacenter-network   # Filter by tag substring
  gtrace probes --api-key KEY              # Higher API rate limits
  gtrace probes --json                     # JSON output
  gtrace probes LINX                       # Keyword search`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if noColor {
				display.DisableColors()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			if apiKey == "" {
				apiKey = os.Getenv("GLOBALPING_API_KEY")
			}
			client := newGlobalPingClient(cmd.ErrOrStderr(), apiKey)

			filter := &globalping.ProbeFilter{
				Country: country,
				City:    city,
				ASN:     asn,
				Network: network,
				Tag:     tag,
			}

			keyword := ""
			if len(args) > 0 {
				keyword = args[0]
			}

			probes, err := client.ListProbes(ctx, filter)
			if err != nil {
				return fmt.Errorf("failed to list probes: %w", err)
			}

			if keyword != "" {
				probes = filterByKeyword(probes, keyword)
			}

			if limit > 0 && len(probes) > limit {
				probes = probes[:limit]
			}

			if jsonOutput {
				data, err := json.MarshalIndent(probes, "", "  ")
				if err != nil {
					return fmt.Errorf("failed to marshal JSON: %w", err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(data))
				return nil
			}

			w := cmd.OutOrStdout()
			p := display.NewPalette(display.ShouldColor(w, noColor))
			if len(probes) == 0 {
				fmt.Fprintln(w, p.Dim("No probes found matching the criteria."))
				return nil
			}

			width := display.TermWidth(w)
			if width > 100 {
				width = 100
			}
			countLabel := fmt.Sprintf("%d probes", len(probes))
			if len(probes) == 1 {
				countLabel = "1 probe"
			}
			fmt.Fprintln(w, display.RenderSubcmdHeader(p, "probes", keyword, countLabel, "", width))
			fmt.Fprintln(w, p.Dim(fmt.Sprintf("%-20s  %-4s  %8s  %-25s  %s",
				"City", "CC", "ASN", "Network", "Tags")))

			for _, probe := range probes {
				tags := ""
				if len(probe.Tags) > 0 {
					tags = strings.Join(probe.Tags, ", ")
				}
				cityStr := display.FitText(probe.Location.City, 20)
				networkStr := display.FitText(probe.Location.Network, 25)
				asnStr := p.Dim(fmt.Sprintf("%8d", probe.Location.ASN))
				fmt.Fprintf(w, "%s  %-4s  %s  %s  %s\n",
					cityStr,
					probe.Location.Country,
					asnStr,
					networkStr,
					p.Dim(tags))
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&country, "country", "", "Filter by country code (e.g., JP, US, DE)")
	cmd.Flags().StringVar(&city, "city", "", "Filter by city name (substring match)")
	cmd.Flags().IntVar(&asn, "asn", 0, "Filter by ASN number")
	cmd.Flags().StringVar(&network, "network", "", "Filter by network name (substring match)")
	cmd.Flags().StringVar(&tag, "tag", "", "Filter by tag (case-insensitive substring match, e.g., datacenter-network, eyeball-network)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output in JSON format")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "Disable colors")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of probes to display")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "GlobalPing API key (or set GLOBALPING_API_KEY)")

	return cmd
}

// filterByKeyword filters probes where the keyword matches any text field.
func filterByKeyword(probes []globalping.Probe, keyword string) []globalping.Probe {
	kw := strings.ToLower(keyword)
	var result []globalping.Probe
	for _, p := range probes {
		if strings.Contains(strings.ToLower(p.Location.City), kw) ||
			strings.Contains(strings.ToLower(p.Location.Country), kw) ||
			strings.Contains(strings.ToLower(p.Location.Network), kw) ||
			strings.Contains(strings.ToLower(p.Location.Region), kw) ||
			strings.Contains(strings.ToLower(p.Location.Continent), kw) ||
			containsAnyTag(p.Tags, kw) {
			result = append(result, p)
		}
	}
	return result
}

func containsAnyTag(tags []string, kw string) bool {
	for _, t := range tags {
		if strings.Contains(strings.ToLower(t), kw) {
			return true
		}
	}
	return false
}
