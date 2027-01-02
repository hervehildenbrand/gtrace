// Package display provides output rendering for traceroute results.
package display

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/enrich"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

const defaultSimpleWidth = 94

// SimpleRenderer renders traceroute results in unified text format.
type SimpleRenderer struct {
	ShowASN      bool
	ShowHostname bool
	ShowDecode   bool
	Palette      Palette
	Width        int
}

// NewSimpleRenderer creates a plain (no-color) SimpleRenderer with default settings.
func NewSimpleRenderer() *SimpleRenderer {
	return &SimpleRenderer{
		ShowASN:      true,
		ShowHostname: true,
		Palette:      NewPalette(false),
		Width:        defaultSimpleWidth,
	}
}

// NewStyledSimpleRenderer creates a SimpleRenderer whose ANSI palette is auto-detected
// from w, NO_COLOR, TERM, and noColor.
func NewStyledSimpleRenderer(w io.Writer, noColor bool) *SimpleRenderer {
	tw := TermWidth(w)
	if tw < defaultSimpleWidth {
		tw = defaultSimpleWidth
	}
	return &SimpleRenderer{
		ShowASN:      true,
		ShowHostname: true,
		Palette:      NewPalette(ShouldColor(w, noColor)),
		Width:        tw,
	}
}

// SetPalette overrides the renderer's ANSI palette.
func (r *SimpleRenderer) SetPalette(p Palette) {
	r.Palette = p
}

func (r *SimpleRenderer) ruleWidth() int {
	if r.Width > 0 {
		return r.Width
	}
	return defaultSimpleWidth
}

// RenderHeader writes the unified gtrace header, rule, and column header.
func (r *SimpleRenderer) RenderHeader(w io.Writer, target, targetIP, protocol string, maxHops int, flags ...string) {
	p := r.Palette
	rw := r.ruleWidth()

	targetStyled := p.Cyan(target)
	if targetIP != "" && target != targetIP {
		targetStyled = target + " " + p.Cyan("("+targetIP+")")
	}

	proto := strings.ToUpper(protocol)
	if proto == "" {
		proto = "ICMP"
	}
	metaParts := []string{proto}
	if targetIP != "" {
		if strings.Contains(targetIP, ":") {
			metaParts = append(metaParts, "IPv6")
		} else {
			metaParts = append(metaParts, "IPv4")
		}
	}
	if maxHops > 0 {
		metaParts = append(metaParts, fmt.Sprintf("max %d hops", maxHops))
	}
	for _, f := range flags {
		if f != "" {
			metaParts = append(metaParts, f)
		}
	}

	fmt.Fprintf(w, "%s  %s  %s\n", p.Bold("gtrace"), targetStyled, p.Dim(strings.Join(metaParts, " · ")))
	fmt.Fprintln(w, p.Rule(rw))
	if r.ShowASN {
		fmt.Fprintln(w, p.Dim(fmt.Sprintf("%2s  %-41s %-8s %-24s %s", "#", "Host", "ASN", "RTTs", "Notes")))
	} else {
		fmt.Fprintln(w, p.Dim(fmt.Sprintf("%2s  %-41s %-24s %s", "#", "Host", "RTTs", "Notes")))
	}
}

// FormatRTT formats a duration as milliseconds.
func (r *SimpleRenderer) FormatRTT(d time.Duration) string {
	ms := float64(d) / float64(time.Millisecond)
	return fmt.Sprintf("%.2fms", ms)
}

// RenderHop renders a single hop as an aligned, semantically styled text line.
func (r *SimpleRenderer) RenderHop(h *hop.Hop) string {
	p := r.Palette
	const hostColW = 41
	const asnColW = 8

	ttlCell := p.Dim(fmt.Sprintf("%2d", h.TTL))
	ips := r.collectUniqueIPs(h)

	var hostPlain, hostStyled string
	var asnCell string
	if len(ips) == 0 {
		hostPlain = ""
		hostStyled = strings.Repeat(" ", hostColW)
		if r.ShowASN {
			asnCell = strings.Repeat(" ", asnColW)
		}
	} else {
		first := ips[0]
		isIPOnly := true
		if r.ShowHostname && h.Enrichment.Hostname != "" && h.Enrichment.Hostname != first {
			hostPlain = fmt.Sprintf("%s (%s)", h.Enrichment.Hostname, first)
			isIPOnly = false
		} else {
			hostPlain = first
		}
		if len(ips) > 1 {
			hostPlain += " " + strings.Join(ips[1:], " ")
			isIPOnly = false
		}

		paddedHost := hostPlain
		if w := DisplayWidth(hostPlain); w < hostColW {
			paddedHost = hostPlain + strings.Repeat(" ", hostColW-w)
		}
		if isIPOnly {
			hostStyled = p.Cyan(paddedHost)
		} else {
			hostStyled = paddedHost
		}

		if r.ShowASN {
			firstIP := net.ParseIP(first)
			switch {
			case h.Enrichment.ASN > 0:
				asnCell = p.Dim(FitTextEllipsis(fmt.Sprintf("AS%d", h.Enrichment.ASN), asnColW))
			case firstIP != nil && enrich.IsPrivateIP(firstIP):
				asnCell = p.Dim(FitTextEllipsis("priv", asnColW))
			default:
				asnCell = strings.Repeat(" ", asnColW)
			}
		}
	}

	rttsStyled, rttsWidth := r.formatProbeRTTs(h)
	notes := r.formatHopNotes(h, len(ips) > 0)

	var b strings.Builder
	b.WriteString(ttlCell)
	b.WriteString("  ")
	b.WriteString(hostStyled)
	if r.ShowASN {
		b.WriteString(" ")
		b.WriteString(asnCell)
	}
	b.WriteString(" ")
	b.WriteString(rttsStyled)
	if notes != "" {
		pad := 24 - rttsWidth
		if pad < 2 {
			pad = 2
		}
		b.WriteString(strings.Repeat(" ", pad))
		b.WriteString(notes)
	}
	return strings.TrimRight(b.String(), " ")
}

func (r *SimpleRenderer) formatHopNotes(h *hop.Hop, hasIP bool) string {
	p := r.Palette
	var tags []string

	if hasIP {
		for _, label := range h.MPLS {
			tags = append(tags, fmt.Sprintf("MPLS L=%d", label.Label))
		}
		if ind := r.icmpCodeIndicator(h); ind != "" {
			tags = append(tags, ind)
		}
		if h.NAT {
			tags = append(tags, "NAT")
		}
		tags = append(tags, r.decodeTags(h)...)
	}

	// MTU indicator (outside hasIP: EMSGSIZE causes all-timeout hops with MTU set).
	if h.MTU > 0 {
		if h.MTUBlackhole {
			tags = append(tags, fmt.Sprintf("MTU %d blackhole", h.MTU))
		} else {
			tags = append(tags, fmt.Sprintf("MTU %d", h.MTU))
		}
	}

	if len(tags) == 0 {
		return ""
	}
	styled := make([]string, len(tags))
	for i, tag := range tags {
		styled[i] = p.StyleTag(tag)
	}
	return strings.Join(styled, " ")
}

// collectUniqueIPs returns unique IP strings from probes.
func (r *SimpleRenderer) collectUniqueIPs(h *hop.Hop) []string {
	seen := make(map[string]bool)
	var ips []string

	for _, pr := range h.Probes {
		if pr.IP != nil {
			ipStr := pr.IP.String()
			if !seen[ipStr] {
				seen[ipStr] = true
				ips = append(ips, ipStr)
			}
		}
	}
	return ips
}

// formatProbeRTTs formats all probe RTTs with semantic coloring and returns visible width.
func (r *SimpleRenderer) formatProbeRTTs(h *hop.Hop) (string, int) {
	p := r.Palette
	var styled []string
	visWidth := 0
	for i, pr := range h.Probes {
		if i > 0 {
			visWidth++
		}
		if pr.Timeout {
			styled = append(styled, p.Dim("*"))
			visWidth++
		} else {
			txt := r.FormatRTT(pr.RTT)
			styled = append(styled, p.StyleRTT(pr.RTT, txt))
			visWidth += len(txt)
		}
	}
	return strings.Join(styled, " "), visWidth
}

// icmpCodeIndicator returns an ICMP code display indicator for a hop.
// Checks the last responding probe for Dest Unreachable (type 3) codes.
func (r *SimpleRenderer) icmpCodeIndicator(h *hop.Hop) string {
	for i := len(h.Probes) - 1; i >= 0; i-- {
		pr := h.Probes[i]
		if pr.ICMPType == 3 {
			if ind := hop.DecodeUnreach(pr.IP, pr.ICMPCode).Indicator; ind != "" {
				return ind
			}
		}
	}
	return ""
}

// decodeTags returns transport header decode tags when ShowDecode is enabled.
func (r *SimpleRenderer) decodeTags(h *hop.Hop) []string {
	if !r.ShowDecode {
		return nil
	}
	for _, pr := range h.Probes {
		if pr.TransportInfo == nil {
			continue
		}
		ti := pr.TransportInfo
		var tags []string
		if ti.DSCP != 0 {
			tags = append(tags, fmt.Sprintf("DSCP %d", ti.DSCP))
		}
		if ti.DF {
			tags = append(tags, "DF")
		}
		if ti.TCPSrcPort != 0 {
			tags = append(tags, fmt.Sprintf("%d→%d", ti.TCPSrcPort, ti.TCPDstPort))
		} else if ti.UDPSrcPort != 0 {
			tags = append(tags, fmt.Sprintf("%d→%d", ti.UDPSrcPort, ti.UDPDstPort))
		}
		if ti.TCPFlagsStr != "" {
			tags = append(tags, "TCP:"+ti.TCPFlagsStr)
		}
		if len(tags) > 0 {
			return tags
		}
	}
	return nil
}

// RenderSummary writes the closing rule and reachability / Path MTU summary.
func (r *SimpleRenderer) RenderSummary(w io.Writer, tr *hop.TraceResult) {
	p := r.Palette
	fmt.Fprintln(w, p.Rule(r.ruleWidth()))

	var status string
	if tr.ReachedTarget {
		status = fmt.Sprintf("%s %s in %s", p.Green("✓ Reached"), tr.Target, pluralize(tr.TotalHops(), "hop", "hops"))
	} else {
		status = fmt.Sprintf("%s (%s)", p.Red("✕ Target not reached"), pluralize(tr.TotalHops(), "hop", "hops"))
	}
	if tr.PathMTU > 0 {
		status += fmt.Sprintf("  %s  Path MTU: %s", p.Dim("·"), p.Yellow(fmt.Sprintf("%d", tr.PathMTU)))
	}
	fmt.Fprintln(w, status)
}

// RenderTrace renders a complete trace result to the writer.
func (r *SimpleRenderer) RenderTrace(w io.Writer, tr *hop.TraceResult) {
	r.RenderHeader(w, tr.Target, tr.TargetIP, tr.Protocol, 30)
	for _, h := range tr.Hops {
		fmt.Fprintln(w, r.RenderHop(h))
	}
	r.RenderSummary(w, tr)
}
