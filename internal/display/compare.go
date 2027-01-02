package display

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

const (
	colWidthMin = 25
	colWidthMax = 45
)

// CompareRenderer renders trace results from multiple sources.
type CompareRenderer struct {
	writer    io.Writer
	palette   Palette
	termWidth int
}

// NewCompareRenderer creates a new CompareRenderer using native ANSI 16 styling.
func NewCompareRenderer(w io.Writer, noColor bool) *CompareRenderer {
	enabled := !noColor && ColorsEnabled() && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	return &CompareRenderer{
		writer:    w,
		palette:   NewPalette(enabled),
		termWidth: TermWidth(w),
	}
}

// Render is the backward-compatible entry point for comparing local vs a single remote.
func (r *CompareRenderer) Render(local, remote *hop.TraceResult, remoteLocation string) error {
	if remote.Source == "" {
		remote.Source = remoteLocation
	}
	if local.Source == "" {
		local.Source = "Local"
	}
	return r.RenderAll([]*hop.TraceResult{local, remote})
}

// RenderAll renders a comparison of all provided trace sources.
// For <= 3 sources it uses a unified multi-column table.
// For > 3 sources it uses a stacked boxed layout.
func (r *CompareRenderer) RenderAll(sources []*hop.TraceResult) error {
	if len(sources) == 0 {
		return fmt.Errorf("no trace results to compare")
	}

	p := r.palette
	target := sources[0].Target
	targetIP := sources[0].TargetIP
	if target == "" {
		target = targetIP
	}
	targetStyled := p.Cyan(target)
	if targetIP != "" && target != targetIP {
		targetStyled = target + " " + p.Cyan("("+targetIP+")")
	}

	meta := fmt.Sprintf("%s · ◉ marks shared router", pluralize(len(sources), "source", "sources"))
	fmt.Fprintf(r.writer, "%s  %s  %s\n\n", p.Bold("gtrace compare"), targetStyled, p.Dim(meta))

	if len(sources) <= 3 {
		return r.renderUnified(sources)
	}
	return r.renderStacked(sources)
}

// calcColumnWidth computes the width for each data column in unified layout.
func calcColumnWidth(termWidth, numCols int) int {
	// " # │ " prefix = 5 chars, " │ " separator between columns = 3 chars
	available := termWidth - 5 - 3*(numCols-1)
	w := available / numCols
	if w < colWidthMin {
		w = colWidthMin
	}
	if w > colWidthMax {
		w = colWidthMax
	}
	return w
}

// renderUnified renders a multi-column table for up to 3 sources.
func (r *CompareRenderer) renderUnified(sources []*hop.TraceResult) error {
	p := r.palette
	numCols := len(sources)
	colWidth := calcColumnWidth(r.termWidth, numCols)
	common := computeCommonHops(sources)

	maxTTL := 0
	for _, src := range sources {
		for _, h := range src.Hops {
			if h.TTL > maxTTL {
				maxTTL = h.TTL
			}
		}
	}

	sep := p.Dim(" │ ")

	// Header row: source color applies ONLY to the ● <source> headers.
	headerParts := make([]string, numCols)
	for i, src := range sources {
		name := src.Source
		if name == "" {
			name = fmt.Sprintf("Source %d", i+1)
		}
		headerParts[i] = p.Source(i, FitText("● "+name, colWidth))
	}
	fmt.Fprintf(r.writer, "%s%s%s\n", p.Dim(" #"), sep, strings.Join(headerParts, sep))

	// Separator row
	sepParts := make([]string, numCols)
	for i := range sepParts {
		sepParts[i] = strings.Repeat("─", colWidth)
	}
	ruleRow := p.Dim("───┼─" + strings.Join(sepParts, "─┼─"))
	fmt.Fprintln(r.writer, ruleRow)

	// Data rows by TTL
	for ttl := 1; ttl <= maxTTL; ttl++ {
		cols := make([]string, numCols)
		var maxRTT time.Duration
		for _, src := range sources {
			if h := src.GetHop(ttl); h != nil {
				if avg := h.AvgRTT(); avg > maxRTT {
					maxRTT = avg
				}
			}
		}

		for i, src := range sources {
			cols[i] = r.formatHopCell(src.GetHop(ttl), colWidth, maxRTT, common, ttl)
		}
		fmt.Fprintf(r.writer, "%s%s%s\n", p.Dim(fmt.Sprintf("%2d", ttl)), sep, strings.Join(cols, sep))
	}

	// Summary separator
	fmt.Fprintln(r.writer, ruleRow)

	// Summary row with green/red reachability semantics
	sumParts := make([]string, numCols)
	for i, src := range sources {
		fitted := FitText(r.formatSummary(src), colWidth)
		if src.ReachedTarget {
			sumParts[i] = p.Green(fitted)
		} else {
			sumParts[i] = p.Red(fitted)
		}
	}
	fmt.Fprintf(r.writer, "  %s%s\n", sep, strings.Join(sumParts, sep))

	return nil
}

// renderStacked renders each source in its own bordered box.
// Box borders and title use source color; cell contents use semantic colors.
func (r *CompareRenderer) renderStacked(sources []*hop.TraceResult) error {
	p := r.palette
	common := computeCommonHops(sources)
	boxWidth := r.termWidth - 2 // account for left/right border chars
	if boxWidth < 40 {
		boxWidth = 40
	}
	if boxWidth > 80 {
		boxWidth = 80
	}

	for i, src := range sources {
		name := src.Source
		if name == "" {
			name = fmt.Sprintf("Source %d", i+1)
		}

		var maxRTT time.Duration
		for _, h := range src.Hops {
			if avg := h.AvgRTT(); avg > maxRTT {
				maxRTT = avg
			}
		}

		contentWidth := boxWidth - 4 // padding inside box
		vBar := p.Source(i, "│")

		// Top border with title: ╭─ Name ─────────╮
		title := fmt.Sprintf("─ %s ", name)
		titleWidth := DisplayWidth(title)
		fillLen := boxWidth - titleWidth
		if fillLen < 1 {
			fillLen = 1
		}
		topBorder := "╭" + title + strings.Repeat("─", fillLen) + "╮"
		fmt.Fprintln(r.writer, p.Source(i, topBorder))

		// Content rows
		for _, h := range src.Hops {
			cell := r.formatHopCell(h, contentWidth, maxRTT, common, h.TTL)
			fmt.Fprintf(r.writer, "%s  %s  %s\n", vBar, padRightANSI(cell, contentWidth), vBar)
		}

		// Blank line before summary
		fmt.Fprintf(r.writer, "%s  %s  %s\n", vBar, strings.Repeat(" ", contentWidth), vBar)

		// Summary line
		summaryFitted := FitText(r.formatSummary(src), contentWidth)
		if src.ReachedTarget {
			summaryFitted = p.Green(summaryFitted)
		} else {
			summaryFitted = p.Red(summaryFitted)
		}
		fmt.Fprintf(r.writer, "%s  %s  %s\n", vBar, summaryFitted, vBar)

		// Bottom border: ╰──────────────────╯
		bottomBorder := "╰" + strings.Repeat("─", boxWidth) + "╯"
		fmt.Fprintln(r.writer, p.Source(i, bottomBorder))

		if i < len(sources)-1 {
			fmt.Fprintln(r.writer)
		}
	}

	return nil
}

// formatHopCell formats a single hop within a column of exact visible width colWidth.
func (r *CompareRenderer) formatHopCell(h *hop.Hop, colWidth int, maxRTT time.Duration, common map[int]map[string]int, ttl int) string {
	p := r.palette
	if h == nil {
		return strings.Repeat(" ", colWidth)
	}

	allTO := true
	for _, pr := range h.Probes {
		if !pr.Timeout {
			allTO = false
			break
		}
	}
	if allTO {
		return p.Dim(FitText("* * *", colWidth))
	}

	ip := h.PrimaryIP()
	if ip == nil {
		return p.Dim(FitText("* * *", colWidth))
	}

	host := ip.String()
	if h.Enrichment.Hostname != "" {
		host = h.Enrichment.Hostname
	}

	isCommon := false
	if ipCounts, ok := common[ttl]; ok {
		if count, ok := ipCounts[ip.String()]; ok && count >= 2 {
			isCommon = true
		}
	}
	if isCommon {
		host = "◉ " + host
	}

	asnTag := ""
	if h.Enrichment.ASN > 0 {
		asnTag = fmt.Sprintf("AS%d", h.Enrichment.ASN)
	} else if h.Enrichment.ASOrg != "" {
		asnTag = h.Enrichment.ASOrg
		if DisplayWidth(asnTag) > 10 {
			asnTag = strings.TrimRight(FitText(asnTag, 10), " ")
		}
	}

	rtt := h.AvgRTT()
	rttPlain := formatRTT(rtt) + " " + string(rttSparkChar(rtt, maxRTT))
	rttStyled := p.StyleRTT(rtt, rttPlain)
	rttW := DisplayWidth(rttPlain)

	hostAsnW := colWidth - rttW - 1
	if hostAsnW < 4 {
		hostAsnW = 4
	}

	var hostAsnStyled string
	if asnTag != "" {
		asnW := DisplayWidth(asnTag)
		hostMax := hostAsnW - asnW - 1
		if hostMax >= 5 {
			hFitted := FitText(host, hostMax)
			if isCommon {
				hFitted = p.Bold(hFitted)
			}
			hostAsnStyled = hFitted + " " + p.Dim(asnTag)
		} else {
			hFitted := FitText(host, hostAsnW)
			if isCommon {
				hFitted = p.Bold(hFitted)
			}
			hostAsnStyled = hFitted
		}
	} else {
		hFitted := FitText(host, hostAsnW)
		if isCommon {
			hFitted = p.Bold(hFitted)
		}
		hostAsnStyled = hFitted
	}

	return padRightANSI(hostAsnStyled+" "+rttStyled, colWidth)
}

// computeCommonHops returns TTL -> IP -> count map across all sources.
func computeCommonHops(sources []*hop.TraceResult) map[int]map[string]int {
	result := make(map[int]map[string]int)

	for _, src := range sources {
		for _, h := range src.Hops {
			ip := h.PrimaryIP()
			if ip == nil {
				continue
			}
			if result[h.TTL] == nil {
				result[h.TTL] = make(map[string]int)
			}
			result[h.TTL][ip.String()]++
		}
	}

	return result
}

// rttSparkChar returns a sparkline character proportional to rtt relative to maxRTT.
func rttSparkChar(rtt, maxRTT time.Duration) rune {
	if maxRTT == 0 || rtt == 0 {
		return sparkChars[0]
	}
	idx := int(float64(rtt) / float64(maxRTT) * float64(len(sparkChars)-1))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sparkChars) {
		idx = len(sparkChars) - 1
	}
	return sparkChars[idx]
}

// formatRTT formats a duration as milliseconds.
func formatRTT(d time.Duration) string {
	if d == 0 {
		return "*"
	}
	ms := float64(d) / float64(time.Millisecond)
	return fmt.Sprintf("%.1fms", ms)
}

// formatSummary creates a summary string for a trace result.
func (r *CompareRenderer) formatSummary(tr *hop.TraceResult) string {
	prefix := "✓"
	status := "reached"
	if !tr.ReachedTarget {
		prefix = "✕"
		status = "not reached"
	}
	return fmt.Sprintf("%s %s, %s", prefix, pluralize(tr.TotalHops(), "hop", "hops"), status)
}
