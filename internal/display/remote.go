package display

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/enrich"
	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

const defaultRemoteMTRWidth = 94

// RemoteMTRRenderer formats GlobalPing MTR probe results using the unified gtrace table style.
type RemoteMTRRenderer struct {
	w         io.Writer
	palette   Palette
	termWidth int
}

// NewRemoteMTRRenderer creates a RemoteMTRRenderer with auto-detected ANSI styling.
func NewRemoteMTRRenderer(w io.Writer, noColor bool) *RemoteMTRRenderer {
	tw := TermWidth(w)
	if tw < defaultRemoteMTRWidth {
		tw = defaultRemoteMTRWidth
	}
	return &RemoteMTRRenderer{
		w:         w,
		palette:   NewPalette(ShouldColor(w, noColor)),
		termWidth: tw,
	}
}

// SetPalette overrides the renderer's ANSI palette.
func (r *RemoteMTRRenderer) SetPalette(p Palette) {
	r.palette = p
}

// RenderProbe renders a single GlobalPing MTR probe result with header, rule, and aligned stats table.
func (r *RemoteMTRRenderer) RenderProbe(target string, pr *globalping.MTRProbeResult, tr *hop.TraceResult) {
	if pr == nil {
		return
	}
	p := r.palette
	w := r.termWidth
	if w < minTermWidth {
		w = minTermWidth
	}

	targetIP := pr.Result.ResolvedAddress
	if tr != nil && tr.TargetIP != "" {
		targetIP = tr.TargetIP
	}
	source := ""
	if tr != nil && tr.Source != "" {
		source = tr.Source
	} else {
		source = formatProbeSource(&pr.Probe)
	}

	targetPlain := target
	targetStyled := p.Cyan(target)
	if targetIP != "" && target != targetIP {
		targetPlain = fmt.Sprintf("%s (%s)", target, targetIP)
		targetStyled = target + " " + p.Cyan("("+targetIP+")")
	}

	meta := "GlobalPing MTR"
	if source != "" {
		meta += " · " + source
	}
	leftPlain := fmt.Sprintf("gtrace  %s  %s", targetPlain, meta)
	leftStyled := p.Bold("gtrace") + "  " + targetStyled + "  " + p.Dim(meta)

	hopCount := len(pr.Result.Hops)
	if tr != nil {
		hopCount = tr.TotalHops()
	}
	var rightPlain, rightStyled string
	if tr != nil && tr.ReachedTarget {
		rightPlain = "✓ " + pluralize(hopCount, "hop", "hops")
		rightStyled = p.Green(rightPlain)
	} else {
		rightPlain = "✕ not reached"
		rightStyled = p.Red(rightPlain)
	}

	fmt.Fprintln(r.w, RenderHeader(p, leftPlain, leftStyled, rightPlain, rightStyled, w))
	fmt.Fprintln(r.w, p.Rule(w))

	// #(2) + "  "(2) + Host(hostW) + " "(1) + ASN(8) + " "(1) + Loss%(6) + " "(1) + Snt(4) + " "(1) + Best(6) + " "(1) + Avg(6) + " "(1) + Wrst(6) = 46 + hostW
	const asnW = 8
	hostW := w - 46
	if hostW < 18 {
		hostW = 18
	}
	if hostW > 42 {
		hostW = 42
	}

	fmt.Fprintln(r.w, p.Dim(fmt.Sprintf("%2s  %s %s %6s %4s %6s %6s %6s",
		"#", FitTextEllipsis("Host", hostW), FitTextEllipsis("ASN", asnW), "Loss%", "Snt", "Best", "Avg", "Wrst")))

	parsedTarget := net.ParseIP(targetIP)
	for i, mh := range pr.Result.Hops {
		ttl := i + 1
		if mh.ResolvedAddress != "" {
			var asn uint32
			if len(mh.ASN) > 0 {
				asn = mh.ASN[0]
			}
			r.renderRow(ttl, mh.ResolvedHostname, mh.ResolvedAddress, asn, mh.Stats, parsedTarget, hostW, asnW)
			continue
		}
		if len(mh.Resolvers) > 0 {
			for _, res := range mh.Resolvers {
				r.renderRow(ttl, res.Hostname, res.Address, res.ASN, res.Stats, parsedTarget, hostW, asnW)
			}
			continue
		}
		r.renderTimeoutRow(ttl, mh.Stats, hostW, asnW)
	}
}

func (r *RemoteMTRRenderer) renderRow(ttl int, hostname, addr string, asn uint32, stats globalping.MTRStats, targetIP net.IP, hostW, asnW int) {
	p := r.palette
	ip := net.ParseIP(addr)
	isTarget := ip != nil && targetIP != nil && ip.Equal(targetIP)

	ttlTxt := fmt.Sprintf("%2d", ttl)
	ttlCell := p.Dim(ttlTxt)
	if isTarget {
		ttlCell = p.Cyan(ttlTxt)
	}

	host := addr
	isIPOnly := true
	if hostname != "" && hostname != addr {
		host = hostname
		isIPOnly = false
	}
	fittedHost := FitTextEllipsis(host, hostW)
	var hostCell string
	switch {
	case isIPOnly:
		hostCell = p.Cyan(fittedHost)
	case isTarget:
		hostCell = p.Bold(fittedHost)
	default:
		hostCell = fittedHost
	}

	var asnCell string
	switch {
	case asn > 0:
		asnCell = p.Dim(FitTextEllipsis(fmt.Sprintf("AS%d", asn), asnW))
	case ip != nil && enrich.IsPrivateIP(ip):
		asnCell = p.Dim(FitTextEllipsis("priv", asnW))
	default:
		asnCell = strings.Repeat(" ", asnW)
	}

	allTO := stats.Rcv == 0 && stats.Total > 0
	lossCell := p.StyleLoss(stats.Loss, false, allTO, fmt.Sprintf("%5.1f%%", stats.Loss))
	sntCell := p.Dim(fmt.Sprintf("%4d", stats.Total))

	var bestCell, avgCell, wrstCell string
	if stats.Rcv == 0 {
		bestCell = p.Dim(fmt.Sprintf("%6s", "—"))
		avgCell = p.Dim(fmt.Sprintf("%6s", "—"))
		wrstCell = p.Dim(fmt.Sprintf("%6s", "—"))
	} else {
		bestCell = formatMTRRTT(p, msToDuration(stats.Min), 6)
		avgCell = formatMTRRTT(p, msToDuration(stats.Avg), 6)
		wrstCell = formatMTRRTT(p, msToDuration(stats.Max), 6)
	}

	fmt.Fprintf(r.w, "%s  %s %s %s %s %s %s %s\n",
		ttlCell, hostCell, asnCell, lossCell, sntCell, bestCell, avgCell, wrstCell)
}

func (r *RemoteMTRRenderer) renderTimeoutRow(ttl int, stats globalping.MTRStats, hostW, asnW int) {
	p := r.palette
	ttlCell := p.Dim(fmt.Sprintf("%2d", ttl))
	hostCell := p.Dim(FitTextEllipsis("no response", hostW))
	asnCell := strings.Repeat(" ", asnW)

	loss := stats.Loss
	if stats.Total > 0 && stats.Rcv == 0 && loss == 0 {
		loss = 100
	}
	lossCell := p.StyleLoss(loss, false, stats.Total > 0, fmt.Sprintf("%5.1f%%", loss))
	if stats.Total == 0 {
		lossCell = p.Dim(fmt.Sprintf("%6s", "—"))
	}
	sntCell := p.Dim(fmt.Sprintf("%4d", stats.Total))
	dash := p.Dim(fmt.Sprintf("%6s", "—"))

	fmt.Fprintf(r.w, "%s  %s %s %s %s %s %s %s\n",
		ttlCell, hostCell, asnCell, lossCell, sntCell, dash, dash, dash)
}

func msToDuration(ms float64) time.Duration {
	if ms <= 0 {
		return 0
	}
	return time.Duration(ms * float64(time.Millisecond))
}

func formatProbeSource(probe *globalping.ProbeInfo) string {
	if probe == nil {
		return ""
	}
	var parts []string
	if probe.City != "" {
		parts = append(parts, probe.City)
	}
	if probe.Country != "" {
		parts = append(parts, probe.Country)
	}
	loc := strings.Join(parts, ", ")
	if probe.Network != "" {
		if probe.ASN > 0 {
			return fmt.Sprintf("%s (%s, AS%d)", loc, probe.Network, probe.ASN)
		}
		return fmt.Sprintf("%s (%s)", loc, probe.Network)
	}
	return loc
}
