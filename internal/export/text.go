package export

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// TextExporter exports trace results to human-readable text format.
type TextExporter struct{}

// NewTextExporter creates a new text exporter.
func NewTextExporter() *TextExporter {
	return &TextExporter{}
}

type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) printf(format string, a ...any) {
	if ew.err == nil {
		_, ew.err = fmt.Fprintf(ew.w, format, a...)
	}
}

func (ew *errWriter) println(a ...any) {
	if ew.err == nil {
		_, ew.err = fmt.Fprintln(ew.w, a...)
	}
}

// Export writes the trace result as text to the writer.
func (e *TextExporter) Export(w io.Writer, tr *hop.TraceResult) error {
	return e.exportAll(w, []*hop.TraceResult{tr})
}

func (e *TextExporter) exportAll(w io.Writer, traces []*hop.TraceResult) error {
	ew := &errWriter{w: w}
	for i, tr := range traces {
		if i > 0 {
			ew.println()
		}
		e.writeTrace(ew, tr)
	}
	return ew.err
}

func (e *TextExporter) writeTrace(ew *errWriter, tr *hop.TraceResult) {
	// Header
	ew.printf("Traceroute to %s (%s)\n", tr.Target, tr.TargetIP)
	ew.printf("Protocol: %s\n", tr.Protocol)
	if tr.Source != "" {
		ew.printf("Source: %s\n", tr.Source)
	}
	ew.println(strings.Repeat("=", 70))
	ew.println()

	// Hops
	for _, h := range tr.Hops {
		e.writeHop(ew, h)
	}

	// Summary
	ew.println()
	ew.println(strings.Repeat("=", 70))
	if tr.ReachedTarget {
		ew.printf("Target reached in %d hops\n", tr.TotalHops())
	} else {
		ew.printf("Target not reached (%d hops)\n", tr.TotalHops())
	}
	if tr.PathMTU > 0 {
		ew.printf("Path MTU: %d\n", tr.PathMTU)
	}
	if !tr.StartTime.IsZero() && !tr.EndTime.IsZero() {
		ew.printf("Duration: %v\n", tr.EndTime.Sub(tr.StartTime).Round(time.Millisecond))
	}
}

func mtuTag(h *hop.Hop) string {
	if h.MTU <= 0 {
		return ""
	}
	if h.MTUBlackhole {
		return fmt.Sprintf(" [MTU:%d blackhole]", h.MTU)
	}
	return fmt.Sprintf(" [MTU:%d]", h.MTU)
}

func (e *TextExporter) writeHop(ew *errWriter, h *hop.Hop) {
	ip := h.PrimaryIP()
	if ip == nil {
		ew.printf("%2d  * * * (no response)%s\n", h.TTL, mtuTag(h))
		return
	}

	// IP and hostname
	line := fmt.Sprintf("%2d  %s", h.TTL, ip.String())
	if h.Enrichment.Hostname != "" {
		line += fmt.Sprintf(" (%s)", h.Enrichment.Hostname)
	}

	// ASN info
	if h.Enrichment.ASN > 0 {
		line += fmt.Sprintf(" [AS%d %s]", h.Enrichment.ASN, h.Enrichment.ASOrg)
	}

	line += mtuTag(h)
	ew.println(line)

	// Timings
	var timings []string
	for _, p := range h.Probes {
		if p.Timeout {
			timings = append(timings, "*")
		} else {
			ms := float64(p.RTT) / float64(time.Millisecond)
			timings = append(timings, fmt.Sprintf("%.2fms", ms))
		}
	}
	ew.printf("    RTT: %s (avg: %.2fms, loss: %.1f%%)\n",
		strings.Join(timings, " "),
		float64(h.AvgRTT())/float64(time.Millisecond),
		h.LossPercent())

	// MPLS labels
	for _, m := range h.MPLS {
		ew.printf("    MPLS: %s\n", m.String())
	}

	// Geo info
	if h.Enrichment.City != "" || h.Enrichment.Country != "" {
		geo := []string{}
		if h.Enrichment.City != "" {
			geo = append(geo, h.Enrichment.City)
		}
		if h.Enrichment.Country != "" {
			geo = append(geo, h.Enrichment.Country)
		}
		ew.printf("    Geo: %s\n", strings.Join(geo, ", "))
	}
}
