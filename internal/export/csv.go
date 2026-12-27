package export

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// CSVExporter exports trace results to CSV format.
type CSVExporter struct{}

// NewCSVExporter creates a new CSV exporter.
func NewCSVExporter() *CSVExporter {
	return &CSVExporter{}
}

// Export writes the trace result as CSV to the writer.
func (e *CSVExporter) Export(w io.Writer, tr *hop.TraceResult) error {
	return e.exportAll(w, []*hop.TraceResult{tr})
}

func (e *CSVExporter) exportAll(w io.Writer, traces []*hop.TraceResult) error {
	writer := csv.NewWriter(w)

	header := []string{
		"ttl", "ip", "hostname", "asn", "as_org",
		"country", "city", "avg_rtt_ms", "loss_percent",
		"mtu", "mtu_blackhole", "source",
	}
	if err := writer.Write(header); err != nil {
		return fmt.Errorf("failed to write header: %w", err)
	}

	for _, tr := range traces {
		for _, h := range tr.Hops {
			if err := writer.Write(e.hopToRow(h, tr.Source)); err != nil {
				return fmt.Errorf("failed to write row: %w", err)
			}
		}
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		return fmt.Errorf("failed to flush csv: %w", err)
	}

	return nil
}

// hopToRow converts a hop to a CSV row.
func (e *CSVExporter) hopToRow(h *hop.Hop, source string) []string {
	ip := ""
	if pip := h.PrimaryIP(); pip != nil {
		ip = pip.String()
	}

	asn := ""
	if h.Enrichment.ASN > 0 {
		asn = fmt.Sprintf("%d", h.Enrichment.ASN)
	}

	mtu := ""
	if h.MTU > 0 {
		mtu = fmt.Sprintf("%d", h.MTU)
	}

	avgRTT := float64(h.AvgRTT()) / float64(time.Millisecond)

	return []string{
		fmt.Sprintf("%d", h.TTL),
		ip,
		h.Enrichment.Hostname,
		asn,
		h.Enrichment.ASOrg,
		h.Enrichment.Country,
		h.Enrichment.City,
		fmt.Sprintf("%.2f", avgRTT),
		fmt.Sprintf("%.2f", h.LossPercent()),
		mtu,
		strconv.FormatBool(h.MTUBlackhole),
		source,
	}
}
