package export

import (
	"bytes"
	"encoding/csv"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

func TestCSVExporter_Export_ProducesValidCSV(t *testing.T) {
	tr := createTestTrace()
	exporter := NewCSVExporter()

	var buf bytes.Buffer
	err := exporter.Export(&buf, tr)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify it's valid CSV
	reader := csv.NewReader(strings.NewReader(buf.String()))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV: %v", err)
	}
	if len(records) < 2 {
		t.Error("expected at least 2 rows (header + data)")
	}
}

func TestCSV_Columns(t *testing.T) {
	tr := createTestTrace()
	tr.Source = "Local"
	h := hop.NewHop(3)
	h.AddProbe(net.ParseIP("203.0.113.9"), 7*time.Millisecond)
	h.MTU = 1400
	h.MTUBlackhole = true
	tr.AddHop(h)

	var buf bytes.Buffer
	if err := NewCSVExporter().Export(&buf, tr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	records, err := csv.NewReader(strings.NewReader(buf.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV: %v", err)
	}

	wantHeader := []string{
		"ttl", "ip", "hostname", "asn", "as_org",
		"country", "city", "avg_rtt_ms", "loss_percent",
		"mtu", "mtu_blackhole", "source",
	}
	if !reflect.DeepEqual(records[0], wantHeader) {
		t.Fatalf("header = %v, want %v", records[0], wantHeader)
	}

	// Hop 1 has no MTU discovered
	if len(records[1]) != 12 {
		t.Fatalf("row 1 length = %d, want 12: %v", len(records[1]), records[1])
	}
	if records[1][9] != "" || records[1][10] != "false" || records[1][11] != "Local" {
		t.Errorf("row 1 mtu/blackhole/source = %v, want [\"\" false Local]", records[1][9:])
	}

	// Hop 3 has MTU 1400 blackhole
	if records[3][9] != "1400" || records[3][10] != "true" || records[3][11] != "Local" {
		t.Errorf("row 3 mtu/blackhole/source = %v, want [1400 true Local]", records[3][9:])
	}
}

func TestCSVExporter_Export_IncludesHopData(t *testing.T) {
	tr := createTestTrace()
	exporter := NewCSVExporter()

	var buf bytes.Buffer
	_ = exporter.Export(&buf, tr)

	reader := csv.NewReader(strings.NewReader(buf.String()))
	records, _ := reader.ReadAll()

	// Header + 2 hops
	if len(records) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(records))
	}

	// Check first data row (hop 1)
	row1 := records[1]
	if len(row1) != 12 {
		t.Fatalf("expected 12 columns, got %d: %v", len(row1), row1)
	}
	if row1[0] != "1" {
		t.Errorf("expected TTL 1, got %q", row1[0])
	}
	if row1[1] != "192.168.1.1" {
		t.Errorf("expected IP 192.168.1.1, got %q", row1[1])
	}
}

func TestCSVExporter_Export_HandlesTimeouts(t *testing.T) {
	tr := createTestTrace()
	exporter := NewCSVExporter()

	var buf bytes.Buffer
	_ = exporter.Export(&buf, tr)

	// Hop 2 has a timeout, so loss should be > 0
	if !strings.Contains(buf.String(), "33.") { // 1/3 = 33.33%
		t.Error("expected loss percentage to be shown")
	}
}
