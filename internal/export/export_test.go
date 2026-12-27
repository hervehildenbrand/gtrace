package export

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

type failingWriter struct {
	err error
}

func (f failingWriter) Write(_ []byte) (int, error) {
	return 0, f.err
}

func TestValidateFormat(t *testing.T) {
	for _, f := range []Format{FormatJSON, FormatCSV, FormatText, "txt"} {
		if err := ValidateFormat(f); err != nil {
			t.Errorf("ValidateFormat(%q) unexpected error: %v", f, err)
		}
	}
	for _, f := range []Format{"xml", "yaml", "invalid", ""} {
		if err := ValidateFormat(f); err == nil {
			t.Errorf("ValidateFormat(%q) expected error, got nil", f)
		}
	}
}

func TestNewExporter_TxtAlias(t *testing.T) {
	exp, err := NewExporter("txt")
	if err != nil {
		t.Fatalf("NewExporter(\"txt\") returned error: %v", err)
	}
	if exp == nil {
		t.Error("expected non-nil exporter for 'txt' format")
	}
}

func TestNewExporter_TextFormat(t *testing.T) {
	exp, err := NewExporter(FormatText)
	if err != nil {
		t.Fatalf("NewExporter(FormatText) returned error: %v", err)
	}
	if exp == nil {
		t.Error("expected non-nil exporter for 'text' format")
	}
}

func TestNewExporter_UnsupportedFormat(t *testing.T) {
	_, err := NewExporter("invalid")
	if err == nil {
		t.Error("expected error for unsupported format")
	}
}

func TestDetectFormat_TxtExtension(t *testing.T) {
	f := DetectFormat("output.txt")
	if f != FormatText {
		t.Errorf("expected FormatText for .txt extension, got %q", f)
	}
}

func createMultiTestTraces() (*hop.TraceResult, *hop.TraceResult) {
	tr1 := hop.NewTraceResult("example.com", "203.0.113.10")
	tr1.Protocol = "icmp"
	tr1.Source = "Local"
	tr1.PathMTU = 1400
	tr1.ReachedTarget = true
	h1 := hop.NewHop(1)
	h1.AddProbe(net.ParseIP("192.0.2.1"), 2*time.Millisecond)
	h1.MTU = 1400
	h1.MTUBlackhole = true
	tr1.AddHop(h1)

	tr2 := hop.NewTraceResult("example.com", "203.0.113.10")
	tr2.Protocol = "icmp"
	tr2.Source = "Paris, FR, OVH SAS"
	tr2.ReachedTarget = true
	h2 := hop.NewHop(1)
	h2.AddProbe(net.ParseIP("198.51.100.1"), 4*time.Millisecond)
	h2.MTU = 1500
	tr2.AddHop(h2)

	return tr1, tr2
}

func TestExportToFile_SingleTrace_ShapeUnchanged(t *testing.T) {
	tr := createTestTrace()
	tr.Source = "Local"
	path := filepath.Join(t.TempDir(), "single.json")

	if err := ExportToFile(path, FormatJSON, tr); err != nil {
		t.Fatalf("ExportToFile failed: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if _, hasTraces := raw["traces"]; hasTraces {
		t.Errorf("single-trace JSON must not wrap in 'traces': %s", string(data))
	}
	for _, key := range []string{"target", "targetIP", "hops"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("single-trace JSON missing key %q: %s", key, string(data))
		}
	}

	var out ExportedTrace
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("Unmarshal ExportedTrace failed: %v", err)
	}
	if out.Target != "google.com" || len(out.Hops) != 2 || out.Source != "Local" {
		t.Errorf("unexpected ExportedTrace: %+v", out)
	}
}

func TestExportToFile_MultipleTraces(t *testing.T) {
	tr1, tr2 := createMultiTestTraces()
	dir := t.TempDir()

	t.Run("json", func(t *testing.T) {
		path := filepath.Join(dir, "multi.json")
		if err := ExportToFile(path, FormatJSON, tr1, tr2); err != nil {
			t.Fatalf("ExportToFile(json) failed: %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		var out struct {
			Traces []ExportedTrace `json:"traces"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if len(out.Traces) != 2 {
			t.Fatalf("got %d traces, want 2: %s", len(out.Traces), string(data))
		}
		if out.Traces[0].Source != tr1.Source || out.Traces[1].Source != tr2.Source {
			t.Errorf("sources = [%q, %q], want [%q, %q]",
				out.Traces[0].Source, out.Traces[1].Source, tr1.Source, tr2.Source)
		}
	})

	t.Run("csv", func(t *testing.T) {
		path := filepath.Join(dir, "multi.csv")
		if err := ExportToFile(path, FormatCSV, tr1, tr2); err != nil {
			t.Fatalf("ExportToFile(csv) failed: %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		records, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
		if err != nil {
			t.Fatalf("invalid CSV: %v", err)
		}
		if len(records) != 3 {
			t.Fatalf("got %d CSV rows, want 3 (1 header + 2 hops): %v", len(records), records)
		}
		wantHeader := []string{
			"ttl", "ip", "hostname", "asn", "as_org",
			"country", "city", "avg_rtt_ms", "loss_percent",
			"mtu", "mtu_blackhole", "source",
		}
		if !reflect.DeepEqual(records[0], wantHeader) {
			t.Errorf("header = %v, want %v", records[0], wantHeader)
		}
		if records[1][9] != "1400" || records[1][10] != "true" || records[1][11] != tr1.Source {
			t.Errorf("row 1 mtu/blackhole/source = %v, want [1400 true %s]", records[1][9:], tr1.Source)
		}
		if records[2][9] != "1500" || records[2][10] != "false" || records[2][11] != tr2.Source {
			t.Errorf("row 2 mtu/blackhole/source = %v, want [1500 false %s]", records[2][9:], tr2.Source)
		}
	})

	t.Run("text", func(t *testing.T) {
		path := filepath.Join(dir, "multi.txt")
		if err := ExportToFile(path, FormatText, tr1, tr2); err != nil {
			t.Fatalf("ExportToFile(text) failed: %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		content := string(data)
		for _, want := range []string{
			"Source: Local",
			"Source: Paris, FR, OVH SAS",
			"192.0.2.1",
			"198.51.100.1",
		} {
			if !strings.Contains(content, want) {
				t.Errorf("text export missing %q:\n%s", want, content)
			}
		}
	})
}

func TestText_ShowsMTU(t *testing.T) {
	tr := hop.NewTraceResult("example.com", "203.0.113.10")
	tr.Protocol = "icmp"
	tr.PathMTU = 1400
	tr.ReachedTarget = true

	h1 := hop.NewHop(1)
	h1.AddProbe(net.ParseIP("192.0.2.1"), 2*time.Millisecond)
	h1.MTU = 1500
	tr.AddHop(h1)

	h2 := hop.NewHop(2)
	h2.AddProbe(net.ParseIP("198.51.100.2"), 5*time.Millisecond)
	h2.MTU = 1400
	h2.MTUBlackhole = true
	tr.AddHop(h2)

	h3 := hop.NewHop(3)
	h3.AddTimeout()
	h3.MTU = 1400
	h3.MTUBlackhole = true
	tr.AddHop(h3)

	var sb strings.Builder
	if err := NewTextExporter().Export(&sb, tr); err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	out := sb.String()
	for _, want := range []string{
		"[MTU:1500]",
		"[MTU:1400 blackhole]",
		"Path MTU: 1400",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "[MTU:1400 blackhole]") != 2 {
		t.Errorf("expected blackhole marker on both responding and silent hops:\n%s", out)
	}
}

func TestExporters_WriteError(t *testing.T) {
	tr := createTestTrace()
	boom := errors.New("disk full")
	w := failingWriter{err: boom}

	exporters := []struct {
		name string
		exp  Exporter
	}{
		{"json", NewJSONExporter()},
		{"csv", NewCSVExporter()},
		{"text", NewTextExporter()},
	}

	for _, tc := range exporters {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.exp.Export(w, tr)
			if err == nil {
				t.Fatalf("%s exporter returned nil error on failing writer", tc.name)
			}
			if !errors.Is(err, boom) {
				t.Errorf("%s exporter error = %v, want wrapped %v", tc.name, err, boom)
			}
		})
	}
}

func TestExportToFile_NilTrace(t *testing.T) {
	sentinel := filepath.Join(t.TempDir(), "existing.json")
	const wantContent = "keep-me-intact"
	if err := os.WriteFile(sentinel, []byte(wantContent), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	tr := createTestTrace()
	cases := []struct {
		name   string
		format Format
		traces []*hop.TraceResult
	}{
		{"no traces", FormatJSON, nil},
		{"single nil", FormatJSON, []*hop.TraceResult{nil}},
		{"second nil", FormatJSON, []*hop.TraceResult{tr, nil}},
		{"invalid format", "xml", []*hop.TraceResult{tr}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ExportToFile(sentinel, tc.format, tc.traces...); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			got, err := os.ReadFile(sentinel)
			if err != nil {
				t.Fatalf("ReadFile failed: %v", err)
			}
			if string(got) != wantContent {
				t.Errorf("sentinel file changed to %q, want %q", string(got), wantContent)
			}
		})
	}
}
