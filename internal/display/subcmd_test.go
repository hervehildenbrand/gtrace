package display

import (
	"strings"
	"testing"
)

func TestRenderSubcmdHeader_WidthAndPalette(t *testing.T) {
	plain := NewPalette(false)
	out := RenderSubcmdHeader(plain, "info", "8.8.8.8", "dns.google", "ok", 58)
	if strings.Contains(out, "\x1b[") {
		t.Errorf("disabled palette emitted ANSI: %q", out)
	}
	lines := strings.Split(out, "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines (header + rule), got %d: %q", len(lines), out)
	}
	if !strings.Contains(lines[0], "gtrace info") || !strings.Contains(lines[0], "8.8.8.8") || !strings.Contains(lines[0], "ok") {
		t.Errorf("unexpected header line: %q", lines[0])
	}
	if got := DisplayWidth(lines[0]); got > 58 {
		t.Errorf("header DisplayWidth = %d > 58: %q", got, lines[0])
	}
	if got := DisplayWidth(lines[1]); got != 58 {
		t.Errorf("rule DisplayWidth = %d, want 58: %q", got, lines[1])
	}

	colored := NewPalette(true)
	cOut := RenderSubcmdHeader(colored, "ping", "8.8.8.8", "Paris, FR", colored.Green("0.0% loss"), 60)
	if !strings.Contains(cOut, "\x1b[1mgtrace ping\x1b[0m") {
		t.Errorf("expected bold brand in colored header: %q", cOut)
	}
	if !strings.Contains(cOut, "\x1b[32m0.0% loss\x1b[0m") {
		t.Errorf("expected green status in colored header: %q", cOut)
	}
	for i, l := range strings.Split(cOut, "\n") {
		if w := DisplayWidth(l); w > 60 {
			t.Errorf("colored line %d DisplayWidth = %d > 60: %q", i, w, l)
		}
	}
}

func TestRenderKVBlock_AlignmentDimLabelsAndEmptyOmission(t *testing.T) {
	fields := []KVField{
		{Label: "IP Address", Value: "8.8.8.8"},
		{Label: "Hostname", Value: ""},
		{Label: "AS Number", Value: "AS15169"},
		{Label: "Prefix", Value: "8.8.8.0/24"},
	}

	plain := RenderKVBlock(NewPalette(false), fields)
	if strings.Contains(plain, "\x1b[") {
		t.Errorf("disabled palette emitted ANSI: %q", plain)
	}
	if strings.Contains(plain, "Hostname") {
		t.Errorf("expected empty-value field omitted, got:\n%s", plain)
	}
	if strings.Contains(plain, " : ") {
		t.Errorf("expected no legacy ' : ' separator, got:\n%s", plain)
	}

	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 non-empty KV lines, got %d:\n%s", len(lines), plain)
	}
	// Values ("8.8.8.8", "AS15169", "8.8.8.0/24") must start at identical column index.
	valCols := []int{
		strings.Index(lines[0], "8.8.8.8"),
		strings.Index(lines[1], "AS15169"),
		strings.Index(lines[2], "8.8.8.0/24"),
	}
	if valCols[0] <= 0 || valCols[0] != valCols[1] || valCols[1] != valCols[2] {
		t.Errorf("KV value columns misaligned: %v\n%s", valCols, plain)
	}

	colored := RenderKVBlock(NewPalette(true), fields)
	if !strings.Contains(colored, "\x1b[2mIP Address\x1b[0m") {
		t.Errorf("expected dim label in colored KV block: %q", colored)
	}
}
