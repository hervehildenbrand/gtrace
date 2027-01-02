package display

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func sampleRootHelpDoc() HelpDoc {
	return HelpDoc{
		CommandPath: "",
		Version:     "v0.19.0",
		Summary:     "Modern traceroute with ASN, GeoIP, and live MTR",
		Description: "Run interactive inline live MTR or single-shot traces with ASN, GeoIP, and anomaly detection.",
		Usage: []string{
			"gtrace <target> [targets...] [flags]",
			"gtrace <command> [flags]",
		},
		Commands: []HelpCommand{
			{Name: "info", Short: "Look up IP, ASN, GeoIP, and rDNS"},
			{Name: "dns", Short: "Run DNS lookup from global probes"},
		},
		Groups: []HelpGroup{
			{
				Title: "Probing",
				Flags: []HelpFlag{
					{Short: "4", Long: "ipv4", Usage: "Force IPv4 probing"},
					{Long: "port", ArgType: "int", Usage: "Port for TCP/UDP (80 for TCP, 33434 for UDP)"},
				},
			},
			{
				Title: "Live MTR & Display",
				Flags: []HelpFlag{
					{Long: "simple", Usage: "Single-shot trace output (non-interactive)"},
					{Long: "no-color", Usage: "Disable ANSI colors"},
				},
			},
		},
		Examples: []HelpExample{
			{Command: "gtrace 8.8.8.8", Comment: "Live inline MTR"},
			{Command: "gtrace --simple cloudflare.com", Comment: "Single-shot trace"},
		},
		Footer: "Run 'gtrace <command> --help' for details on a subcommand.",
	}
}

func TestFormatHelp_RootSectionsAndGrouping(t *testing.T) {
	doc := sampleRootHelpDoc()
	got := FormatHelp(doc, NewPalette(false), 80)

	// Header with brand, summary, version, and rule.
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected multi-line output, got %q", got)
	}
	if !strings.Contains(lines[0], "gtrace") || !strings.Contains(lines[0], doc.Summary) || !strings.Contains(lines[0], "v0.19.0") {
		t.Errorf("header line = %q, want gtrace, summary, and v0.19.0", lines[0])
	}
	if !strings.Contains(lines[1], "────") {
		t.Errorf("second line = %q, want horizontal rule", lines[1])
	}

	// Verify ordered sections.
	ordered := []string{
		"Run interactive inline live MTR",
		"anomaly detection.",
		"Usage",
		"gtrace <target> [targets...] [flags]",
		"gtrace <command> [flags]",
		"Commands",
		"info",
		"dns",
		"Probing",
		"Live MTR & Display",
		"Examples",
		"gtrace 8.8.8.8",
		doc.Footer,
	}
	lastIdx := -1
	for _, needle := range ordered {
		idx := strings.Index(got, needle)
		if idx < 0 {
			t.Errorf("output missing %q:\n%s", needle, got)
			continue
		}
		if idx <= lastIdx {
			t.Errorf("section %q appeared out of order (idx=%d <= prev=%d):\n%s", needle, idx, lastIdx, got)
		}
		lastIdx = idx
	}

	// Subcommand header should render "gtrace dns" and omit duplicated description == summary.
	sub := HelpDoc{
		CommandPath: "dns",
		Summary:     "Run DNS lookup from global probes",
		Description: "Run DNS lookup from global probes",
		Usage:       []string{"gtrace dns <domain> [flags]"},
	}
	subGot := FormatHelp(sub, NewPalette(false), 80)
	subLines := strings.Split(strings.TrimSuffix(subGot, "\n"), "\n")
	if !strings.Contains(subLines[0], "gtrace dns") {
		t.Errorf("subcommand header = %q, want gtrace dns", subLines[0])
	}
	if count := strings.Count(subGot, sub.Summary); count != 1 {
		t.Errorf("summary duplicated %d times when Description == Summary:\n%s", count, subGot)
	}
}

func TestFormatHelp_DefaultsAndArgTypes(t *testing.T) {
	doc := HelpDoc{
		CommandPath: "",
		Summary:     "Test defaults",
		Groups: []HelpGroup{
			{
				Title: "Probing",
				Flags: []HelpFlag{
					{Short: "4", Long: "ipv4", Usage: "Force IPv4"},
					{Long: "port", ArgType: "int", Usage: "Port for TCP/UDP", Default: "33434"},
					{Long: "timeout", ArgType: "duration", Usage: "Probe timeout (Default 1s)", Default: "1s"},
					{Long: "protocol", ArgType: "string", Usage: "Protocol to use", Default: ""},
				},
			},
		},
	}

	got := FormatHelp(doc, NewPalette(false), 96)

	for _, want := range []string{
		"-4, --ipv4",
		"      --port int",
		"(default 33434)",
		"--timeout duration",
		"Probe timeout (Default 1s)",
		"--protocol string",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "(default 1s)") {
		t.Errorf("should not append duplicate default when usage already mentions default:\n%s", got)
	}
	if strings.Contains(got, "(default )") {
		t.Errorf("should not append empty default:\n%s", got)
	}
}

func TestFormatHelp_PlainAndColorParity(t *testing.T) {
	doc := sampleRootHelpDoc()
	plain := FormatHelp(doc, NewPalette(false), 80)
	colored := FormatHelp(doc, NewPalette(true), 80)

	if strings.Contains(plain, "\x1b[") {
		t.Errorf("plain help emitted ANSI escape sequences:\n%q", plain)
	}
	if !strings.Contains(colored, "\x1b[") {
		t.Errorf("colored help emitted no ANSI escape sequences:\n%s", colored)
	}
	if stripped := StripANSI(colored); stripped != plain {
		t.Errorf("StripANSI(colored) != plain\n--- plain ---\n%s\n--- stripped ---\n%s", plain, stripped)
	}
}

func TestFormatHelp_NarrowWidthBounds(t *testing.T) {
	longDesc := "Enable detailed network path anomaly diagnostics covering asymmetric routing, TTL manipulation, ICMP rate limiting, and intermediate NAT detection across hops."
	if len(longDesc) < 140 {
		t.Fatalf("test fixture description too short: %d", len(longDesc))
	}

	doc := HelpDoc{
		CommandPath: "",
		Version:     "v0.19.0",
		Summary:     "Modern traceroute with diagnostics",
		Description: longDesc,
		Usage:       []string{"gtrace <target> [targets...] [flags]"},
		Commands: []HelpCommand{
			{Name: "completion", Short: "Generate the autocompletion script for the specified shell"},
		},
		Groups: []HelpGroup{
			{
				Title: "Diagnostics",
				Flags: []HelpFlag{
					{
						Short:   "d",
						Long:    "detect-anomalies",
						ArgType: "string",
						Usage:   longDesc,
						Default: "auto",
					},
					{
						Long:  "no-color",
						Usage: "Disable ANSI colors",
					},
				},
			},
		},
		Examples: []HelpExample{
			{Command: "gtrace --detect-anomalies auto example.com", Comment: "Run diagnostics with a long comment that wraps cleanly"},
			{Command: "gtrace 8.8.8.8", Comment: "Run a quick live inline MTR trace with a long comment to verify aligned wrapping"},
		},
		Footer: "Run 'gtrace <command> --help' for details on a subcommand.",
	}

	for _, width := range []int{40, 52, 80} {
		for _, color := range []bool{false, true} {
			got := FormatHelp(doc, NewPalette(color), width)
			lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
			for i, line := range lines {
				if !utf8.ValidString(line) {
					t.Errorf("width=%d color=%v line %d invalid UTF-8: %q", width, color, i, line)
				}
				if w := DisplayWidth(line); w > width {
					t.Errorf("width=%d color=%v line %d width=%d > %d: %q", width, color, i, w, width, StripANSI(line))
				}
			}

			// Verify no description words were dropped or truncated.
			plain := StripANSI(got)
			for _, word := range strings.Fields(longDesc) {
				if !strings.Contains(plain, word) {
					t.Errorf("width=%d color=%v dropped word %q from wrapped flag description:\n%s", width, color, word, plain)
				}
			}

			// Verify wrapped continuation lines of the flag description are indented.
			foundContinuation := false
			inDiag := false
			for _, line := range lines {
				s := StripANSI(line)
				if s == "Diagnostics" {
					inDiag = true
					continue
				}
				if inDiag && s == "Examples" {
					break
				}
				if inDiag && strings.Contains(s, "manipulation,") {
					foundContinuation = true
					if !strings.HasPrefix(s, "    ") {
						t.Errorf("width=%d color=%v continuation line not indented: %q", width, color, s)
					}
				}
			}
			if !foundContinuation {
				t.Errorf("width=%d color=%v expected wrapped continuation containing 'manipulation,' in Diagnostics:\n%s", width, color, plain)
			}
		}
	}
}

func TestRenderHelp_DisablesColorOnNonTTYBuffer(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	var buf bytes.Buffer
	RenderHelp(&buf, sampleRootHelpDoc(), false)

	got := buf.String()
	if got == "" {
		t.Fatal("RenderHelp wrote empty output")
	}
	if strings.Contains(got, "\x1b[") {
		t.Errorf("RenderHelp emitted ANSI escape sequences on non-TTY buffer:\n%q", got)
	}
	if !strings.Contains(got, "Probing") || !strings.Contains(got, "Live MTR & Display") {
		t.Errorf("RenderHelp missing expected sections:\n%s", got)
	}
}

func TestFormatHelp_EmptyExamplesAndLongGroupTitle(t *testing.T) {
	doc := HelpDoc{
		CommandPath: "",
		Summary:     "Edge cases",
		Groups: []HelpGroup{
			{
				Title: "Very Long Flag Section Title Exceeding Forty Columns Easily",
				Flags: []HelpFlag{{Long: "foo", Usage: "Foo option"}},
			},
		},
		Examples: []HelpExample{
			{Command: "   ", Comment: "ignored blank command"},
		},
	}

	got := FormatHelp(doc, NewPalette(true), 40)
	if strings.Contains(StripANSI(got), "Examples") {
		t.Errorf("whitespace-only Examples should not emit dangling Examples header:\n%s", StripANSI(got))
	}
	for i, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if dw := DisplayWidth(line); dw > 40 {
			t.Errorf("line %d width = %d > 40: %q", i, dw, StripANSI(line))
		}
	}

	// Untrimmed example commands and comments should align using trimmed widths.
	doc2 := HelpDoc{
		Summary: "Trimmed examples",
		Examples: []HelpExample{
			{Command: "   gtrace 8.8.8.8   ", Comment: "  Live trace  "},
			{Command: "gtrace 1.1.1.1", Comment: "Second"},
		},
	}
	got2 := FormatHelp(doc2, NewPalette(false), 80)
	if !strings.Contains(got2, "  gtrace 8.8.8.8  # Live trace") {
		t.Errorf("expected trimmed example alignment, got:\n%s", got2)
	}
}
