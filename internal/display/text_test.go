package display

import (
	"testing"
	"unicode/utf8"
)

func TestFitText(t *testing.T) {
	tests := []struct {
		name  string
		input string
		width int
		want  string
	}{
		{"zero width", "abc", 0, ""},
		{"negative width", "abc", -2, ""},
		{"exact ascii", "hello", 5, "hello"},
		{"pad ascii", "hi", 5, "hi   "},
		{"truncate ascii", "abcdefgh", 6, "abc..."},
		{"pad accent", "São Paulo", 12, "São Paulo   "},
		{"exact accent", "São Paulo", 9, "São Paulo"},
		{"truncate accent", "São Paulo", 6, "São..."},
		{"truncate accent narrow", "São Paulo", 5, "Sã..."},
		{"pad cjk", "東京", 6, "東京  "},
		{"exact cjk", "東京", 4, "東京"},
		{"truncate cjk ellipsis", "東京大阪", 6, "東... "},
		{"truncate cjk odd", "東京大阪", 5, "東..."},
		{"truncate cjk width 3", "東京", 3, "東 "},
		{"truncate cjk width 2", "東京", 2, "東"},
		{"truncate cjk width 1", "東京", 1, " "},
		{"mixed wide boundary", "a東", 2, "a "},
		{"pad arrow", "a→b", 6, "a→b   "},
		{"truncate arrow", "a→b→c→d", 5, "a→..."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FitText(tt.input, tt.width)
			if !utf8.ValidString(got) {
				t.Fatalf("FitText(%q, %d) produced invalid UTF-8: %q", tt.input, tt.width, got)
			}
			wantWidth := tt.width
			if wantWidth < 0 {
				wantWidth = 0
			}
			if w := DisplayWidth(got); w != wantWidth {
				t.Errorf("DisplayWidth(FitText(%q, %d)) = %d, want %d (got %q)", tt.input, tt.width, w, wantWidth, got)
			}
			if got != tt.want {
				t.Errorf("FitText(%q, %d) = %q, want %q", tt.input, tt.width, got, tt.want)
			}
		})
	}
}

func TestDisplayWidth_StripsANSIAndMeasuresWideRunes(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantPlain string
		wantWidth int
	}{
		{"plain ascii", "gtrace", "gtrace", 6},
		{"sgr color", "\x1b[32m12.3ms\x1b[0m", "12.3ms", 6},
		{"bold red sgr", "\x1b[1;31m25.0%\x1b[0m", "25.0%", 5},
		{"wide cjk with ansi", "\x1b[36m東京\x1b[0m", "東京", 4},
		{"combining mark", "e\u0301", "e\u0301", 1},
		{"box drawing and spark", "─│▁█◉●", "─│▁█◉●", 6},
		{"mixed ansi segments", "\x1b[1mgtrace\x1b[0m  \x1b[36m8.8.8.8\x1b[0m", "gtrace  8.8.8.8", 15},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := StripANSI(tt.input); got != tt.wantPlain {
				t.Errorf("StripANSI(%q) = %q, want %q", tt.input, got, tt.wantPlain)
			}
			if got := DisplayWidth(tt.input); got != tt.wantWidth {
				t.Errorf("DisplayWidth(%q) = %d, want %d", tt.input, got, tt.wantWidth)
			}
		})
	}
}

func TestFitTextEllipsis(t *testing.T) {
	tests := []struct {
		name  string
		input string
		width int
		want  string
	}{
		{"zero width", "abc", 0, ""},
		{"negative width", "abc", -1, ""},
		{"exact ascii", "hello", 5, "hello"},
		{"pad ascii", "hi", 5, "hi   "},
		{"truncate ascii", "abcdefgh", 5, "abcd…"},
		{"truncate width 2", "abcdef", 2, "a…"},
		{"truncate width 1 ascii", "abcdef", 1, "a"},
		{"truncate width 1 cjk", "東京", 1, " "},
		{"truncate cjk exact", "東京大阪", 5, "東京…"},
		{"truncate cjk pad", "東京大阪", 4, "東… "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FitTextEllipsis(tt.input, tt.width)
			if !utf8.ValidString(got) {
				t.Fatalf("FitTextEllipsis(%q, %d) produced invalid UTF-8: %q", tt.input, tt.width, got)
			}
			wantW := tt.width
			if wantW < 0 {
				wantW = 0
			}
			if w := DisplayWidth(got); w != wantW {
				t.Errorf("DisplayWidth(FitTextEllipsis(%q, %d)) = %d, want %d (got %q)", tt.input, tt.width, w, wantW, got)
			}
			if got != tt.want {
				t.Errorf("FitTextEllipsis(%q, %d) = %q, want %q", tt.input, tt.width, got, tt.want)
			}
		})
	}
}
