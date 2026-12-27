package display

import (
	"testing"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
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
			if w := lipgloss.Width(got); w != wantWidth {
				t.Errorf("lipgloss.Width(FitText(%q, %d)) = %d, want %d (got %q)", tt.input, tt.width, w, wantWidth, got)
			}
			if got != tt.want {
				t.Errorf("FitText(%q, %d) = %q, want %q", tt.input, tt.width, got, tt.want)
			}
		})
	}
}
