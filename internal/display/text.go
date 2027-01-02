package display

import (
	"strings"
	"unicode"

	"golang.org/x/text/width"
)

// StripANSI removes ANSI CSI escape sequences from s.
func StripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) {
				c := s[i]
				i++
				if c >= 0x40 && c <= 0x7E {
					break
				}
			}
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func runeCellWidth(r rune) int {
	if r < 0x20 || r == 0x7f {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	default:
		return 1
	}
}

// DisplayWidth returns the visible terminal cell width of s after stripping ANSI escapes.
func DisplayWidth(s string) int {
	plain := StripANSI(s)
	total := 0
	for _, r := range plain {
		total += runeCellWidth(r)
	}
	return total
}

func fitTextWithSuffix(s string, w int, suffix string, minWidthForSuffix int) string {
	if w <= 0 {
		return ""
	}
	curW := DisplayWidth(s)
	if curW == w {
		return s
	}
	if curW < w {
		return s + strings.Repeat(" ", w-curW)
	}

	useSuffix := ""
	suffixW := 0
	budget := w
	if w >= minWidthForSuffix {
		useSuffix = suffix
		suffixW = DisplayWidth(suffix)
		budget = w - suffixW
	}

	var b strings.Builder
	cur := 0
	for _, r := range s {
		rw := runeCellWidth(r)
		if cur+rw > budget {
			break
		}
		b.WriteRune(r)
		cur += rw
	}
	b.WriteString(useSuffix)
	cur += suffixW
	if cur < w {
		b.WriteString(strings.Repeat(" ", w-cur))
	}
	return b.String()
}

// FitText truncates or pads s to exact terminal cell width without splitting UTF-8.
// When truncating to a width greater than 3, it appends "...".
func FitText(s string, width int) string {
	return fitTextWithSuffix(s, width, "...", 4)
}

// FitTextEllipsis truncates or pads s to exact terminal cell width using a single-cell "…"
// when truncating to a width greater than 1.
func FitTextEllipsis(s string, width int) string {
	return fitTextWithSuffix(s, width, "…", 2)
}
