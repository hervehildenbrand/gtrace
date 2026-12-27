package display

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// FitText truncates or pads s to exact terminal cell width without splitting UTF-8.
// When truncating to a width greater than 3, it appends "...".
func FitText(s string, width int) string {
	if width <= 0 {
		return ""
	}
	w := lipgloss.Width(s)
	if w == width {
		return s
	}
	if w < width {
		return s + strings.Repeat(" ", width-w)
	}

	suffix := ""
	budget := width
	if width > 3 {
		suffix = "..."
		budget = width - 3
	}

	var b strings.Builder
	cur := 0
	for _, r := range s {
		nw := lipgloss.Width(b.String() + string(r))
		if nw > budget {
			break
		}
		b.WriteRune(r)
		cur = nw
	}
	b.WriteString(suffix)
	cur += lipgloss.Width(suffix)
	if cur < width {
		b.WriteString(strings.Repeat(" ", width-cur))
	}
	return b.String()
}
