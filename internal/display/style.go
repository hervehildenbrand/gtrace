package display

import (
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/term"
)

const (
	defaultTermWidth  = 80
	defaultTermHeight = 24
	minTermWidth      = 40
)

// Sparkline characters (from low to high).
var sparkChars = []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

var sourceANSICodes = []string{"36", "33", "35", "32", "34", "31"}

var colorDisabled atomic.Bool

// DisableColors disables ANSI color output across display renderers.
func DisableColors() {
	SetColorsEnabled(false)
}

// SetColorsEnabled sets the process-wide color enablement flag.
func SetColorsEnabled(enabled bool) {
	colorDisabled.Store(!enabled)
}

// ColorsEnabled reports whether process-wide ANSI color output is allowed.
func ColorsEnabled() bool {
	return !colorDisabled.Load()
}

// ShouldColor reports whether ANSI colors should be emitted for w.
// It disables color on explicit opt-out, process-wide DisableColors, NO_COLOR,
// TERM=dumb, or non-TTY writers.
func ShouldColor(w io.Writer, noColor bool) bool {
	if noColor || !ColorsEnabled() {
		return false
	}
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// TermSize returns the terminal (width, height) for w, defaulting to 80x24
// when w is not a TTY or size lookup fails. Width is floored at 40.
func TermSize(w io.Writer) (width, height int) {
	f, ok := w.(interface{ Fd() uintptr })
	if !ok {
		return defaultTermWidth, defaultTermHeight
	}
	fd := int(f.Fd())
	if !term.IsTerminal(fd) {
		return defaultTermWidth, defaultTermHeight
	}
	tw, th, err := term.GetSize(fd)
	if err != nil || tw <= 0 || th <= 0 {
		return defaultTermWidth, defaultTermHeight
	}
	if tw < minTermWidth {
		tw = minTermWidth
	}
	return tw, th
}

// TermWidth returns the terminal column width for w, defaulting to 80.
func TermWidth(w io.Writer) int {
	tw, _ := TermSize(w)
	return tw
}

// Palette renders terminal-native ANSI 16 semantic styles.
type Palette struct {
	Enabled bool
}

// NewPalette returns a Palette with ANSI output enabled or disabled.
func NewPalette(enabled bool) Palette {
	return Palette{Enabled: enabled}
}

// DefaultPalette returns a Palette reflecting the current process-wide color flag.
func DefaultPalette() Palette {
	return Palette{Enabled: ColorsEnabled()}
}

func (p Palette) wrap(code, s string) string {
	if !p.Enabled || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p Palette) Bold(s string) string    { return p.wrap("1", s) }
func (p Palette) Dim(s string) string     { return p.wrap("2", s) }
func (p Palette) Cyan(s string) string    { return p.wrap("36", s) }
func (p Palette) Green(s string) string   { return p.wrap("32", s) }
func (p Palette) Yellow(s string) string  { return p.wrap("33", s) }
func (p Palette) Red(s string) string     { return p.wrap("31", s) }
func (p Palette) RedBold(s string) string { return p.wrap("1;31", s) }
func (p Palette) Magenta(s string) string { return p.wrap("35", s) }

// Rule returns a dim horizontal rule of width box-drawing dashes.
func (p Palette) Rule(width int) string {
	if width <= 0 {
		return ""
	}
	return p.Dim(strings.Repeat("─", width))
}

// Source styles s using a deterministic ANSI 16 color for source index idx.
func (p Palette) Source(idx int, s string) string {
	n := len(sourceANSICodes)
	i := ((idx % n) + n) % n
	return p.wrap(sourceANSICodes[i], s)
}

// StyleRTT colors latency text using semantic thresholds:
// <50ms green, 50-150ms yellow, >=150ms red.
func (p Palette) StyleRTT(d time.Duration, s string) string {
	switch {
	case d >= 150*time.Millisecond:
		return p.Red(s)
	case d >= 50*time.Millisecond:
		return p.Yellow(s)
	default:
		return p.Green(s)
	}
}

// StyleLoss colors packet loss text semantically:
// all-timeout red, 0% dim, rate-limited yellow, 1-10% yellow, >10% bold red.
func (p Palette) StyleLoss(loss float64, rateLimited, allTimeout bool, s string) string {
	switch {
	case allTimeout:
		return p.Red(s)
	case loss <= 0:
		return p.Dim(s)
	case rateLimited:
		return p.Yellow(s)
	case loss > 10:
		return p.RedBold(s)
	default:
		return p.Yellow(s)
	}
}

// StyleTag colors diagnostic chips consistently across renderers.
func (p Palette) StyleTag(tag string) string {
	return p.styleTagAs(tag, tag)
}

func (p Palette) styleTagAs(rawTag, displayText string) string {
	switch {
	case strings.HasPrefix(rawTag, "MPLS"):
		return p.Magenta(displayText)
	case rawTag == "NAT" || strings.HasPrefix(rawTag, "!") || strings.HasPrefix(rawTag, "[!") || strings.HasSuffix(rawTag, "!") || strings.Contains(rawTag, "blackhole"):
		return p.Red(displayText)
	case strings.HasPrefix(rawTag, "ECMP") || rawTag == "RL?" || rawTag == "FLAP" || rawTag == "^TTL":
		return p.Yellow(displayText)
	default:
		return p.Dim(displayText)
	}
}

// RenderHeader formats a single-line header with left and optional right-aligned status
// without exceeding width terminal cells.
func RenderHeader(p Palette, leftPlain, leftStyled, rightPlain, rightStyled string, width int) string {
	if rightPlain == "" {
		if width > 0 && DisplayWidth(leftPlain) > width {
			return strings.TrimRight(FitTextEllipsis(leftPlain, width), " ")
		}
		return leftStyled
	}
	if width <= 0 {
		return leftStyled + "  " + rightStyled
	}
	lw := DisplayWidth(leftPlain)
	rw := DisplayWidth(rightPlain)
	if lw+2+rw <= width {
		return leftStyled + strings.Repeat(" ", width-lw-rw) + rightStyled
	}
	if lw+1+rw <= width {
		return leftStyled + " " + rightStyled
	}
	if rw+2 < width {
		avail := width - rw - 1
		return strings.TrimRight(FitTextEllipsis(leftPlain, avail), " ") + " " + rightStyled
	}
	return strings.TrimRight(FitTextEllipsis(leftPlain+" "+rightPlain, width), " ")
}
