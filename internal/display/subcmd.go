package display

import (
	"fmt"
	"strings"
)

// KVField represents a single aligned key-value row in subcommand output.
type KVField struct {
	Label string
	Value string
}

// RenderSubcmdHeader renders a unified gtrace <cmd> header line followed by a dim rule.
func RenderSubcmdHeader(p Palette, cmdName, subject, meta, status string, width int) string {
	if width <= 0 {
		width = 64
	}
	if width < minTermWidth {
		width = minTermWidth
	}

	brandPlain := "gtrace"
	if cmdName != "" {
		brandPlain = "gtrace " + cmdName
	}
	brandStyled := p.Bold(brandPlain)

	leftPlainParts := []string{brandPlain}
	leftStyledParts := []string{brandStyled}
	if subject != "" {
		leftPlainParts = append(leftPlainParts, subject)
		leftStyledParts = append(leftStyledParts, p.Cyan(subject))
	}
	if meta != "" {
		leftPlainParts = append(leftPlainParts, meta)
		leftStyledParts = append(leftStyledParts, p.Dim(meta))
	}

	leftPlain := strings.Join(leftPlainParts, "  ")
	leftStyled := strings.Join(leftStyledParts, "  ")
	statusPlain := StripANSI(status)

	hdr := RenderHeader(p, leftPlain, leftStyled, statusPlain, status, width)
	return hdr + "\n" + p.Rule(width)
}

// RenderKVBlock renders non-empty KVFields with aligned dim labels and two-space indentation.
func RenderKVBlock(p Palette, fields []KVField) string {
	filtered := make([]KVField, 0, len(fields))
	maxLabel := 0
	for _, f := range fields {
		if f.Value == "" {
			continue
		}
		filtered = append(filtered, f)
		if w := DisplayWidth(f.Label); w > maxLabel {
			maxLabel = w
		}
	}
	if len(filtered) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range filtered {
		lbl := FitText(f.Label, maxLabel)
		fmt.Fprintf(&b, "  %s  %s\n", p.Dim(lbl), f.Value)
	}
	return b.String()
}
