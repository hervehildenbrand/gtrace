package display

import (
	"io"
	"strings"
	"unicode/utf8"
)

const (
	maxHelpWidth     = 96
	maxHelpSpecWidth = 28
	minHelpDescWidth = 16
	helpWrapIndent   = 6
)

// HelpFlag describes one CLI flag in structured help output.
type HelpFlag struct {
	Short   string
	Long    string
	ArgType string
	Usage   string
	Default string
}

// HelpGroup groups related flags under a titled section.
type HelpGroup struct {
	Title string
	Flags []HelpFlag
}

// HelpCommand describes an available subcommand.
type HelpCommand struct {
	Name  string
	Short string
}

// HelpExample describes a usage example with an optional comment.
type HelpExample struct {
	Command string
	Comment string
}

// HelpDoc holds all structured content needed to render CLI help without Cobra coupling.
type HelpDoc struct {
	CommandPath string
	Version     string
	Summary     string
	Description string
	Usage       []string
	Commands    []HelpCommand
	Groups      []HelpGroup
	Examples    []HelpExample
	Footer      string
}

type styledWord struct {
	text string
	dim  bool
}

// FormatHelp renders doc using palette p, wrapped to fit within width terminal cells.
func FormatHelp(doc HelpDoc, p Palette, width int) string {
	if width <= 0 {
		width = defaultTermWidth
	}
	if width < minTermWidth {
		width = minTermWidth
	}

	var sections []string

	// Header + rule.
	header := RenderSubcmdHeader(p, doc.CommandPath, "", doc.Summary, p.Dim(doc.Version), width)
	sections = append(sections, header)

	// Description (omit when empty or identical to Summary).
	desc := strings.TrimSpace(doc.Description)
	if desc != "" && desc != strings.TrimSpace(doc.Summary) {
		sections = append(sections, formatDescription(desc, width))
	}

	// Usage.
	if len(doc.Usage) > 0 {
		var lines []string
		lines = append(lines, p.Bold("Usage"))
		for _, u := range doc.Usage {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			wrapped := wrapIndentedPlain(u, 2, 4, width)
			lines = append(lines, wrapped...)
		}
		if len(lines) > 1 {
			sections = append(sections, strings.Join(lines, "\n"))
		}
	}

	// Commands.
	if len(doc.Commands) > 0 {
		sections = append(sections, formatHelpCommands(doc.Commands, p, width))
	}

	// Flag groups (shared aligned spec column across all groups).
	specColWidth := computeFlagSpecWidth(doc.Groups)
	for _, g := range doc.Groups {
		if len(g.Flags) == 0 {
			continue
		}
		sections = append(sections, formatHelpGroup(g, p, width, specColWidth))
	}

	// Examples.
	if len(doc.Examples) > 0 {
		sections = append(sections, formatHelpExamples(doc.Examples, p, width))
	}

	// Footer.
	if footer := strings.TrimSpace(doc.Footer); footer != "" {
		lines := wrapPlain(footer, width)
		for i, l := range lines {
			lines[i] = p.Dim(l)
		}
		sections = append(sections, strings.Join(lines, "\n"))
	}

	return strings.Join(sections, "\n\n") + "\n"
}

// RenderHelp writes formatted CLI help for doc to w, auto-disabling color on non-TTY,
// NO_COLOR, TERM=dumb, or explicit noColor.
func RenderHelp(w io.Writer, doc HelpDoc, noColor bool) {
	width := TermWidth(w)
	if width > maxHelpWidth {
		width = maxHelpWidth
	}
	p := NewPalette(ShouldColor(w, noColor))
	_, _ = io.WriteString(w, FormatHelp(doc, p, width))
}

func formatDescription(desc string, width int) string {
	rawLines := strings.Split(desc, "\n")
	var out []string
	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			out = append(out, "")
			continue
		}
		indent := leadingSpaces(line)
		if indent >= width-minHelpDescWidth {
			indent = 0
		}
		out = append(out, wrapIndentedPlain(trimmed, indent, indent, width)...)
	}
	return strings.Join(out, "\n")
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
			continue
		}
		break
	}
	return n
}

func formatHelpCommands(cmds []HelpCommand, p Palette, width int) string {
	maxName := 0
	for _, c := range cmds {
		if w := DisplayWidth(c.Name); w > maxName {
			maxName = w
		}
	}
	if maxName > 20 {
		maxName = 20
	}

	lines := []string{p.Bold("Commands")}
	inlineCol := 2 + maxName + 2
	canInline := inlineCol+minHelpDescWidth <= width

	for _, c := range cmds {
		nameW := DisplayWidth(c.Name)
		styledName := "  " + p.Cyan(c.Name)
		if nameW+2 > width {
			styledName = clipANSILine(styledName, width)
		}

		if c.Short == "" {
			lines = append(lines, styledName)
			continue
		}

		if canInline && nameW <= maxName {
			pad := strings.Repeat(" ", maxName-nameW)
			descLines := wrapPlain(c.Short, width-inlineCol)
			lines = append(lines, styledName+pad+"  "+descLines[0])
			contIndent := strings.Repeat(" ", inlineCol)
			for _, cont := range descLines[1:] {
				lines = append(lines, contIndent+cont)
			}
			continue
		}

		lines = append(lines, styledName)
		indent := helpWrapIndent
		if canInline {
			indent = inlineCol
		}
		for _, dl := range wrapPlain(c.Short, width-indent) {
			lines = append(lines, strings.Repeat(" ", indent)+dl)
		}
	}
	return strings.Join(lines, "\n")
}

func groupHasShort(flags []HelpFlag) bool {
	for _, f := range flags {
		if f.Short != "" {
			return true
		}
	}
	return false
}

func formatFlagSpec(f HelpFlag, hasShort bool, p Palette) (plain, styled string) {
	lead := "  "
	var name string
	switch {
	case f.Short != "" && f.Long != "":
		name = "-" + f.Short + ", --" + f.Long
	case f.Short != "":
		name = "-" + f.Short
	default:
		if hasShort {
			lead = "      "
		}
		name = "--" + f.Long
	}

	plain = lead + name
	styled = lead + p.Cyan(name)
	if f.ArgType != "" {
		plain += " " + f.ArgType
		styled += " " + p.Dim(f.ArgType)
	}
	return plain, styled
}

func computeFlagSpecWidth(groups []HelpGroup) int {
	maxW := 0
	plain := NewPalette(false)
	for _, g := range groups {
		hasShort := groupHasShort(g.Flags)
		for _, f := range g.Flags {
			spec, _ := formatFlagSpec(f, hasShort, plain)
			if w := DisplayWidth(spec); w > maxW {
				maxW = w
			}
		}
	}
	if maxW > maxHelpSpecWidth {
		maxW = maxHelpSpecWidth
	}
	return maxW
}

func flagDescriptionTokens(f HelpFlag) []styledWord {
	var tokens []styledWord
	for _, w := range strings.Fields(f.Usage) {
		tokens = append(tokens, styledWord{text: w})
	}
	if f.Default != "" && !strings.Contains(strings.ToLower(f.Usage), "default") {
		defText := "(default " + f.Default + ")"
		for _, w := range strings.Fields(defText) {
			tokens = append(tokens, styledWord{text: w, dim: true})
		}
	}
	return tokens
}

func formatHelpGroup(g HelpGroup, p Palette, width, specColWidth int) string {
	lines := []string{p.Bold(g.Title)}
	hasShort := groupHasShort(g.Flags)
	inlineCol := specColWidth + 2
	canInline := inlineCol+minHelpDescWidth <= width

	for _, f := range g.Flags {
		plainSpec, styledSpec := formatFlagSpec(f, hasShort, p)
		specW := DisplayWidth(plainSpec)
		if specW > width {
			styledSpec = clipANSILine(styledSpec, width)
		}

		tokens := flagDescriptionTokens(f)
		if len(tokens) == 0 {
			lines = append(lines, styledSpec)
			continue
		}

		if canInline && specW <= specColWidth {
			descLines := wrapStyledWords(tokens, width-inlineCol, p)
			pad := strings.Repeat(" ", specColWidth-specW)
			lines = append(lines, styledSpec+pad+"  "+descLines[0])
			contIndent := strings.Repeat(" ", inlineCol)
			for _, cont := range descLines[1:] {
				lines = append(lines, contIndent+cont)
			}
			continue
		}

		lines = append(lines, styledSpec)
		indent := helpWrapIndent
		if canInline {
			indent = inlineCol
		}
		descLines := wrapStyledWords(tokens, width-indent, p)
		prefix := strings.Repeat(" ", indent)
		for _, dl := range descLines {
			lines = append(lines, prefix+dl)
		}
	}

	return strings.Join(lines, "\n")
}

func formatHelpExamples(examples []HelpExample, p Palette, width int) string {
	maxCmd := 0
	for _, ex := range examples {
		if ex.Comment == "" {
			continue
		}
		if w := DisplayWidth(ex.Command); w > maxCmd {
			maxCmd = w
		}
	}
	inlineCol := 2 + maxCmd + 2
	canInline := maxCmd > 0 && inlineCol+minHelpDescWidth <= width

	lines := []string{p.Bold("Examples")}
	for _, ex := range examples {
		cmd := strings.TrimSpace(ex.Command)
		comment := strings.TrimSpace(ex.Comment)
		if cmd == "" {
			continue
		}

		cmdW := DisplayWidth(cmd)
		if comment == "" {
			lines = append(lines, wrapIndentedPlain(cmd, 2, 4, width)...)
			continue
		}

		if canInline && cmdW <= maxCmd {
			commentLines := wrapPlain(comment, width-inlineCol-2)
			pad := strings.Repeat(" ", maxCmd-cmdW)
			lines = append(lines, "  "+cmd+pad+"  "+p.Dim("# "+commentLines[0]))
			contIndent := strings.Repeat(" ", inlineCol)
			for _, cont := range commentLines[1:] {
				lines = append(lines, contIndent+p.Dim("  "+cont))
			}
			continue
		}

		lines = append(lines, wrapIndentedPlain(cmd, 2, 4, width)...)
		for i, cl := range wrapPlain(comment, width-6) {
			prefix := "    "
			if i == 0 {
				lines = append(lines, prefix+p.Dim("# "+cl))
			} else {
				lines = append(lines, prefix+p.Dim("  "+cl))
			}
		}
	}
	return strings.Join(lines, "\n")
}

func wrapIndentedPlain(text string, firstIndent, contIndent, width int) []string {
	if firstIndent < 0 {
		firstIndent = 0
	}
	if contIndent < 0 {
		contIndent = 0
	}
	availFirst := width - firstIndent
	if availFirst < 1 {
		availFirst = 1
	}
	if DisplayWidth(text) <= availFirst {
		return []string{strings.Repeat(" ", firstIndent) + text}
	}
	availCont := width - contIndent
	if availCont < 1 {
		availCont = 1
	}

	words := strings.Fields(text)
	var out []string
	var cur strings.Builder
	curW := 0
	first := true
	limit := availFirst

	flush := func() {
		indent := contIndent
		if first {
			indent = firstIndent
			first = false
			limit = availCont
		}
		out = append(out, strings.Repeat(" ", indent)+cur.String())
		cur.Reset()
		curW = 0
	}

	for _, word := range words {
		for _, chunk := range splitLongToken(word, limit) {
			cw := DisplayWidth(chunk)
			if curW == 0 {
				cur.WriteString(chunk)
				curW = cw
				continue
			}
			if curW+1+cw <= limit {
				cur.WriteByte(' ')
				cur.WriteString(chunk)
				curW += 1 + cw
				continue
			}
			flush()
			// Re-split if the continuation line has a smaller width than the first.
			if cw > limit {
				parts := splitLongToken(chunk, limit)
				for idx, part := range parts {
					cur.WriteString(part)
					curW = DisplayWidth(part)
					if idx < len(parts)-1 {
						flush()
					}
				}
			} else {
				cur.WriteString(chunk)
				curW = cw
			}
		}
	}
	if curW > 0 {
		flush()
	}
	return out
}

func wrapPlain(text string, maxWidth int) []string {
	if maxWidth < 1 {
		maxWidth = 1
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{""}
	}
	var out []string
	var cur strings.Builder
	curW := 0
	for _, word := range words {
		for _, chunk := range splitLongToken(word, maxWidth) {
			cw := DisplayWidth(chunk)
			if curW == 0 {
				cur.WriteString(chunk)
				curW = cw
				continue
			}
			if curW+1+cw <= maxWidth {
				cur.WriteByte(' ')
				cur.WriteString(chunk)
				curW += 1 + cw
				continue
			}
			out = append(out, cur.String())
			cur.Reset()
			cur.WriteString(chunk)
			curW = cw
		}
	}
	if curW > 0 {
		out = append(out, cur.String())
	}
	return out
}

func wrapStyledWords(tokens []styledWord, maxWidth int, p Palette) []string {
	if maxWidth < 1 {
		maxWidth = 1
	}
	if len(tokens) == 0 {
		return nil
	}

	var expanded []styledWord
	for _, tok := range tokens {
		for _, chunk := range splitLongToken(tok.text, maxWidth) {
			expanded = append(expanded, styledWord{text: chunk, dim: tok.dim})
		}
	}

	var lines [][]styledWord
	var cur []styledWord
	curW := 0
	for _, tok := range expanded {
		tw := DisplayWidth(tok.text)
		if curW == 0 {
			cur = append(cur, tok)
			curW = tw
			continue
		}
		if curW+1+tw <= maxWidth {
			cur = append(cur, tok)
			curW += 1 + tw
			continue
		}
		lines = append(lines, cur)
		cur = []styledWord{tok}
		curW = tw
	}
	if len(cur) > 0 {
		lines = append(lines, cur)
	}

	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, renderStyledLine(line, p))
	}
	return out
}

func renderStyledLine(words []styledWord, p Palette) string {
	var b strings.Builder
	i := 0
	for i < len(words) {
		if i > 0 {
			b.WriteByte(' ')
		}
		dim := words[i].dim
		var run strings.Builder
		run.WriteString(words[i].text)
		j := i + 1
		for j < len(words) && words[j].dim == dim {
			run.WriteByte(' ')
			run.WriteString(words[j].text)
			j++
		}
		if dim {
			b.WriteString(p.Dim(run.String()))
		} else {
			b.WriteString(run.String())
		}
		i = j
	}
	return b.String()
}

func splitLongToken(s string, maxWidth int) []string {
	if maxWidth < 1 {
		maxWidth = 1
	}
	if DisplayWidth(s) <= maxWidth {
		return []string{s}
	}

	var chunks []string
	var cur strings.Builder
	curW := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		rw := runeCellWidth(r)
		if curW > 0 && curW+rw > maxWidth {
			chunks = append(chunks, cur.String())
			cur.Reset()
			curW = 0
		}
		cur.WriteRune(r)
		curW += rw
		i += size
	}
	if cur.Len() > 0 {
		chunks = append(chunks, cur.String())
	}
	return chunks
}
