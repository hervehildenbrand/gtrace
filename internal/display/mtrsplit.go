package display

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/hervehildenbrand/gtrace/internal/enrich"
)

const minSideBySidePaneWidth = 46

// MultiProbeResultMsg wraps a ProbeResultMsg with a target index.
type MultiProbeResultMsg struct {
	TargetIndex int
	Probe       ProbeResultMsg
}

// MultiCycleCompleteMsg wraps a CycleCompleteMsg with a target index.
type MultiCycleCompleteMsg struct {
	TargetIndex int
	Cycle       int
	Reached     bool
}

// SplitMTRModel renders multiple MTR targets side-by-side or stacked.
type SplitMTRModel struct {
	mu           sync.RWMutex
	models       []*MTRModel
	opts         MTROptions
	width        int
	height       int
	pausedAtomic *atomic.Bool
	showHelp     bool
	done         []bool
	errs         []error
	completed    bool
}

// NewSplitMTRModel creates a split-pane model with one sub-model per target.
func NewSplitMTRModel(targets, targetIPs []string) *SplitMTRModel {
	return NewSplitMTRModelWithOptions(targets, targetIPs, MTROptions{})
}

// NewSplitMTRModelWithOptions creates a split-pane model configured by opts.
func NewSplitMTRModelWithOptions(targets, targetIPs []string, opts MTROptions) *SplitMTRModel {
	models := make([]*MTRModel, len(targets))
	for i := range targets {
		models[i] = NewMTRModelWithOptions(targets[i], targetIPs[i], opts)
	}
	return &SplitMTRModel{
		models: models,
		opts:   opts,
		width:  opts.Width,
		height: opts.Height,
		done:   make([]bool, len(targets)),
		errs:   make([]error, len(targets)),
	}
}

// HandleEvent processes a single UI, resize, probe, or lifecycle event.
func (m *SplitMTRModel) HandleEvent(ev Event) (quit bool) {
	switch msg := ev.(type) {
	case KeyEvent:
		switch msg.Key {
		case "q", "ctrl+c":
			m.mu.Lock()
			m.showHelp = false
			for _, model := range m.models {
				model.mu.Lock()
				model.running = false
				model.showHelp = false
				model.mu.Unlock()
			}
			m.mu.Unlock()
			return true
		case "?", "h":
			m.mu.Lock()
			m.showHelp = !m.showHelp
			if len(m.models) == 1 {
				m.models[0].mu.Lock()
				m.models[0].showHelp = m.showHelp
				m.models[0].mu.Unlock()
			}
			m.mu.Unlock()
		case "esc":
			m.mu.Lock()
			if m.showHelp {
				m.showHelp = false
				if len(m.models) == 1 {
					m.models[0].mu.Lock()
					m.models[0].showHelp = false
					m.models[0].mu.Unlock()
				}
			}
			m.mu.Unlock()
		case "p":
			m.mu.RLock()
			helpOpen := m.showHelp
			m.mu.RUnlock()
			if helpOpen {
				return false
			}
			newPaused := false
			if len(m.models) > 0 {
				m.models[0].mu.RLock()
				newPaused = !m.models[0].paused
				m.models[0].mu.RUnlock()
			}
			if m.pausedAtomic != nil {
				m.pausedAtomic.Store(newPaused)
			}
			for _, model := range m.models {
				model.mu.Lock()
				model.paused = newPaused
				model.mu.Unlock()
			}
		case "r":
			m.mu.RLock()
			helpOpen := m.showHelp
			m.mu.RUnlock()
			if helpOpen {
				return false
			}
			for _, model := range m.models {
				model.mu.Lock()
				model.resetLocked()
				model.mu.Unlock()
			}
		case "n":
			m.mu.RLock()
			helpOpen := m.showHelp
			m.mu.RUnlock()
			if helpOpen {
				return false
			}
			for _, model := range m.models {
				model.mu.Lock()
				model.displayMode = (model.displayMode + 1) % 3
				model.mu.Unlock()
			}
		case "e":
			m.mu.RLock()
			helpOpen := m.showHelp
			m.mu.RUnlock()
			if helpOpen {
				return false
			}
			for _, model := range m.models {
				model.mu.Lock()
				model.showECMP = !model.showECMP
				model.mu.Unlock()
			}
		}

	case ResizeEvent:
		m.mu.Lock()
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		m.mu.Unlock()
		if len(m.models) == 1 {
			m.models[0].HandleEvent(msg)
		}

	case MultiProbeResultMsg:
		if msg.TargetIndex >= 0 && msg.TargetIndex < len(m.models) {
			m.models[msg.TargetIndex].handleProbeResult(msg.Probe)
		}

	case EnrichmentMsg:
		for _, model := range m.models {
			model.handleEnrichment(msg)
		}

	case MultiCycleCompleteMsg:
		if msg.TargetIndex >= 0 && msg.TargetIndex < len(m.models) {
			model := m.models[msg.TargetIndex]
			model.mu.Lock()
			model.applyCycleCompleteLocked(msg.Cycle)
			model.updateRateLimitFlags()
			model.updateECMPClassification()
			model.mu.Unlock()
		}

	case RunDoneMsg:
		wasRunning := false
		m.mu.Lock()
		if msg.TargetIndex >= 0 && msg.TargetIndex < len(m.models) {
			m.done[msg.TargetIndex] = true
			m.errs[msg.TargetIndex] = msg.Err
			m.models[msg.TargetIndex].mu.Lock()
			wasRunning = m.models[msg.TargetIndex].running
			m.models[msg.TargetIndex].running = false
			m.models[msg.TargetIndex].showHelp = false
			m.models[msg.TargetIndex].err = msg.Err
			m.models[msg.TargetIndex].completed = wasRunning && msg.Err == nil
			m.models[msg.TargetIndex].mu.Unlock()
		}
		allDone := true
		allOK := true
		for i, d := range m.done {
			if !d {
				allDone = false
				break
			}
			if m.errs[i] != nil {
				allOK = false
			}
		}
		if allDone {
			m.completed = wasRunning && allOK
			m.showHelp = false
			m.mu.Unlock()
			return true
		}
		m.mu.Unlock()

	case TickMsg:
		// Refresh on next render tick.
	}

	return false
}

// Completed reports whether all targets finished cleanly without user quit or error.
func (m *SplitMTRModel) Completed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.completed
}

// Err returns the combined target errors, if any.
func (m *SplitMTRModel) Err() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return errors.Join(m.errs...)
}

func (m *SplitMTRModel) palette() Palette {
	if m.opts.NoColor {
		return NewPalette(false)
	}
	return DefaultPalette()
}

func (m *SplitMTRModel) colorsEnabled() bool {
	return m.palette().Enabled
}

func padRightANSI(s string, width int) string {
	clipped := clipANSILine(s, width)
	if w := DisplayWidth(clipped); w < width {
		return clipped + strings.Repeat(" ", width-w)
	}
	return clipped
}

// View renders the responsive split-pane (or stacked) MTR view.
func (m *SplitMTRModel) View() string {
	if len(m.models) == 0 {
		return ""
	}

	// Single target: delegate to standard single-target view.
	if len(m.models) == 1 {
		return m.models[0].View()
	}

	m.mu.RLock()
	totalWidth := m.width
	showHelp := m.showHelp
	m.mu.RUnlock()
	if totalWidth <= 0 {
		totalWidth = defaultMTRWidth
	}
	if totalWidth < minTermWidth {
		totalWidth = minTermWidth
	}

	p := m.palette()

	anyRunning := false
	for _, model := range m.models {
		model.mu.RLock()
		if model.running {
			anyRunning = true
		}
		model.mu.RUnlock()
		if anyRunning {
			break
		}
	}

	if showHelp && anyRunning {
		names := make([]string, len(m.models))
		for i, model := range m.models {
			names[i] = model.target
		}
		targetsJoined := strings.Join(names, " · ")
		leftPlain := "gtrace  " + targetsJoined
		leftStyled := p.Bold("gtrace") + "  " + p.Cyan(targetsJoined)

		paused := false
		m.models[0].mu.RLock()
		paused = m.models[0].paused
		m.models[0].mu.RUnlock()
		statusPlain, statusStyled := "● live", p.Green("● live")
		if paused {
			statusPlain, statusStyled = "⏸ paused", p.Yellow("⏸ paused")
		}

		var lines []string
		lines = append(lines, RenderHeader(p, leftPlain, leftStyled, statusPlain, statusStyled, totalWidth))
		lines = append(lines, p.Rule(totalWidth))
		lines = append(lines, renderMTRHelpLines(p, totalWidth, true)...)
		lines = append(lines, p.Rule(totalWidth))
		lines = append(lines, renderHelpFooter(p, totalWidth))
		return strings.Join(lines, "\n")
	}

	sepWidth := 3 * (len(m.models) - 1)
	paneWidth := (totalWidth - sepWidth) / len(m.models)

	var outLines []string
	var ruleWidth int

	if paneWidth < minSideBySidePaneWidth {
		// Stacked fallback for narrow terminals.
		ruleWidth = totalWidth
		for i, model := range m.models {
			if i > 0 {
				outLines = append(outLines, "")
			}
			outLines = append(outLines, m.renderPane(p, model, totalWidth)...)
		}
	} else {
		ruleWidth = len(m.models)*paneWidth + sepWidth
		panes := make([][]string, len(m.models))
		maxLines := 0
		for i, model := range m.models {
			panes[i] = m.renderPane(p, model, paneWidth)
			if len(panes[i]) > maxLines {
				maxLines = len(panes[i])
			}
		}
		blank := strings.Repeat(" ", paneWidth)
		for i := range panes {
			for len(panes[i]) < maxLines {
				panes[i] = append(panes[i], blank)
			}
		}
		sep := p.Dim(" │ ")
		for line := 0; line < maxLines; line++ {
			var row strings.Builder
			for i, pane := range panes {
				if i > 0 {
					row.WriteString(sep)
				}
				row.WriteString(padRightANSI(pane[line], paneWidth))
			}
			outLines = append(outLines, row.String())
		}
	}

	outLines = append(outLines, p.Rule(ruleWidth))

	if anyRunning {
		outLines = append(outLines, m.renderFooter(p, totalWidth))
	}

	return strings.Join(outLines, "\n")
}

func splitHopTag(stats *HopStats, maxWidth int) string {
	switch {
	case stats.RateLimited:
		return "RL?"
	case stats.NAT:
		return "NAT"
	case stats.MTU > 0:
		if stats.MTUBlackhole {
			full := fmt.Sprintf("MTU %d!", stats.MTU)
			if maxWidth > 0 && DisplayWidth(full) > maxWidth {
				return fmt.Sprintf("%d!", stats.MTU)
			}
			return full
		}
		return fmt.Sprintf("MTU %d", stats.MTU)
	case len(stats.MPLS) > 0:
		return "MPLS"
	case stats.HasECMP():
		return fmt.Sprintf("ECMP×%d", stats.UniqueIPCount())
	}
	ip := stats.PrimaryIP()
	if ip == nil {
		return ""
	}
	if e := stats.PrimaryEnrichment(); e.ASN > 0 {
		return fmt.Sprintf("AS%d", e.ASN)
	}
	if enrich.IsPrivateIP(ip) {
		return "priv"
	}
	return ""
}

func (m *SplitMTRModel) renderPane(p Palette, model *MTRModel, paneWidth int) []string {
	model.mu.RLock()
	defer model.mu.RUnlock()

	orderedStats := model.getOrderedStatsLocked()
	targetIP := net.ParseIP(model.targetIP)

	var lines []string

	// Pane header: bold target + cyan (IP) + right-aligned status & counters.
	leftPlain := model.target
	leftStyled := p.Bold(model.target)
	if model.targetIP != "" && model.target != model.targetIP {
		leftPlain = fmt.Sprintf("%s (%s)", model.target, model.targetIP)
		leftStyled = p.Bold(model.target) + " " + p.Cyan("("+model.targetIP+")")
	}
	statusPlain, statusStyled := model.statusBadgeLocked(p)
	counts := fmt.Sprintf("%dc · %dh", model.cycles, len(orderedStats))
	rightPlain := statusPlain + " " + counts
	rightStyled := statusStyled + " " + p.Dim(counts)
	lines = append(lines, padRightANSI(RenderHeader(p, leftPlain, leftStyled, rightPlain, rightStyled, paneWidth), paneWidth))
	lines = append(lines, p.Rule(paneWidth))

	// Column layout: #(2) + " "(1) + Host(hostW) + " "(1) + Loss%(6) + " "(1) + Avg(6) + " "(1) + Last(6) [+ " "(1) + Tag(tagW)]
	tagW := 0
	var hostW int
	switch {
	case paneWidth >= 52:
		tagW = 9
		hostW = paneWidth - 34
	case paneWidth >= minSideBySidePaneWidth:
		tagW = 7
		hostW = paneWidth - 32
	default:
		hostW = paneWidth - 24
	}
	if hostW < 14 {
		hostW = 14
	}

	var colHdr string
	if tagW > 0 {
		colHdr = fmt.Sprintf("%2s %s %6s %6s %6s %s",
			"#", FitTextEllipsis("Host", hostW), "Loss%", "Avg", "Last", FitTextEllipsis("Tag", tagW))
	} else {
		colHdr = fmt.Sprintf("%2s %s %6s %6s %6s",
			"#", FitTextEllipsis("Host", hostW), "Loss%", "Avg", "Last")
	}
	lines = append(lines, padRightANSI(p.Dim(colHdr), paneWidth))

	for _, stats := range orderedStats {
		lines = append(lines, padRightANSI(m.formatPaneRowLocked(p, model, stats, targetIP, hostW, tagW), paneWidth))
		if model.showECMP && stats.HasECMP() {
			for _, sub := range model.renderECMPSubRowsLocked(p, stats, paneWidth) {
				lines = append(lines, padRightANSI(sub, paneWidth))
			}
		}
	}

	if model.err != nil {
		errLine := p.Red(strings.TrimRight(FitTextEllipsis("Error: "+model.err.Error(), paneWidth), " "))
		lines = append(lines, padRightANSI(errLine, paneWidth))
	}

	return lines
}

func (m *SplitMTRModel) formatPaneRowLocked(p Palette, model *MTRModel, stats *HopStats, targetIP net.IP, hostW, tagW int) string {
	displayIP := stats.PrimaryIP()
	enrichment := stats.PrimaryEnrichment()
	isTarget := displayIP != nil && targetIP != nil && displayIP.Equal(targetIP)

	ttlTxt := fmt.Sprintf("%2d", stats.TTL)
	ttlCell := p.Dim(ttlTxt)
	if isTarget {
		ttlCell = p.Cyan(ttlTxt)
	}

	rawHost, isIPOnly := formatHostForMode(displayIP, enrichment, model.displayMode)
	fittedHost := FitTextEllipsis(rawHost, hostW)
	var hostCell string
	switch {
	case displayIP == nil:
		hostCell = p.Dim(fittedHost)
	case isIPOnly:
		hostCell = p.Cyan(fittedHost)
	case isTarget:
		hostCell = p.Bold(fittedHost)
	default:
		hostCell = fittedHost
	}

	loss := stats.LossPercent()
	allTimeout := stats.Recv == 0 && stats.Sent > 0
	lossCell := p.StyleLoss(loss, stats.RateLimited, allTimeout, fmt.Sprintf("%5.1f%%", loss))
	avgCell := formatMTRRTT(p, stats.AvgRTT(), 6)
	lastCell := formatMTRRTT(p, stats.LastRTT, 6)

	row := fmt.Sprintf("%s %s %s %s %s", ttlCell, hostCell, lossCell, avgCell, lastCell)
	if tagW > 0 {
		tag := splitHopTag(stats, tagW)
		if tag != "" {
			fittedTag := strings.TrimRight(FitTextEllipsis(tag, tagW), " ")
			row += " " + p.styleTagAs(tag, fittedTag)
		}
	}
	return row
}

func (m *SplitMTRModel) renderFooter(p Palette, totalWidth int) string {
	paused := false
	modeLbl := "host:dns"
	ecmpLbl := "ecmp"
	if len(m.models) > 0 {
		m.models[0].mu.RLock()
		paused = m.models[0].paused
		switch m.models[0].displayMode {
		case DisplayModeIP:
			modeLbl = "host:ip"
		case DisplayModeBoth:
			modeLbl = "host:both"
		}
		if m.models[0].showECMP {
			ecmpLbl = "ecmp:open"
		}
		m.models[0].mu.RUnlock()
	}

	pauseLbl := "pause all"
	if paused {
		pauseLbl = "resume all"
	}

	items := []string{
		p.Bold("p") + " " + p.Dim(pauseLbl),
		p.Bold("r") + " " + p.Dim("reset all"),
		p.Bold("n") + " " + p.Dim(modeLbl),
		p.Bold("e") + " " + p.Dim(ecmpLbl),
		p.Bold("?") + " " + p.Dim("help"),
		p.Bold("q") + " " + p.Dim("quit"),
	}
	return clipANSILine(" "+strings.Join(items, "  "), totalWidth)
}

// RunSplitMTR runs the split-pane live MTR view inline on out.
func RunSplitMTR(out io.Writer, in *os.File, targets, targetIPs []string, opts MTROptions, events <-chan Event, paused *atomic.Bool) error {
	if !ShouldColor(out, opts.NoColor) {
		opts.NoColor = true
	}
	model := NewSplitMTRModelWithOptions(targets, targetIPs, opts)
	model.pausedAtomic = paused
	if paused != nil {
		initial := paused.Load()
		for _, sub := range model.models {
			sub.paused = initial
		}
	}
	return RunLive(out, in, model, events)
}
