package display

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"
)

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

// SplitMTRModel is a Bubbletea model that renders multiple MTR targets side-by-side.
type SplitMTRModel struct {
	models       []*MTRModel
	width        int
	height       int
	pausedAtomic *atomic.Bool
	done         []bool
	errs         []error
}

// NewSplitMTRModel creates a split-pane model with one sub-model per target.
func NewSplitMTRModel(targets, targetIPs []string) *SplitMTRModel {
	models := make([]*MTRModel, len(targets))
	for i := range targets {
		models[i] = NewMTRModel(targets[i], targetIPs[i])
	}
	return &SplitMTRModel{
		models: models,
		done:   make([]bool, len(targets)),
		errs:   make([]error, len(targets)),
	}
}

// Init implements tea.Model.
func (m *SplitMTRModel) Init() tea.Cmd {
	if len(m.models) > 0 {
		return m.models[0].Init()
	}
	return nil
}

// Update implements tea.Model.
func (m *SplitMTRModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			for _, model := range m.models {
				model.mu.Lock()
				model.running = false
				model.mu.Unlock()
			}
			return m, tea.Quit
		case "p":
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
			for _, model := range m.models {
				model.mu.Lock()
				model.resetLocked()
				model.mu.Unlock()
			}
		case "n":
			for _, model := range m.models {
				model.mu.Lock()
				model.displayMode = (model.displayMode + 1) % 3
				model.mu.Unlock()
			}
		case "e":
			for _, model := range m.models {
				model.mu.Lock()
				model.showECMP = !model.showECMP
				model.mu.Unlock()
			}
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case MultiProbeResultMsg:
		if msg.TargetIndex >= 0 && msg.TargetIndex < len(m.models) {
			m.models[msg.TargetIndex].handleProbeResult(msg.Probe)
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
		if msg.TargetIndex >= 0 && msg.TargetIndex < len(m.models) {
			m.done[msg.TargetIndex] = true
			m.errs[msg.TargetIndex] = msg.Err
			m.models[msg.TargetIndex].mu.Lock()
			m.models[msg.TargetIndex].running = false
			m.models[msg.TargetIndex].err = msg.Err
			m.models[msg.TargetIndex].mu.Unlock()
		}
		allDone := true
		for _, d := range m.done {
			if !d {
				allDone = false
				break
			}
		}
		if allDone {
			return m, tea.Quit
		}

	case TickMsg:
		// Refresh

	case interface{ isSpinnerTick() }:
		// Forward spinner ticks to first model
		if len(m.models) > 0 {
			var cmd tea.Cmd
			var updated tea.Model
			updated, cmd = m.models[0].Update(msg)
			if um, ok := updated.(*MTRModel); ok {
				m.models[0] = um
			}
			return m, cmd
		}
	}

	return m, nil
}

// View implements tea.Model.
func (m *SplitMTRModel) View() string {
	if len(m.models) == 0 {
		return ""
	}

	// Single target: delegate to standard view
	if len(m.models) == 1 {
		return m.models[0].View()
	}

	// Multi-target: render side-by-side
	paneWidth := m.width / len(m.models)
	if paneWidth < 40 {
		paneWidth = 40
	}

	// Render each pane independently
	panes := make([][]string, len(m.models))
	maxLines := 0
	for i, model := range m.models {
		panes[i] = m.renderPane(model, paneWidth)
		if len(panes[i]) > maxLines {
			maxLines = len(panes[i])
		}
	}

	// Pad short panes
	for i := range panes {
		for len(panes[i]) < maxLines {
			panes[i] = append(panes[i], strings.Repeat(" ", paneWidth))
		}
	}

	// Merge lines side-by-side
	var b strings.Builder
	sep := " │ "
	for line := 0; line < maxLines; line++ {
		for i, pane := range panes {
			if i > 0 {
				b.WriteString(sep)
			}
			b.WriteString(pane[line])
		}
		b.WriteString("\n")
	}

	// Shared help bar
	b.WriteString("\n")
	b.WriteString("Press 'e' expand ECMP, 'n' DNS/IP, 'p' pause all, 'r' reset all, 'q' quit")

	return b.String()
}

// renderPane renders a single target's MTR view as lines, truncated/padded to paneWidth.
func (m *SplitMTRModel) renderPane(model *MTRModel, paneWidth int) []string {
	model.mu.RLock()
	defer model.mu.RUnlock()

	var lines []string

	// Title
	title := fmt.Sprintf("gtr → %s (%s)", model.target, model.targetIP)
	if len(title) > paneWidth {
		title = title[:paneWidth-3] + "..."
	}
	lines = append(lines, padOrTruncate(title, paneWidth))
	lines = append(lines, strings.Repeat("─", paneWidth))

	// Compact header
	header := fmt.Sprintf("%-3s %-15s %5s %4s %7s %7s", "Hop", "Host", "Loss%", "Snt", "Avg", "Last")
	lines = append(lines, padOrTruncate(header, paneWidth))
	lines = append(lines, strings.Repeat("─", paneWidth))

	// Hops
	orderedStats := model.getOrderedStatsLocked()
	for _, stats := range orderedStats {
		line := m.formatCompactRow(stats, paneWidth)
		lines = append(lines, padOrTruncate(line, paneWidth))
	}

	// Status
	lines = append(lines, strings.Repeat("─", paneWidth))
	status := fmt.Sprintf("Cycles: %d | Hops: %d", model.cycles, len(model.stats))
	lines = append(lines, padOrTruncate(status, paneWidth))

	return lines
}

// formatCompactRow formats a compact hop row for split-pane display.
func (m *SplitMTRModel) formatCompactRow(stats *HopStats, paneWidth int) string {
	ip := stats.PrimaryIP()
	host := "*"
	if ip != nil {
		host = ip.String()
		e := stats.PrimaryEnrichment()
		if e.Hostname != "" {
			host = e.Hostname
		}
	}

	// Truncate host to fit
	maxHost := 15
	if len(host) > maxHost {
		host = host[:maxHost-3] + "..."
	}

	avg := float64(stats.AvgRTT()) / float64(1e6) // nanoseconds to ms
	last := float64(stats.LastRTT) / float64(1e6)

	return fmt.Sprintf("%3d %-15s %4.1f%% %4d %6.1fms %6.1fms",
		stats.TTL, host, stats.LossPercent(), stats.Sent, avg, last)
}

// padOrTruncate ensures a string is exactly the given width.
func padOrTruncate(s string, width int) string {
	// Simple approach: works for ASCII. ANSI codes would need special handling,
	// but split pane uses plain text rendering.
	if len(s) > width {
		return s[:width]
	}
	if len(s) < width {
		return s + strings.Repeat(" ", width-len(s))
	}
	return s
}

// RunSplitMTR runs the split-pane MTR TUI program using a single ordered event channel and shared pause flag.
func RunSplitMTR(targets, targetIPs []string, events <-chan tea.Msg, paused *atomic.Bool) (finalView string, err error) {
	model := NewSplitMTRModel(targets, targetIPs)
	model.pausedAtomic = paused
	if paused != nil {
		initial := paused.Load()
		for _, m := range model.models {
			m.paused = initial
		}
	}

	p := tea.NewProgram(model)

	done := make(chan struct{})
	if events != nil {
		go func() {
			for {
				select {
				case msg, ok := <-events:
					if !ok {
						return
					}
					p.Send(msg)
				case <-done:
					return
				}
			}
		}()
	}

	finalModel, err := p.Run()
	close(done)

	var runErr error
	if fm, ok := finalModel.(*SplitMTRModel); ok {
		finalView = fm.View()
		runErr = errors.Join(fm.errs...)
	}
	if err != nil {
		return finalView, err
	}
	return finalView, runErr
}
