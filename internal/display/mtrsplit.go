package display

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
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
	completed    bool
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
		if msg.TargetIndex >= 0 && msg.TargetIndex < len(m.models) {
			m.done[msg.TargetIndex] = true
			m.errs[msg.TargetIndex] = msg.Err
			m.models[msg.TargetIndex].mu.Lock()
			wasRunning = m.models[msg.TargetIndex].running
			m.models[msg.TargetIndex].running = false
			m.models[msg.TargetIndex].err = msg.Err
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
			return m, tea.Quit
		}

	case TickMsg:
		// Refresh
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
	if !anyRunning {
		return strings.TrimSuffix(b.String(), "\n")
	}

	// Shared help bar
	b.WriteString("\n")
	paused := false
	modeStr := "[DNS]"
	if len(m.models) > 0 {
		m.models[0].mu.RLock()
		paused = m.models[0].paused
		switch m.models[0].displayMode {
		case DisplayModeIP:
			modeStr = "[IP]"
		case DisplayModeBoth:
			modeStr = "[Both]"
		}
		m.models[0].mu.RUnlock()
	}
	if paused {
		b.WriteString("PAUSED | ")
	}
	b.WriteString(fmt.Sprintf("%s Press 'e' expand ECMP, 'n' DNS/IP, 'p' pause all, 'r' reset all, 'q' quit", modeStr))

	return b.String()
}

// renderPane renders a single target's MTR view as lines, truncated/padded to paneWidth.
func (m *SplitMTRModel) renderPane(model *MTRModel, paneWidth int) []string {
	model.mu.RLock()
	defer model.mu.RUnlock()

	var lines []string

	// Title
	title := fmt.Sprintf("gtr → %s (%s)", model.target, model.targetIP)
	lines = append(lines, FitText(title, paneWidth))
	lines = append(lines, strings.Repeat("─", paneWidth))

	// Compact header
	header := fmt.Sprintf("%-3s %-15s %5s %4s %7s %7s", "Hop", "Host", "Loss%", "Snt", "Avg", "Last")
	lines = append(lines, FitText(header, paneWidth))
	lines = append(lines, strings.Repeat("─", paneWidth))

	// Hops
	orderedStats := model.getOrderedStatsLocked()
	for _, stats := range orderedStats {
		line := m.formatCompactRow(model, stats)
		lines = append(lines, FitText(line, paneWidth))
		if model.showECMP && stats.HasECMP() {
			sorted := stats.SortedIPs()
			if len(sorted) >= 2 {
				secondary := sorted[1:]
				for i, info := range secondary {
					connector := "├─ "
					if i == len(secondary)-1 {
						connector = "└─ "
					}
					subHost := info.IP.String()
					if info.Enrichment.Hostname != "" {
						subHost += " (" + info.Enrichment.Hostname + ")"
					}
					subLine := fmt.Sprintf("    %s%s ×%d", connector, subHost, info.Count)
					lines = append(lines, FitText(subLine, paneWidth))
				}
			}
		}
	}

	if model.err != nil {
		lines = append(lines, FitText("Error: "+model.err.Error(), paneWidth))
	}

	// Status
	lines = append(lines, strings.Repeat("─", paneWidth))
	status := fmt.Sprintf("Cycles: %d | Hops: %d", model.cycles, len(orderedStats))
	lines = append(lines, FitText(status, paneWidth))

	return lines
}

// formatCompactHost formats a host according to the active display mode.
func formatCompactHost(ip net.IP, e hop.Enrichment, mode DisplayMode) string {
	if ip == nil {
		return "*"
	}
	ipStr := ip.String()
	switch mode {
	case DisplayModeIP:
		return ipStr
	case DisplayModeBoth:
		if e.Hostname != "" {
			return ipStr + " (" + e.Hostname + ")"
		}
		return ipStr
	default:
		if e.Hostname != "" {
			return e.Hostname
		}
		return ipStr
	}
}

// formatCompactRow formats a compact hop row for split-pane display.
func (m *SplitMTRModel) formatCompactRow(model *MTRModel, stats *HopStats) string {
	host := FitText(formatCompactHost(stats.PrimaryIP(), stats.PrimaryEnrichment(), model.displayMode), 15)

	avg := float64(stats.AvgRTT()) / float64(1e6) // nanoseconds to ms
	last := float64(stats.LastRTT) / float64(1e6)

	return fmt.Sprintf("%3d %s %4.1f%% %4d %6.1fms %6.1fms",
		stats.TTL, host, stats.LossPercent(), stats.Sent, avg, last)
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

	p := tea.NewProgram(model, tea.WithAltScreen())
	stopForward := forwardEvents(p, events)

	finalModel, err := p.Run()
	stopForward()

	var runErr error
	if fm, ok := finalModel.(*SplitMTRModel); ok {
		if fm.completed {
			finalView = fm.View()
		}
		runErr = errors.Join(fm.errs...)
	}
	if err != nil {
		return finalView, err
	}
	return finalView, runErr
}
