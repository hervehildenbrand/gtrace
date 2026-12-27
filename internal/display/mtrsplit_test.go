package display

import (
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

func TestSplitMTRModel_Init(t *testing.T) {
	targets := []string{"google.com", "cloudflare.com"}
	targetIPs := []string{"142.250.80.46", "1.1.1.1"}

	model := NewSplitMTRModel(targets, targetIPs)

	if len(model.models) != 2 {
		t.Errorf("expected 2 sub-models, got %d", len(model.models))
	}
	if model.models[0].target != "google.com" {
		t.Errorf("expected first target 'google.com', got %q", model.models[0].target)
	}
	if model.models[1].target != "cloudflare.com" {
		t.Errorf("expected second target 'cloudflare.com', got %q", model.models[1].target)
	}
}

func TestSplitMTRModel_ProbeRoutesToCorrectTarget(t *testing.T) {
	targets := []string{"target-a", "target-b"}
	targetIPs := []string{"1.1.1.1", "8.8.8.8"}

	model := NewSplitMTRModel(targets, targetIPs)

	// Send probe to target 0
	msg := MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL: 1,
			IP:  net.ParseIP("192.168.1.1"),
			RTT: 1 * time.Millisecond,
		},
	}
	updated, _ := model.Update(msg)
	model = updated.(*SplitMTRModel)

	// Target 0 should have stats, target 1 should not
	stats0 := model.models[0].stats
	stats1 := model.models[1].stats

	if len(stats0) != 1 {
		t.Errorf("expected 1 hop stat for target 0, got %d", len(stats0))
	}
	if len(stats1) != 0 {
		t.Errorf("expected 0 hop stats for target 1, got %d", len(stats1))
	}
}

func TestSplitMTRModel_CycleRoutesToCorrectTarget(t *testing.T) {
	targets := []string{"target-a", "target-b"}
	targetIPs := []string{"1.1.1.1", "8.8.8.8"}

	model := NewSplitMTRModel(targets, targetIPs)

	msg := MultiCycleCompleteMsg{
		TargetIndex: 1,
		Cycle:       5,
		Reached:     true,
	}
	updated, _ := model.Update(msg)
	model = updated.(*SplitMTRModel)

	if model.models[1].cycles != 5 {
		t.Errorf("expected target 1 cycles=5, got %d", model.models[1].cycles)
	}
	if model.models[0].cycles != 0 {
		t.Errorf("expected target 0 cycles=0, got %d", model.models[0].cycles)
	}
}

func TestSplitMTRModel_QuitKey(t *testing.T) {
	model := NewSplitMTRModel([]string{"a"}, []string{"1.1.1.1"})

	_, cmd := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})

	if cmd == nil {
		t.Error("expected quit command from 'q' key")
	}
}

func TestSplitMTRModel_ViewContainsBothTargets(t *testing.T) {
	targets := []string{"alpha.com", "beta.com"}
	targetIPs := []string{"10.0.0.1", "10.0.0.2"}

	model := NewSplitMTRModel(targets, targetIPs)
	model.width = 120
	model.height = 40

	view := model.View()

	if !strings.Contains(view, "alpha.com") {
		t.Error("view should contain first target name")
	}
	if !strings.Contains(view, "beta.com") {
		t.Error("view should contain second target name")
	}
}

func TestSplitMTRModel_PauseToggle(t *testing.T) {
	model := NewSplitMTRModel([]string{"a", "b"}, []string{"1.1.1.1", "2.2.2.2"})
	var paused atomic.Bool
	model.pausedAtomic = &paused

	// Press 'p' to pause all
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	model = updated.(*SplitMTRModel)

	if !paused.Load() {
		t.Error("expected pausedAtomic to be true after first 'p'")
	}
	for i, m := range model.models {
		if !m.paused {
			t.Errorf("target %d should be paused", i)
		}
	}

	// Press 'p' again to unpause
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	model = updated.(*SplitMTRModel)

	if paused.Load() {
		t.Error("expected pausedAtomic to be false after second 'p'")
	}
	for i, m := range model.models {
		if m.paused {
			t.Errorf("target %d should be unpaused", i)
		}
	}
}

func TestSplitMTRModel_ResetAll(t *testing.T) {
	model := NewSplitMTRModel([]string{"a"}, []string{"1.1.1.1"})

	// Add some data
	model.models[0].handleProbeResult(ProbeResultMsg{
		TTL: 1,
		IP:  net.ParseIP("192.168.1.1"),
		RTT: 1 * time.Millisecond,
		MPLS: []hop.MPLSLabel{},
	})

	if len(model.models[0].stats) != 1 {
		t.Fatal("expected stats before reset")
	}

	// Press 'r' to reset
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	model = updated.(*SplitMTRModel)

	if len(model.models[0].stats) != 0 {
		t.Error("expected stats cleared after reset")
	}
}

func TestSplitMTRModel_QuitsWhenAllDone(t *testing.T) {
	model := NewSplitMTRModel([]string{"a", "b"}, []string{"192.0.2.1", "192.0.2.2"})
	model.width = 120
	wantErr := errors.New("target 0 failed")

	// Target 0 finishes with error; target 1 is still active.
	updated, cmd := model.Update(RunDoneMsg{TargetIndex: 0, Err: wantErr})
	model = updated.(*SplitMTRModel)
	if cmd != nil {
		t.Fatal("expected nil command when only 1 of 2 targets finished")
	}
	if model.models[0].running {
		t.Error("expected failed target 0 running=false")
	}
	if !errors.Is(model.models[0].err, wantErr) {
		t.Errorf("expected target 0 model error %v, got %v", wantErr, model.models[0].err)
	}
	view := model.View()
	if !strings.Contains(view, wantErr.Error()) {
		t.Errorf("expected failed target 0 error %q visible in split view, got:\n%s", wantErr.Error(), view)
	}

	// Healthy target 1 keeps accepting probes and cycles while target 0 error stays visible.
	updated, _ = model.Update(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.2"), RTT: 5 * time.Millisecond},
	})
	model = updated.(*SplitMTRModel)
	updated, _ = model.Update(MultiCycleCompleteMsg{TargetIndex: 1, Cycle: 1, Reached: true})
	model = updated.(*SplitMTRModel)
	if model.models[1].cycles != 1 {
		t.Errorf("expected healthy target 1 cycles=1, got %d", model.models[1].cycles)
	}
	view = model.View()
	if !strings.Contains(view, wantErr.Error()) || !strings.Contains(view, "192.0.2.2") {
		t.Errorf("expected target 0 error and healthy target 1 data both visible, got:\n%s", view)
	}

	// When target 1 also finishes, model quits.
	updated, cmd = model.Update(RunDoneMsg{TargetIndex: 1, Err: nil})
	model = updated.(*SplitMTRModel)
	if cmd == nil {
		t.Fatal("expected tea.Quit command when all targets finished, got nil")
	}
	if cmd() != tea.Quit() {
		t.Errorf("expected tea.Quit message from command")
	}
	if !errors.Is(model.errs[0], wantErr) {
		t.Errorf("expected target 0 error %v, got %v", wantErr, model.errs[0])
	}
	if model.completed {
		t.Error("expected completed=false when one target errored")
	}
	finalView := model.View()
	if strings.Contains(finalView, "Press 'e' expand ECMP") {
		t.Errorf("expected interactive footer omitted after all targets finish, got:\n%s", finalView)
	}

	// Clean completion sets completed=true and omits footer.
	clean := NewSplitMTRModel([]string{"a", "b"}, []string{"192.0.2.1", "192.0.2.2"})
	clean.width = 120
	u, _ := clean.Update(RunDoneMsg{TargetIndex: 0, Err: nil})
	u, cmd = u.Update(RunDoneMsg{TargetIndex: 1, Err: nil})
	clean = u.(*SplitMTRModel)
	if cmd == nil || cmd() != tea.Quit() {
		t.Fatal("expected tea.Quit when both targets finish cleanly")
	}
	if !clean.completed {
		t.Error("expected completed=true when all targets finish with nil error")
	}
	if strings.Contains(clean.View(), "Press 'e' expand ECMP") {
		t.Errorf("expected interactive footer omitted on clean split completion, got:\n%s", clean.View())
	}
}

func TestSplitMTR_SharedHopNamedInBothPanes(t *testing.T) {
	model := NewSplitMTRModel([]string{"alpha.example", "beta.example"}, []string{"192.0.2.10", "192.0.2.20"})
	model.width = 120
	sharedIP := net.ParseIP("192.0.2.1")

	var m tea.Model = model
	m, _ = m.Update(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 1, IP: sharedIP, RTT: 5 * time.Millisecond},
	})
	m, _ = m.Update(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: sharedIP, RTT: 6 * time.Millisecond},
	})
	m, _ = m.Update(EnrichmentMsg{
		IP:         "192.0.2.1",
		Enrichment: hop.Enrichment{ASN: 64500, Hostname: "gw.shared"},
	})

	split := m.(*SplitMTRModel)
	if got := split.models[0].stats[1].PrimaryEnrichment().Hostname; got != "gw.shared" {
		t.Errorf("pane 0 hostname = %q, want %q", got, "gw.shared")
	}
	if got := split.models[1].stats[1].PrimaryEnrichment().Hostname; got != "gw.shared" {
		t.Errorf("pane 1 hostname = %q, want %q", got, "gw.shared")
	}
	view := split.View()
	if got := strings.Count(view, "gw.shared"); got != 2 {
		t.Errorf("expected 'gw.shared' in both panes (2 occurrences), got %d:\n%s", got, view)
	}
}

func TestSplitMTR_KeysChangeView(t *testing.T) {
	model := NewSplitMTRModel([]string{"alpha.example", "beta.example"}, []string{"192.0.2.10", "192.0.2.20"})
	model.width = 120

	var m tea.Model = model
	m, _ = m.Update(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.21"),
			RTT:        5 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "gw.example"},
		},
	})
	m, _ = m.Update(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.21"),
			RTT:        6 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "gw.example"},
		},
	})
	m, _ = m.Update(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.22"),
			RTT:        7 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "gw2.example"},
		},
	})
	m, _ = m.Update(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.23"), RTT: 4 * time.Millisecond},
	})

	view := m.(*SplitMTRModel).View()
	if !strings.Contains(view, "gw.example") || strings.Contains(view, "192.0.2.21") {
		t.Errorf("default DNS view should show hostname and not IP, got:\n%s", view)
	}

	// Press 'n' -> IP mode
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	view = m.(*SplitMTRModel).View()
	if !strings.Contains(view, "192.0.2.21") || strings.Contains(view, "gw.example") {
		t.Errorf("IP view after 'n' should show IP and not hostname, got:\n%s", view)
	}

	// Press 'n' again -> Both mode
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	split := m.(*SplitMTRModel)
	if split.models[0].displayMode != DisplayModeBoth {
		t.Errorf("expected DisplayModeBoth after second 'n', got %v", split.models[0].displayMode)
	}
	view = split.View()
	if !strings.Contains(view, "[Both]") || !strings.Contains(view, "192.0.2.21 (") {
		t.Errorf("Both view after second 'n' should show [Both] and IP with hostname prefix, got:\n%s", view)
	}

	// Press 'e' -> expand ECMP sub-rows
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	view = m.(*SplitMTRModel).View()
	if !strings.Contains(view, "└─") || !strings.Contains(view, "192.0.2.22") {
		t.Errorf("ECMP expanded view after 'e' should show sub-row for 192.0.2.22, got:\n%s", view)
	}

	// Press 'e' again -> collapse ECMP sub-rows
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	view = m.(*SplitMTRModel).View()
	if strings.Contains(view, "└─") || strings.Contains(view, "├─") {
		t.Errorf("ECMP collapsed view after second 'e' should hide sub-rows, got:\n%s", view)
	}

	// Press 'p' -> show PAUSED
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	view = m.(*SplitMTRModel).View()
	if !strings.Contains(view, "PAUSED") {
		t.Errorf("paused view after 'p' should show PAUSED, got:\n%s", view)
	}

	// Press 'p' again -> hide PAUSED
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	view = m.(*SplitMTRModel).View()
	if strings.Contains(view, "PAUSED") {
		t.Errorf("resumed view after second 'p' should hide PAUSED, got:\n%s", view)
	}
}
