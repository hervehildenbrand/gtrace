package display

import (
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL: 1,
			IP:  net.ParseIP("192.168.1.1"),
			RTT: 1 * time.Millisecond,
		},
	})

	if len(model.models[0].stats) != 1 {
		t.Errorf("expected 1 hop stat for target 0, got %d", len(model.models[0].stats))
	}
	if len(model.models[1].stats) != 0 {
		t.Errorf("expected 0 hop stats for target 1, got %d", len(model.models[1].stats))
	}
}

func TestSplitMTRModel_CycleRoutesToCorrectTarget(t *testing.T) {
	targets := []string{"target-a", "target-b"}
	targetIPs := []string{"1.1.1.1", "8.8.8.8"}

	model := NewSplitMTRModel(targets, targetIPs)

	model.HandleEvent(MultiCycleCompleteMsg{
		TargetIndex: 1,
		Cycle:       5,
		Reached:     true,
	})

	if model.models[1].cycles != 5 {
		t.Errorf("expected target 1 cycles=5, got %d", model.models[1].cycles)
	}
	if model.models[0].cycles != 0 {
		t.Errorf("expected target 0 cycles=0, got %d", model.models[0].cycles)
	}
}

func TestSplitMTRModel_QuitKey(t *testing.T) {
	model := NewSplitMTRModel([]string{"a"}, []string{"1.1.1.1"})

	if !model.HandleEvent(KeyEvent{Key: "q"}) {
		t.Error("expected quit=true from 'q' key")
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

	model.HandleEvent(KeyEvent{Key: "p"})
	if !paused.Load() {
		t.Error("expected pausedAtomic to be true after first 'p'")
	}
	for i, m := range model.models {
		if !m.paused {
			t.Errorf("target %d should be paused", i)
		}
	}

	model.HandleEvent(KeyEvent{Key: "p"})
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

	model.models[0].handleProbeResult(ProbeResultMsg{
		TTL:  1,
		IP:   net.ParseIP("192.168.1.1"),
		RTT:  1 * time.Millisecond,
		MPLS: []hop.MPLSLabel{},
	})

	if len(model.models[0].stats) != 1 {
		t.Fatal("expected stats before reset")
	}

	model.HandleEvent(KeyEvent{Key: "r"})

	if len(model.models[0].stats) != 0 {
		t.Error("expected stats cleared after reset")
	}
}

func TestSplitMTRModel_QuitsWhenAllDone(t *testing.T) {
	model := NewSplitMTRModel([]string{"a", "b"}, []string{"192.0.2.1", "192.0.2.2"})
	model.width = 120
	wantErr := errors.New("target 0 failed")

	if quit := model.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: wantErr}); quit {
		t.Fatal("expected quit=false when only 1 of 2 targets finished")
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

	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.2"), RTT: 5 * time.Millisecond},
	})
	model.HandleEvent(MultiCycleCompleteMsg{TargetIndex: 1, Cycle: 1, Reached: true})
	if model.models[1].cycles != 1 {
		t.Errorf("expected healthy target 1 cycles=1, got %d", model.models[1].cycles)
	}
	view = model.View()
	if !strings.Contains(view, wantErr.Error()) || !strings.Contains(view, "192.0.2.2") {
		t.Errorf("expected target 0 error and healthy target 1 data both visible, got:\n%s", view)
	}

	if quit := model.HandleEvent(RunDoneMsg{TargetIndex: 1, Err: nil}); !quit {
		t.Fatal("expected quit=true when all targets finished")
	}
	if !errors.Is(model.Err(), wantErr) {
		t.Errorf("expected joined error %v, got %v", wantErr, model.Err())
	}
	if model.Completed() {
		t.Error("expected completed=false when one target errored")
	}
	finalView := model.View()
	if strings.Contains(finalView, "Press 'e' expand ECMP") {
		t.Errorf("expected interactive footer omitted after all targets finish, got:\n%s", finalView)
	}

	clean := NewSplitMTRModel([]string{"a", "b"}, []string{"192.0.2.1", "192.0.2.2"})
	clean.width = 120
	clean.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: nil})
	if quit := clean.HandleEvent(RunDoneMsg{TargetIndex: 1, Err: nil}); !quit {
		t.Fatal("expected quit=true when both targets finish cleanly")
	}
	if !clean.Completed() {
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

	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 1, IP: sharedIP, RTT: 5 * time.Millisecond},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: sharedIP, RTT: 6 * time.Millisecond},
	})
	model.HandleEvent(EnrichmentMsg{
		IP:         "192.0.2.1",
		Enrichment: hop.Enrichment{ASN: 64500, Hostname: "gw.shared"},
	})

	if got := model.models[0].stats[1].PrimaryEnrichment().Hostname; got != "gw.shared" {
		t.Errorf("pane 0 hostname = %q, want %q", got, "gw.shared")
	}
	if got := model.models[1].stats[1].PrimaryEnrichment().Hostname; got != "gw.shared" {
		t.Errorf("pane 1 hostname = %q, want %q", got, "gw.shared")
	}
	view := model.View()
	if got := strings.Count(view, "gw.shared"); got != 2 {
		t.Errorf("expected 'gw.shared' in both panes (2 occurrences), got %d:\n%s", got, view)
	}
}

func TestSplitMTR_KeysChangeView(t *testing.T) {
	model := NewSplitMTRModel([]string{"alpha.example", "beta.example"}, []string{"192.0.2.10", "192.0.2.20"})
	model.width = 120

	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.21"),
			RTT:        5 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "gw.example"},
		},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.21"),
			RTT:        6 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "gw.example"},
		},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.22"),
			RTT:        7 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "gw2.example"},
		},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.23"), RTT: 4 * time.Millisecond},
	})

	view := model.View()
	if !strings.Contains(view, "gw.example") || strings.Contains(view, "192.0.2.21") {
		t.Errorf("default DNS view should show hostname and not IP, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	view = model.View()
	if !strings.Contains(view, "192.0.2.21") || strings.Contains(view, "gw.example") {
		t.Errorf("IP view after 'n' should show IP and not hostname, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	if model.models[0].displayMode != DisplayModeBoth {
		t.Errorf("expected DisplayModeBoth after second 'n', got %v", model.models[0].displayMode)
	}
	view = model.View()
	if !strings.Contains(view, "[Both]") || !strings.Contains(view, "192.0.2.21 (") {
		t.Errorf("Both view after second 'n' should show [Both] and IP with hostname prefix, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "e"})
	view = model.View()
	if !strings.Contains(view, "└─") || !strings.Contains(view, "192.0.2.22") {
		t.Errorf("ECMP expanded view after 'e' should show sub-row for 192.0.2.22, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "e"})
	view = model.View()
	if strings.Contains(view, "└─") || strings.Contains(view, "├─") {
		t.Errorf("ECMP collapsed view after second 'e' should hide sub-rows, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "p"})
	view = model.View()
	if !strings.Contains(view, "PAUSED") {
		t.Errorf("paused view after 'p' should show PAUSED, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "p"})
	view = model.View()
	if strings.Contains(view, "PAUSED") {
		t.Errorf("resumed view after second 'p' should hide PAUSED, got:\n%s", view)
	}
}
