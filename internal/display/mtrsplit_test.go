package display

import (
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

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

	view := StripANSI(model.View())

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
	view := StripANSI(model.View())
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
	view = StripANSI(model.View())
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
	finalView := StripANSI(model.View())
	if strings.Contains(finalView, "p pause all") || strings.Contains(finalView, "q quit") {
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
	cleanView := StripANSI(clean.View())
	if strings.Contains(cleanView, "p pause all") || strings.Contains(cleanView, "q quit") {
		t.Errorf("expected interactive footer omitted on clean split completion, got:\n%s", cleanView)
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
	view := StripANSI(model.View())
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

	view := StripANSI(model.View())
	if !strings.Contains(view, "gw.example") || strings.Contains(view, "192.0.2.21") {
		t.Errorf("default DNS view should show hostname and not IP, got:\n%s", view)
	}
	if !strings.Contains(view, "p pause all") {
		t.Errorf("expected 'p pause all' in running split footer, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	view = StripANSI(model.View())
	if !strings.Contains(view, "192.0.2.21") || strings.Contains(view, "gw.example") {
		t.Errorf("IP view after 'n' should show IP and not hostname, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	if model.models[0].displayMode != DisplayModeBoth {
		t.Errorf("expected DisplayModeBoth after second 'n', got %v", model.models[0].displayMode)
	}
	view = StripANSI(model.View())
	if !strings.Contains(view, "host:both") || !strings.Contains(view, "192.0.2.21 (") {
		t.Errorf("Both view after second 'n' should show host:both and IP with hostname prefix, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "e"})
	view = StripANSI(model.View())
	if !strings.Contains(view, "└─") || !strings.Contains(view, "192.0.2.22") {
		t.Errorf("ECMP expanded view after 'e' should show sub-row for 192.0.2.22, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "e"})
	view = StripANSI(model.View())
	if strings.Contains(view, "└─") || strings.Contains(view, "├─") {
		t.Errorf("ECMP collapsed view after second 'e' should hide sub-rows, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "p"})
	view = StripANSI(model.View())
	if !strings.Contains(view, "paused") {
		t.Errorf("paused view after 'p' should show paused, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "p"})
	view = StripANSI(model.View())
	if strings.Contains(view, "paused") {
		t.Errorf("resumed view after second 'p' should hide paused, got:\n%s", view)
	}
}

func TestSplitMTRModel_ExactDividerWidth_NoOverflow(t *testing.T) {
	model := NewSplitMTRModelWithOptions(
		[]string{"8.8.8.8", "1.1.1.1"},
		[]string{"8.8.8.8", "1.1.1.1"},
		MTROptions{Width: 108, NoColor: true},
	)
	longHost := "ae70-0.ncidf203.rbci.orange.net"
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("193.253.83.98"),
			RTT:        3 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: longHost, ASN: 3215},
		},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.168.1.1"),
			RTT:        1 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "tokyo-東京-gateway.example.net"},
		},
	})

	view := model.View()
	if !strings.Contains(view, " │ ") {
		t.Fatalf("expected side-by-side divider at width 108:\n%s", view)
	}
	// Host column must exceed legacy 15-char cap (16+ visible chars of longHost).
	if !strings.Contains(view, "ae70-0.ncidf203.") {
		t.Errorf("expected hostname longer than 15 chars without legacy 15-char cap:\n%s", view)
	}
	for i, line := range strings.Split(view, "\n") {
		if w := DisplayWidth(line); w > 108 {
			t.Errorf("line %d DisplayWidth = %d > 108: %q", i, w, line)
		}
	}
}

func TestSplitMTRModel_NarrowTerminal_FallsBackToStacked(t *testing.T) {
	model := NewSplitMTRModelWithOptions(
		[]string{"8.8.8.8", "1.1.1.1"},
		[]string{"8.8.8.8", "1.1.1.1"},
		MTROptions{Width: 80, NoColor: true},
	)
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.1"),
			RTT:        4 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "router-alpha-long-hostname.example.net"},
		},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe: ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("198.51.100.1"),
			RTT:        6 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "router-beta-long-hostname.example.net"},
		},
	})

	view := model.View()
	if strings.Contains(view, " │ ") {
		t.Errorf("expected stacked layout with no side-by-side divider at width 80:\n%s", view)
	}
	if !strings.Contains(view, "8.8.8.8") || !strings.Contains(view, "1.1.1.1") {
		t.Errorf("stacked layout missing targets:\n%s", view)
	}
	for i, line := range strings.Split(view, "\n") {
		if w := DisplayWidth(line); w > 80 {
			t.Errorf("stacked line %d DisplayWidth = %d > 80: %q", i, w, line)
		}
	}
}

func TestSplitMTRModel_RendersSemanticColorsAndTags(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	model := NewSplitMTRModelWithOptions(
		[]string{"alpha.example", "beta.example"},
		[]string{"192.0.2.10", "198.51.100.10"},
		MTROptions{Width: 120},
	)
	// Pane 0: RL?, NAT, MTU, MPLS
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: 4 * time.Millisecond},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 1, Timeout: true},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 2, IP: net.ParseIP("192.0.2.2"), RTT: 5 * time.Millisecond, NAT: true},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 3, IP: net.ParseIP("192.0.2.3"), RTT: 60 * time.Millisecond, MTU: 1400},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:  4,
			IP:   net.ParseIP("192.0.2.10"),
			RTT:  180 * time.Millisecond,
			MPLS: []hop.MPLSLabel{{Label: 100, S: true}},
		},
	})
	model.HandleEvent(MultiCycleCompleteMsg{TargetIndex: 0, Cycle: 2, Reached: true})

	// Pane 1: ECMP and AS<n>
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("198.51.100.1"), RTT: 3 * time.Millisecond},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("198.51.100.2"), RTT: 4 * time.Millisecond},
	})
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 1,
		Probe: ProbeResultMsg{
			TTL:        2,
			IP:         net.ParseIP("198.51.100.10"),
			RTT:        8 * time.Millisecond,
			Enrichment: hop.Enrichment{ASN: 13335, Hostname: "one.one.one.one"},
		},
	})

	colored := model.View()
	if !strings.Contains(colored, "\x1b[") {
		t.Fatalf("expected ANSI sequences when colors enabled:\n%q", colored)
	}
	plain := StripANSI(colored)
	for _, tag := range []string{"RL?", "NAT", "MTU 1400", "MPLS", "ECMP×2", "AS13335"} {
		if !strings.Contains(plain, tag) {
			t.Errorf("expected tag %q in split view:\n%s", tag, plain)
		}
	}

	DisableColors()
	if noColor := model.View(); strings.Contains(noColor, "\x1b[") {
		t.Errorf("expected zero ANSI after DisableColors:\n%q", noColor)
	}
}

func TestSplitMTRModel_CleanCompletion_ShowsDoneBadge(t *testing.T) {
	model := NewSplitMTRModelWithOptions(
		[]string{"8.8.8.8", "1.1.1.1"},
		[]string{"8.8.8.8", "1.1.1.1"},
		MTROptions{Width: 108, NoColor: true},
	)
	model.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: nil})
	mid := model.View()
	if !strings.Contains(mid, "✓ done") {
		t.Errorf("completed pane 0 should show '✓ done', got:\n%s", mid)
	}
	if strings.Contains(mid, "■ stopped") {
		t.Errorf("cleanly completed pane 0 must not show '■ stopped', got:\n%s", mid)
	}

	model.HandleEvent(RunDoneMsg{TargetIndex: 1, Err: nil})
	final := model.View()
	if got := strings.Count(final, "✓ done"); got != 2 {
		t.Errorf("expected 2 '✓ done' badges on clean split completion, got %d:\n%s", got, final)
	}
	if strings.Contains(final, "■ stopped") {
		t.Errorf("cleanly completed split panes must not show '■ stopped':\n%s", final)
	}
}

func TestSplitMTRModel_CompactTag_PreservesBlackholeRedAndBang(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	// width=100 -> paneWidth = (100-3)/2 = 48 -> tagW = 7 (< len("MTU 1400!")).
	model := NewSplitMTRModelWithOptions(
		[]string{"alpha.example", "beta.example"},
		[]string{"192.0.2.10", "198.51.100.10"},
		MTROptions{Width: 100},
	)
	model.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe: ProbeResultMsg{
			TTL:          1,
			IP:           net.ParseIP("192.0.2.1"),
			RTT:          5 * time.Millisecond,
			MTU:          1400,
			MTUBlackhole: true,
		},
	})

	view := model.View()
	if !strings.Contains(view, "\x1b[31m1400!\x1b[0m") {
		t.Errorf("expected compact red blackhole tag '\\x1b[31m1400!\\x1b[0m' at width 100, got:\n%q", view)
	}
	for i, line := range strings.Split(view, "\n") {
		if w := DisplayWidth(line); w > 100 {
			t.Errorf("line %d DisplayWidth = %d > 100: %q", i, w, StripANSI(line))
		}
	}
}

func TestSplitMTRModel_ResizeEvent_SwitchesStackedAndSideBySide(t *testing.T) {
	model := NewSplitMTRModelWithOptions(
		[]string{"8.8.8.8", "1.1.1.1"},
		[]string{"8.8.8.8", "1.1.1.1"},
		MTROptions{Width: 108, NoColor: true},
	)
	if !strings.Contains(model.View(), " │ ") {
		t.Fatal("expected side-by-side at initial width 108")
	}

	model.HandleEvent(ResizeEvent{Width: 80, Height: 24})
	stacked := model.View()
	if strings.Contains(stacked, " │ ") {
		t.Errorf("expected stacked layout after ResizeEvent(80,24):\n%s", stacked)
	}
	for i, line := range strings.Split(stacked, "\n") {
		if w := DisplayWidth(line); w > 80 {
			t.Errorf("stacked line %d DisplayWidth = %d > 80: %q", i, w, line)
		}
	}

	model.HandleEvent(ResizeEvent{Width: 108, Height: 24})
	if !strings.Contains(model.View(), " │ ") {
		t.Errorf("expected side-by-side restored after ResizeEvent(108,24):\n%s", model.View())
	}
}

func TestSplitMTRModel_HelpOverlayToggleDismissAndIsolation(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	seedSplit := func(width int, noColor bool) (*SplitMTRModel, *atomic.Bool) {
		var paused atomic.Bool
		sm := NewSplitMTRModelWithOptions(
			[]string{"alpha.example", "beta.example"},
			[]string{"192.0.2.10", "198.51.100.10"},
			MTROptions{Width: width, NoColor: noColor},
		)
		sm.pausedAtomic = &paused
		sm.HandleEvent(MultiProbeResultMsg{
			TargetIndex: 0,
			Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: 5 * time.Millisecond, Enrichment: hop.Enrichment{Hostname: "alpha-hop.example"}},
		})
		sm.HandleEvent(MultiCycleCompleteMsg{TargetIndex: 0, Cycle: 1, Reached: false})
		sm.HandleEvent(MultiProbeResultMsg{
			TargetIndex: 1,
			Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("198.51.100.10"), RTT: 7 * time.Millisecond, Enrichment: hop.Enrichment{Hostname: "beta-hop.example"}},
		})
		sm.HandleEvent(MultiCycleCompleteMsg{TargetIndex: 1, Cycle: 1, Reached: true})
		return sm, &paused
	}

	sm, pausedFlag := seedSplit(108, true)

	// Running split footer includes "? help".
	if normal := sm.View(); !strings.Contains(normal, "? help") {
		t.Errorf("split footer missing '? help':\n%s", normal)
	}

	// Open with '?'.
	if quit := sm.HandleEvent(KeyEvent{Key: "?"}); quit {
		t.Fatal("'?' should not quit split view")
	}
	helpView := sm.View()
	for _, want := range []string{
		"gtrace", "alpha.example", "beta.example",
		"Keys", "Legend",
		"Pause / resume all targets", "Reset statistics for all targets",
		"? close help", "esc close", "q quit",
	} {
		if !strings.Contains(helpView, want) {
			t.Errorf("split help overlay missing %q:\n%s", want, helpView)
		}
	}
	if strings.Contains(helpView, "alpha-hop.example") || strings.Contains(helpView, "beta-hop.example") {
		t.Errorf("split help overlay should hide hop rows:\n%s", helpView)
	}

	// Mutating keys ignored while help is open.
	for _, k := range []string{"p", "r", "n", "e"} {
		if quit := sm.HandleEvent(KeyEvent{Key: k}); quit {
			t.Fatalf("key %q should not quit while split help is open", k)
		}
	}
	if pausedFlag.Load() || sm.models[0].IsPaused() || sm.models[1].IsPaused() {
		t.Error("pause changed while split help was open")
	}
	if len(sm.models[0].GetOrderedStats()) != 1 || len(sm.models[1].GetOrderedStats()) != 1 {
		t.Error("stats reset while split help was open")
	}
	if sm.models[0].displayMode != DisplayModeHostname || sm.models[0].showECMP {
		t.Error("displayMode or showECMP mutated while split help was open")
	}

	// Background probing continues accumulating while split help is open.
	sm.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 2, IP: net.ParseIP("192.0.2.10"), RTT: 9 * time.Millisecond, Enrichment: hop.Enrichment{Hostname: "alpha-hop2.example"}},
	})
	sm.HandleEvent(MultiCycleCompleteMsg{TargetIndex: 0, Cycle: 2, Reached: true})

	// Dismiss with 'h', reopen with '?', dismiss with 'esc'.
	if quit := sm.HandleEvent(KeyEvent{Key: "h"}); quit {
		t.Fatal("'h' should close split help without quitting")
	}
	if v := sm.View(); !strings.Contains(v, "alpha-hop.example") || !strings.Contains(v, "alpha-hop2.example") || !strings.Contains(v, "2c ·") || strings.Contains(v, "? close help") {
		t.Errorf("'h' should restore split tables with updates accumulated while help was open:\n%s", v)
	}
	sm.HandleEvent(KeyEvent{Key: "?"})
	if quit := sm.HandleEvent(KeyEvent{Key: "esc"}); quit {
		t.Fatal("'esc' should close split help without quitting")
	}
	if v := sm.View(); !strings.Contains(v, "beta-hop.example") || strings.Contains(v, "? close help") {
		t.Errorf("'esc' should restore split tables:\n%s", v)
	}

	// Auto-hide on 'q'.
	smQuit, _ := seedSplit(108, true)
	smQuit.HandleEvent(KeyEvent{Key: "?"})
	if quit := smQuit.HandleEvent(KeyEvent{Key: "q"}); !quit {
		t.Fatal("'q' should quit split view while help is open")
	}
	quitView := smQuit.View()
	if !strings.Contains(quitView, "alpha-hop.example") || !strings.Contains(quitView, "beta-hop.example") {
		t.Errorf("final split view after 'q' missing hop tables:\n%s", quitView)
	}
	if strings.Contains(quitView, "Keys") || strings.Contains(quitView, "Legend") || strings.Contains(quitView, "? close help") || strings.Contains(quitView, "? help") {
		t.Errorf("final split view after 'q' should omit help overlay and footer:\n%s", quitView)
	}

	// Auto-hide on RunDoneMsg (all targets done).
	smDone, _ := seedSplit(108, true)
	smDone.HandleEvent(KeyEvent{Key: "?"})
	if quit := smDone.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: nil}); quit {
		t.Fatal("should not quit until all split targets complete")
	}
	if quit := smDone.HandleEvent(RunDoneMsg{TargetIndex: 1, Err: nil}); !quit {
		t.Fatal("should quit when all split targets complete")
	}
	doneView := smDone.View()
	if !strings.Contains(doneView, "alpha-hop.example") || !strings.Contains(doneView, "beta-hop.example") {
		t.Errorf("final split view after completion missing hop tables:\n%s", doneView)
	}
	if strings.Contains(doneView, "Keys") || strings.Contains(doneView, "Legend") || strings.Contains(doneView, "? close help") || strings.Contains(doneView, "? help") {
		t.Errorf("final split view after completion should omit help overlay and footer:\n%s", doneView)
	}

	// Single-target SplitMTRModel delegates cleanly.
	single := NewSplitMTRModelWithOptions([]string{"only.example"}, []string{"192.0.2.10"}, MTROptions{Width: 108, NoColor: true})
	single.HandleEvent(MultiProbeResultMsg{
		TargetIndex: 0,
		Probe:       ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.10"), RTT: 4 * time.Millisecond, Enrichment: hop.Enrichment{Hostname: "only-hop.example"}},
	})
	single.HandleEvent(KeyEvent{Key: "?"})
	if v := single.View(); !strings.Contains(v, "Keys") || !strings.Contains(v, "Legend") {
		t.Errorf("single-target SplitMTRModel '?' should show help:\n%s", v)
	}
	single.HandleEvent(KeyEvent{Key: "p"})
	if single.models[0].IsPaused() {
		t.Error("single-target SplitMTRModel 'p' should be ignored while help is open")
	}
	single.HandleEvent(KeyEvent{Key: "esc"})
	if v := single.View(); !strings.Contains(v, "only-hop.example") || strings.Contains(v, "? close help") {
		t.Errorf("single-target SplitMTRModel 'esc' should restore hop table:\n%s", v)
	}

	// Width bounds at 40, 60, 100 (color enabled and disabled).
	for _, width := range []int{40, 60, 100} {
		for _, noColor := range []bool{false, true} {
			sw, _ := seedSplit(width, noColor)
			sw.HandleEvent(KeyEvent{Key: "?"})
			view := sw.View()
			if noColor && strings.Contains(view, "\x1b[") {
				t.Errorf("width=%d noColor=true emitted ANSI:\n%q", width, view)
			}
			lines := strings.Split(view, "\n")
			if len(lines) > 22 {
				t.Errorf("width=%d noColor=%v line count = %d > 22:\n%s", width, noColor, len(lines), StripANSI(view))
			}
			for i, line := range lines {
				if !utf8.ValidString(line) {
					t.Errorf("width=%d noColor=%v line %d invalid UTF-8: %q", width, noColor, i, line)
				}
				if dw := DisplayWidth(line); dw > width {
					t.Errorf("width=%d noColor=%v line %d DisplayWidth = %d > %d: %q", width, noColor, i, dw, width, StripANSI(line))
				}
			}
			plain := StripANSI(view)
			for _, word := range []string{"targets", "both)", "Ctrl+C"} {
				if !strings.Contains(plain, word) {
					t.Errorf("width=%d noColor=%v clipped split key description word %q:\n%s", width, noColor, word, plain)
				}
			}
		}
	}
}
