package display

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"github.com/muesli/termenv"
)

func TestNewMTRModel(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	if model.target != "google.com" {
		t.Errorf("expected target 'google.com', got %s", model.target)
	}
	if model.targetIP != "8.8.8.8" {
		t.Errorf("expected targetIP '8.8.8.8', got %s", model.targetIP)
	}
	if model.running != true {
		t.Errorf("expected running true, got false")
	}
	if model.paused != false {
		t.Errorf("expected paused false, got true")
	}
	if model.cycles != 0 {
		t.Errorf("expected cycles 0, got %d", model.cycles)
	}
}

func TestMTRModel_ProbeResultMsg_NewHop(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	msg := ProbeResultMsg{
		TTL:     1,
		IP:      ip,
		RTT:     10 * time.Millisecond,
		Timeout: false,
	}

	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	if len(m.stats) != 1 {
		t.Fatalf("expected 1 stats entry, got %d", len(m.stats))
	}

	stats := m.stats[1]
	if stats == nil {
		t.Fatal("expected stats for TTL 1")
	}
	if stats.Sent != 1 {
		t.Errorf("expected Sent 1, got %d", stats.Sent)
	}
	if stats.Recv != 1 {
		t.Errorf("expected Recv 1, got %d", stats.Recv)
	}
}

func TestMTRModel_ProbeResultMsg_Timeout(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	msg := ProbeResultMsg{
		TTL:     1,
		Timeout: true,
	}

	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	stats := m.stats[1]
	if stats.Sent != 1 {
		t.Errorf("expected Sent 1, got %d", stats.Sent)
	}
	if stats.Recv != 0 {
		t.Errorf("expected Recv 0, got %d", stats.Recv)
	}
}

func TestMTRModel_ProbeResultMsg_WithMPLS(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	labels := []hop.MPLSLabel{
		{Label: 100, Exp: 0, S: true, TTL: 64},
	}

	msg := ProbeResultMsg{
		TTL:     1,
		IP:      ip,
		RTT:     10 * time.Millisecond,
		Timeout: false,
		MPLS:    labels,
	}

	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	stats := m.stats[1]
	if len(stats.MPLS) != 1 {
		t.Errorf("expected 1 MPLS label, got %d", len(stats.MPLS))
	}
}

func TestMTRModel_ProbeResultMsg_WithEnrichment(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	enrichment := hop.Enrichment{
		ASN:      12345,
		ASOrg:    "Test Org",
		Hostname: "router.test.com",
	}

	msg := ProbeResultMsg{
		TTL:        1,
		IP:         ip,
		RTT:        10 * time.Millisecond,
		Timeout:    false,
		Enrichment: enrichment,
	}

	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	stats := m.stats[1]
	if stats.Enrichment.ASN != 12345 {
		t.Errorf("expected ASN 12345, got %d", stats.Enrichment.ASN)
	}
}

func TestMTRModel_CycleCompleteMsg(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	msg := CycleCompleteMsg{Cycle: 1, Reached: true}
	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	if m.cycles != 1 {
		t.Errorf("expected cycles 1, got %d", m.cycles)
	}
}

func TestMTRModel_KeyMsg_Quit(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}}
	_, cmd := model.Update(msg)

	// Should return tea.Quit
	if cmd == nil {
		t.Error("expected tea.Quit command, got nil")
	}
}

func TestMTRModel_KeyMsg_Pause(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	var paused atomic.Bool
	model.pausedAtomic = &paused

	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}}
	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	if !m.paused {
		t.Error("expected paused true after 'p' key")
	}
	if !paused.Load() {
		t.Error("expected pausedAtomic true after 'p' key")
	}

	// Press again to unpause
	newModel, _ = m.Update(msg)
	m = newModel.(*MTRModel)

	if m.paused {
		t.Error("expected paused false after second 'p' key")
	}
	if paused.Load() {
		t.Error("expected pausedAtomic false after second 'p' key")
	}
}

func TestMTRModel_KeyMsg_Reset(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	// Add some data
	probeMsg := ProbeResultMsg{TTL: 1, IP: ip, RTT: 10 * time.Millisecond}
	newModel, _ := model.Update(probeMsg)
	cycleMsg := CycleCompleteMsg{Cycle: 1, Reached: false}
	newModel, _ = newModel.Update(cycleMsg)
	m := newModel.(*MTRModel)

	// Press 'r' to reset
	resetMsg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}}
	newModel, _ = m.Update(resetMsg)
	m = newModel.(*MTRModel)

	if m.cycles != 0 {
		t.Errorf("expected cycles 0 after reset, got %d", m.cycles)
	}
	if len(m.stats) != 0 {
		t.Errorf("expected empty stats after reset, got %d", len(m.stats))
	}
}

func TestMTRModel_View_Header(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	view := model.View()

	// Check that view contains key elements
	if len(view) == 0 {
		t.Error("expected non-empty view")
	}
}

func TestMTRModel_GetStats(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	// Add probes for TTL 1, 2, 3
	var m tea.Model = model
	for ttl := 1; ttl <= 3; ttl++ {
		msg := ProbeResultMsg{TTL: ttl, IP: ip, RTT: time.Duration(ttl) * 10 * time.Millisecond}
		m, _ = m.Update(msg)
	}

	mtr := m.(*MTRModel)
	orderedStats := mtr.GetOrderedStats()

	if len(orderedStats) != 3 {
		t.Fatalf("expected 3 ordered stats, got %d", len(orderedStats))
	}

	// Should be ordered by TTL
	for i, stats := range orderedStats {
		expectedTTL := i + 1
		if stats.TTL != expectedTTL {
			t.Errorf("expected TTL %d at index %d, got %d", expectedTTL, i, stats.TTL)
		}
	}
}

func TestMTRModel_MaxTTL(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	// Add probes for TTL 1, 5, 3 (out of order)
	var m tea.Model = model
	for _, ttl := range []int{1, 5, 3} {
		msg := ProbeResultMsg{TTL: ttl, IP: ip, RTT: 10 * time.Millisecond}
		m, _ = m.Update(msg)
	}

	mtr := m.(*MTRModel)
	if mtr.maxTTL != 5 {
		t.Errorf("expected maxTTL 5, got %d", mtr.maxTTL)
	}
}

func TestMTRModel_KeyMsg_ToggleDisplayMode(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	// Initial mode should be DisplayModeHostname
	if model.displayMode != DisplayModeHostname {
		t.Errorf("expected initial displayMode to be DisplayModeHostname, got %d", model.displayMode)
	}

	// Press 'n' to toggle to DisplayModeIP
	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}}
	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	if m.displayMode != DisplayModeIP {
		t.Errorf("expected displayMode DisplayModeIP after first 'n', got %d", m.displayMode)
	}

	// Press 'n' again to toggle to DisplayModeBoth
	newModel, _ = m.Update(msg)
	m = newModel.(*MTRModel)

	if m.displayMode != DisplayModeBoth {
		t.Errorf("expected displayMode DisplayModeBoth after second 'n', got %d", m.displayMode)
	}

	// Press 'n' again to wrap back to DisplayModeHostname
	newModel, _ = m.Update(msg)
	m = newModel.(*MTRModel)

	if m.displayMode != DisplayModeHostname {
		t.Errorf("expected displayMode DisplayModeHostname after third 'n', got %d", m.displayMode)
	}
}

func TestMTRModel_IPv6Detection(t *testing.T) {
	// IPv4 target
	modelV4 := NewMTRModel("google.com", "8.8.8.8")
	if modelV4.isIPv6 {
		t.Error("expected isIPv6 false for IPv4 target")
	}
	if modelV4.getHostColumnWidth() != colHostIPv4 {
		t.Errorf("expected column width %d for IPv4, got %d", colHostIPv4, modelV4.getHostColumnWidth())
	}

	// IPv6 target
	modelV6 := NewMTRModel("google.com", "2001:4860:4860::8888")
	if !modelV6.isIPv6 {
		t.Error("expected isIPv6 true for IPv6 target")
	}
	if modelV6.getHostColumnWidth() != colHostIPv6 {
		t.Errorf("expected column width %d for IPv6, got %d", colHostIPv6, modelV6.getHostColumnWidth())
	}
}

func TestMTRModel_View_DisplayModeIndicator(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	// DisplayModeHostname (default) should show [DNS]
	view := model.View()
	if !containsString(view, "[DNS]") {
		t.Error("expected [DNS] indicator in view for DisplayModeHostname")
	}

	// Toggle to DisplayModeIP
	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}}
	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	view = m.View()
	if !containsString(view, "[IP]") {
		t.Error("expected [IP] indicator in view for DisplayModeIP")
	}

	// Toggle to DisplayModeBoth
	newModel, _ = m.Update(msg)
	m = newModel.(*MTRModel)

	view = m.View()
	if !containsString(view, "[Both]") {
		t.Error("expected [Both] indicator in view for DisplayModeBoth")
	}
}

func TestMTRModel_View_StdDevColumn(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	// Add varied RTT probes to generate non-zero StdDev
	var m tea.Model = model
	rtts := []time.Duration{
		10 * time.Millisecond,
		20 * time.Millisecond,
		30 * time.Millisecond,
		15 * time.Millisecond,
		25 * time.Millisecond,
	}
	for _, rtt := range rtts {
		msg := ProbeResultMsg{TTL: 1, IP: ip, RTT: rtt}
		m, _ = m.Update(msg)
	}

	mtr := m.(*MTRModel)
	view := mtr.View()

	// Verify the header contains the StDev column
	if !containsString(view, "StDev") {
		t.Error("expected 'StDev' column header in MTR view")
	}

	// Verify the stats row contains a non-zero StdDev value
	stats := mtr.stats[1]
	if stats == nil {
		t.Fatal("expected stats for TTL 1")
	}
	stdDev := stats.StdDev()
	if stdDev == 0 {
		t.Error("expected non-zero StdDev for varied RTTs")
	}
}

// containsString checks if a string contains a substring (helper for tests)
func containsString(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsStringHelper(s, substr))
}

func containsStringHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestMTRModel_ECMP_Detection(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")

	// Two different IPs at the same TTL = ECMP
	var m tea.Model = model
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 12 * time.Millisecond})

	mtr := m.(*MTRModel)
	stats := mtr.stats[2]
	if stats == nil {
		t.Fatal("expected stats for TTL 2")
	}
	if !stats.HasECMP() {
		t.Error("expected HasECMP true for two IPs at same TTL")
	}
	if stats.UniqueIPCount() != 2 {
		t.Errorf("expected UniqueIPCount 2, got %d", stats.UniqueIPCount())
	}
}

func TestMTRModel_ECMP_StatusBar(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")

	var m tea.Model = model
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 12 * time.Millisecond})

	mtr := m.(*MTRModel)
	view := mtr.View()

	if !containsString(view, "ECMP") {
		t.Error("expected 'ECMP' in status bar when ECMP is detected")
	}
	if !containsString(view, "[ECMP:2]") {
		t.Error("expected '[ECMP:2]' indicator in hop row")
	}
}

func TestMTRModel_NoECMP_SingleIP(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("10.0.0.1")

	var m tea.Model = model
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip, RTT: 10 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip, RTT: 12 * time.Millisecond})

	mtr := m.(*MTRModel)
	stats := mtr.stats[2]
	if stats.HasECMP() {
		t.Error("expected HasECMP false for single IP")
	}

	view := mtr.View()
	if containsString(view, "[ECMP") {
		t.Error("expected no ECMP indicator for single IP")
	}
}

func TestMTRModel_KeyMsg_ToggleECMP(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	// Initial state: showECMP should be false
	if model.showECMP {
		t.Error("expected showECMP false initially")
	}

	// Press 'e' to enable
	msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}}
	newModel, _ := model.Update(msg)
	m := newModel.(*MTRModel)

	if !m.showECMP {
		t.Error("expected showECMP true after first 'e' press")
	}

	// Press 'e' again to disable
	newModel, _ = m.Update(msg)
	m = newModel.(*MTRModel)

	if m.showECMP {
		t.Error("expected showECMP false after second 'e' press")
	}
}

func TestMTRModel_ECMP_Expand_ShowsSubRows(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")
	ip3 := net.ParseIP("10.0.0.3")

	e1 := hop.Enrichment{ASN: 100, Hostname: "router1.example.com"}
	e2 := hop.Enrichment{ASN: 100, Hostname: "router2.example.com"}
	e3 := hop.Enrichment{ASN: 200, Hostname: "router3.example.com"}

	var m tea.Model = model
	// ip1 ×3 (primary), ip2 ×2, ip3 ×1
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond, Enrichment: e1})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 11 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 12 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 15 * time.Millisecond, Enrichment: e2})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 16 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip3, RTT: 20 * time.Millisecond, Enrichment: e3})

	mtr := m.(*MTRModel)

	// Enable ECMP expand
	mtr.mu.Lock()
	mtr.showECMP = true
	mtr.mu.Unlock()

	view := mtr.View()

	// Should contain tree connectors for sub-rows
	if !containsString(view, "├─") {
		t.Error("expected '├─' tree connector in expanded ECMP view")
	}
	if !containsString(view, "└─") {
		t.Error("expected '└─' tree connector in expanded ECMP view")
	}

	// Should show secondary IPs (ip2 and ip3, not ip1 which is the primary on the main row)
	if !containsString(view, "10.0.0.2") {
		t.Error("expected secondary IP 10.0.0.2 in expanded ECMP view")
	}
	if !containsString(view, "10.0.0.3") {
		t.Error("expected secondary IP 10.0.0.3 in expanded ECMP view")
	}
}

func TestMTRModel_ECMP_Expand_HiddenByDefault(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")

	var m tea.Model = model
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 15 * time.Millisecond})

	mtr := m.(*MTRModel)

	// showECMP is false by default
	view := mtr.View()

	if containsString(view, "├─") {
		t.Error("expected no '├─' tree connector when ECMP expand is off")
	}
	if containsString(view, "└─") {
		t.Error("expected no '└─' tree connector when ECMP expand is off")
	}
}

func TestMTRModel_ECMP_WithEnrichment(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")

	e1 := hop.Enrichment{ASN: 100, Hostname: "router1.example.com"}
	e2 := hop.Enrichment{ASN: 200, Hostname: "router2.example.com"}

	var m tea.Model = model
	// ip1 seen 3 times, ip2 seen once — ip1 is primary
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond, Enrichment: e1})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 11 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 12 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 15 * time.Millisecond, Enrichment: e2})

	mtr := m.(*MTRModel)
	stats := mtr.stats[2]

	primary := stats.PrimaryIP()
	if !primary.Equal(ip1) {
		t.Errorf("expected primary IP %v, got %v", ip1, primary)
	}
	pe := stats.PrimaryEnrichment()
	if pe.ASN != 100 {
		t.Errorf("expected primary enrichment ASN 100, got %d", pe.ASN)
	}
}

func TestMTRModel_RunDone_Quits(t *testing.T) {
	model := NewMTRModel("example.com", "192.0.2.1")
	wantErr := errors.New("tracer failed")

	updated, cmd := model.Update(RunDoneMsg{TargetIndex: 0, Err: wantErr})
	m := updated.(*MTRModel)

	if cmd == nil {
		t.Fatal("expected tea.Quit command on RunDoneMsg, got nil")
	}
	if cmd() != tea.Quit() {
		t.Errorf("expected tea.Quit message from command")
	}
	if m.IsRunning() {
		t.Error("expected running to be false after RunDoneMsg")
	}
	if !errors.Is(m.err, wantErr) {
		t.Errorf("expected stored error %v, got %v", wantErr, m.err)
	}
}

func TestMTRModel_Reset_ResetsCycleCount(t *testing.T) {
	model := NewMTRModel("example.com", "192.0.2.1")
	ip := net.ParseIP("192.0.2.2")

	var m tea.Model = model
	for c := 1; c <= 5; c++ {
		m, _ = m.Update(ProbeResultMsg{TTL: 1, IP: ip, RTT: 10 * time.Millisecond})
		m, _ = m.Update(CycleCompleteMsg{Cycle: c, Reached: true})
	}
	if got := m.(*MTRModel).cycles; got != 5 {
		t.Fatalf("expected cycles 5 before reset, got %d", got)
	}

	// Pause, press 'r' to reset, press 'r' again while paused, then resume.
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	if got := m.(*MTRModel).cycles; got != 0 {
		t.Fatalf("expected cycles 0 after reset, got %d", got)
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})

	// Next tracer cycle (6) should display as 1, never snapping back to 6.
	m, _ = m.Update(CycleCompleteMsg{Cycle: 6, Reached: true})
	if got := m.(*MTRModel).cycles; got != 1 {
		t.Errorf("expected cycles 1 on next cycle after reset, got %d", got)
	}
}

func TestMTRView_ShowsMTUAndNAT(t *testing.T) {
	model := NewMTRModel("example.com", "192.0.2.10")
	var m tea.Model = model
	m, _ = m.Update(ProbeResultMsg{
		TTL:          1,
		IP:           net.ParseIP("192.0.2.1"),
		RTT:          5 * time.Millisecond,
		MTU:          1400,
		MTUBlackhole: true,
		NAT:          true,
	})
	m, _ = m.Update(ProbeResultMsg{
		TTL:     2,
		Timeout: true,
		MTU:     1492,
	})

	view := m.(*MTRModel).View()
	if !containsString(view, "[MTU:1400!]") {
		t.Errorf("expected [MTU:1400!] in view, got:\n%s", view)
	}
	if !containsString(view, "[NAT]") {
		t.Errorf("expected [NAT] in view, got:\n%s", view)
	}
	if !containsString(view, "[MTU:1492]") {
		t.Errorf("expected [MTU:1492] on silent timeout hop in view, got:\n%s", view)
	}
}

func TestTargetTTL(t *testing.T) {
	target := net.ParseIP("192.0.2.9")
	if got := TargetTTL(nil, target); got != 0 {
		t.Errorf("TargetTTL(nil) = %d, want 0", got)
	}
	if got := TargetTTL(map[int]*HopStats{}, nil); got != 0 {
		t.Errorf("TargetTTL(empty, nil) = %d, want 0", got)
	}

	s1 := NewHopStats(1)
	s1.AddProbe(net.ParseIP("192.0.2.1"), time.Millisecond)
	s3 := NewHopStats(3)
	s3.AddProbe(target, 3*time.Millisecond)
	s5 := NewHopStats(5)
	s5.AddProbe(target, 5*time.Millisecond)

	stats := map[int]*HopStats{1: s1, 3: s3, 5: s5}
	if got := TargetTTL(stats, net.ParseIP("192.0.2.99")); got != 0 {
		t.Errorf("TargetTTL(unmatched) = %d, want 0", got)
	}
	if got := TargetTTL(stats, target); got != 3 {
		t.Errorf("TargetTTL = %d, want smallest matching TTL 3", got)
	}

	// Model hides rows beyond TargetTTL and shows them again if path lengthens.
	var m tea.Model = NewMTRModel("target.example", "192.0.2.9")
	m, _ = m.Update(ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 3, IP: target, RTT: 3 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 4, IP: net.ParseIP("192.0.2.8"), RTT: 4 * time.Millisecond})

	ordered := m.(*MTRModel).GetOrderedStats()
	if len(ordered) != 2 || ordered[1].TTL != 2 {
		t.Fatalf("expected visible TTLs [1, 2], got %d rows", len(ordered))
	}
	if containsString(m.(*MTRModel).View(), "192.0.2.8") {
		t.Errorf("expected phantom row TTL 4 (192.0.2.8) to be hidden")
	}

	// Path lengthens: TTL 2 and 3 become transit routers, TTL 4 becomes target.
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: net.ParseIP("192.0.2.2"), RTT: 2 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 3, IP: net.ParseIP("192.0.2.3"), RTT: 3 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 4, IP: target, RTT: 4 * time.Millisecond})

	ordered = m.(*MTRModel).GetOrderedStats()
	if len(ordered) != 4 || ordered[3].TTL != 4 {
		t.Fatalf("expected TTLs [1..4] after path lengthens, got %d rows", len(ordered))
	}
}

func TestMTR_ResetWhilePaused_KeepsNames(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	var m tea.Model = NewMTRModel("example.com", "192.0.2.10")
	m, _ = m.Update(ProbeResultMsg{TTL: 1, IP: ip, RTT: 5 * time.Millisecond})
	m, _ = m.Update(EnrichmentMsg{
		IP:         "192.0.2.1",
		Enrichment: hop.Enrichment{ASN: 64500, Hostname: "gw.example"},
	})
	m, _ = m.Update(CycleCompleteMsg{Cycle: 2, Reached: false})

	// Pause, reset, resume.
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})

	mtr := m.(*MTRModel)
	if mtr.cycles != 0 || len(mtr.stats) != 0 {
		t.Fatalf("expected cycles=0 and empty stats after reset, got cycles=%d stats=%d", mtr.cycles, len(mtr.stats))
	}

	// Next probe without inline enrichment should immediately reuse cached name and ASN.
	m, _ = m.Update(ProbeResultMsg{TTL: 1, IP: ip, RTT: 4 * time.Millisecond})
	mtr = m.(*MTRModel)
	if mtr.stats[1].Sent != 1 {
		t.Errorf("expected Sent=1 after reset + 1 probe, got %d", mtr.stats[1].Sent)
	}
	view := mtr.View()
	if !containsString(view, "gw.example") {
		t.Errorf("expected cached hostname 'gw.example' preserved after reset, got:\n%s", view)
	}
	if !containsString(view, "[AS64500]") {
		t.Errorf("expected cached ASN '[AS64500]' preserved after reset, got:\n%s", view)
	}
}

func TestMTR_SlowEnrichment_DoesNotDelayProbes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int64
	var active atomic.Int64
	var peak atomic.Int64

	lookup := func(ctx context.Context, ip net.IP) hop.Enrichment {
		calls.Add(1)
		cur := active.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)

		select {
		case <-time.After(200 * time.Millisecond):
		case <-ctx.Done():
			return hop.Enrichment{}
		}
		return hop.Enrichment{Hostname: "host-" + ip.String()}
	}

	events := make(chan tea.Msg, 32)
	pool := NewEnrichmentPool(ctx, events, 8, lookup)

	ips := []net.IP{
		net.ParseIP("192.0.2.1"),
		net.ParseIP("192.0.2.2"),
		net.ParseIP("192.0.2.3"),
		net.ParseIP("192.0.2.4"),
		net.ParseIP("192.0.2.5"),
	}

	start := time.Now()
	for i, ip := range ips {
		pool.Enqueue(ip)
		pool.Enqueue(ip) // duplicate must be deduplicated
		events <- ProbeResultMsg{TTL: i + 1, IP: ip, RTT: time.Millisecond}
	}

	gotProbes := 0
	gotEnrich := 0
	for gotProbes < len(ips) {
		msg := <-events
		switch msg.(type) {
		case ProbeResultMsg:
			gotProbes++
		case EnrichmentMsg:
			gotEnrich++
		}
	}
	if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
		t.Fatalf("slow enrichment delayed probes: took %v (want < 200ms)", elapsed)
	}

	// Wait for in-flight lookups before closing events and verify deduplication + bound.
	pool.Wait()
	close(events)
	for msg := range events {
		if _, ok := msg.(EnrichmentMsg); ok {
			gotEnrich++
		}
	}

	if gotEnrich != len(ips) {
		t.Errorf("got %d EnrichmentMsg, want %d", gotEnrich, len(ips))
	}
	if got := calls.Load(); got != int64(len(ips)) {
		t.Errorf("got %d lookup calls, want %d (deduplicated)", got, len(ips))
	}
	if got := peak.Load(); got > 8 {
		t.Errorf("peak concurrent lookups = %d, want <= 8", got)
	}

	t.Run("bounded_8_workers", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var bCalls, bActive, bPeak atomic.Int64
		bLookup := func(ctx context.Context, ip net.IP) hop.Enrichment {
			bCalls.Add(1)
			cur := bActive.Add(1)
			for {
				prev := bPeak.Load()
				if cur <= prev || bPeak.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer bActive.Add(-1)

			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				return hop.Enrichment{}
			}
			return hop.Enrichment{Hostname: "host-" + ip.String()}
		}

		const totalIPs = 12
		bEvents := make(chan tea.Msg, totalIPs)
		bPool := NewEnrichmentPool(ctx, bEvents, 8, bLookup)
		for i := 1; i <= totalIPs; i++ {
			bPool.Enqueue(net.IPv4(192, 0, 2, byte(i)))
		}
		bPool.Wait()
		close(bEvents)

		got := 0
		for msg := range bEvents {
			if _, ok := msg.(EnrichmentMsg); ok {
				got++
			}
		}
		if got != totalIPs || bCalls.Load() != totalIPs {
			t.Errorf("got %d messages and %d calls, want %d each", got, bCalls.Load(), totalIPs)
		}
		if p := bPeak.Load(); p <= 1 || p > 8 {
			t.Errorf("peak concurrent lookups = %d, want in [2, 8] for %d unique IPs", p, totalIPs)
		}
	})

	t.Run("cancel_skips_queued_lookups", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{}, 12)
		var cCalls atomic.Int64

		cLookup := func(ctx context.Context, ip net.IP) hop.Enrichment {
			cCalls.Add(1)
			started <- struct{}{}
			<-ctx.Done()
			return hop.Enrichment{Hostname: "should-not-emit"}
		}

		const totalIPs = 12
		cEvents := make(chan tea.Msg, totalIPs)
		cPool := NewEnrichmentPool(ctx, cEvents, 8, cLookup)
		for i := 1; i <= totalIPs; i++ {
			cPool.Enqueue(net.IPv4(198, 51, 100, byte(i)))
		}
		for i := 0; i < 8; i++ {
			<-started
		}
		cancel()

		done := make(chan struct{})
		go func() {
			cPool.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("Wait() did not return promptly after context cancellation")
		}
		close(cEvents)

		if got := cCalls.Load(); got != 8 {
			t.Errorf("got %d lookup calls, want 8 (4 queued lookups skipped on cancel)", got)
		}
		if got := len(cEvents); got != 0 {
			t.Errorf("got %d emitted EnrichmentMsg after cancel, want 0", got)
		}
	})
}

func TestMTR_ECMP_AsyncNonPrimaryEnrichment_DoesNotClobberPrimary(t *testing.T) {
	ipA := net.ParseIP("192.0.2.1")
	ipB := net.ParseIP("192.0.2.2")
	enrichB := hop.Enrichment{ASN: 64502, Hostname: "router-b.example"}

	t.Run("secondary_enriched_while_primary_unmatched", func(t *testing.T) {
		var m tea.Model = NewMTRModel("target.example", "192.0.2.10")
		m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})
		m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})
		m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ipB, RTT: 6 * time.Millisecond})
		m, _ = m.Update(EnrichmentMsg{IP: ipB.String(), Enrichment: enrichB})

		mtr := m.(*MTRModel)
		s := mtr.stats[2]
		if !s.PrimaryIP().Equal(ipA) {
			t.Fatalf("primary IP = %v, want %v", s.PrimaryIP(), ipA)
		}
		if pe := s.PrimaryEnrichment(); pe != (hop.Enrichment{}) {
			t.Errorf("PrimaryEnrichment() = %+v, want empty (must not inherit secondary IP B)", pe)
		}
		view := mtr.View()
		if containsString(view, "router-b.example") || containsString(view, "AS64502") {
			t.Errorf("collapsed row for primary IP A must not show secondary IP B's enrichment:\n%s", view)
		}
		if got := s.IPEnrichments[ipB.String()]; got != enrichB {
			t.Errorf("secondary IP B enrichment = %+v, want %+v", got, enrichB)
		}
	})

	t.Run("earlier_primary_enriched_before_new_primary_takes_over", func(t *testing.T) {
		var m tea.Model = NewMTRModel("target.example", "192.0.2.10")
		m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ipB, RTT: 6 * time.Millisecond})
		m, _ = m.Update(EnrichmentMsg{IP: ipB.String(), Enrichment: enrichB})
		m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})
		m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})

		mtr := m.(*MTRModel)
		s := mtr.stats[2]
		if !s.PrimaryIP().Equal(ipA) {
			t.Fatalf("primary IP = %v, want %v", s.PrimaryIP(), ipA)
		}
		if pe := s.PrimaryEnrichment(); pe != (hop.Enrichment{}) {
			t.Errorf("PrimaryEnrichment() = %+v, want empty (must not fall back to IP B)", pe)
		}
		view := mtr.View()
		if containsString(view, "router-b.example") || containsString(view, "AS64502") {
			t.Errorf("collapsed row for new primary IP A must not show IP B's enrichment:\n%s", view)
		}
	})
}

func TestMTRModel_View_CompletedOmitsFooter(t *testing.T) {
	t.Run("quit_key_omits_footer", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
		m := updated.(*MTRModel)
		if m.running {
			t.Fatal("expected running=false after 'q'")
		}
		if m.completed {
			t.Error("expected completed=false after 'q'")
		}
		view := m.View()
		if containsString(view, "Press 'e' expand ECMP") {
			t.Errorf("expected interactive prompt omitted after 'q', got:\n%s", view)
		}
	})

	t.Run("quit_then_rundone_stays_incomplete", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
		updated, _ = updated.Update(RunDoneMsg{TargetIndex: 0, Err: nil})
		m := updated.(*MTRModel)
		if m.completed {
			t.Error("expected completed=false when 'q' preceded RunDoneMsg{Err: nil}")
		}
	})

	t.Run("run_done_error_omits_footer", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		updated, _ := model.Update(RunDoneMsg{TargetIndex: 0, Err: errors.New("boom")})
		m := updated.(*MTRModel)
		if m.running {
			t.Fatal("expected running=false after RunDoneMsg error")
		}
		if m.completed {
			t.Error("expected completed=false after RunDoneMsg error")
		}
		view := m.View()
		if containsString(view, "Press 'e' expand ECMP") {
			t.Errorf("expected interactive prompt omitted after error, got:\n%s", view)
		}
	})

	t.Run("run_done_clean_omits_footer", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		var m tea.Model = model
		m, _ = m.Update(ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: 5 * time.Millisecond})
		m, _ = m.Update(RunDoneMsg{TargetIndex: 0, Err: nil})
		mtr := m.(*MTRModel)
		if mtr.running {
			t.Fatal("expected running=false after RunDoneMsg")
		}
		if !mtr.completed {
			t.Error("expected completed=true after RunDoneMsg{Err: nil}")
		}
		view := mtr.View()
		if !containsString(view, "192.0.2.1") {
			t.Errorf("expected hop data retained in final view, got:\n%s", view)
		}
		if containsString(view, "Press 'e' expand ECMP") {
			t.Errorf("expected interactive prompt omitted after clean completion, got:\n%s", view)
		}
	})
}

func TestMTRModel_ShortenedRoute_NoFalseRateLimitOrBadges(t *testing.T) {
	target := net.ParseIP("192.0.2.9")
	var m tea.Model = NewMTRModel("target.example", target.String())

	// Initial 4-hop route: hop 2 times out once (no ECMP), hops 1/3/4 at 0% loss, hop 4 reaches target with MPLS and ECMP.
	m, _ = m.Update(ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: 1 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, Timeout: true})
	m, _ = m.Update(ProbeResultMsg{TTL: 3, IP: net.ParseIP("192.0.2.3"), RTT: 3 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 4, IP: net.ParseIP("192.0.2.4"), RTT: 4 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{
		TTL:  4,
		IP:   target,
		RTT:  4 * time.Millisecond,
		MPLS: []hop.MPLSLabel{{Label: 100, Exp: 0, S: true, TTL: 64}},
	})

	// Route shortens to target at hop 2 with 25% loss (3 recv / 4 sent, single IP so no ECMP at hop 2).
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	m, _ = m.Update(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	m, _ = m.Update(CycleCompleteMsg{Cycle: 2, Reached: true})

	mtr := m.(*MTRModel)
	if mtr.stats[2].RateLimited {
		t.Errorf("hop 2 (now target) must not be flagged RateLimited by hidden downstream hops 3-4")
	}
	if mtr.stats[3].RateLimited || mtr.stats[4].RateLimited {
		t.Errorf("hidden hops 3-4 must have RateLimited=false")
	}

	view := mtr.View()
	if containsString(view, "[RL?]") {
		t.Errorf("expected no [RL?] marker for shortened route target, got:\n%s", view)
	}
	statusLine := ""
	for _, line := range strings.Split(view, "\n") {
		if containsString(line, "Cycles:") {
			statusLine = line
			break
		}
	}
	if statusLine == "" {
		t.Fatalf("expected status bar line in view:\n%s", view)
	}
	if containsString(statusLine, "MPLS") {
		t.Errorf("expected no MPLS badge from hidden hop 4, got status line: %q", statusLine)
	}
	if containsString(statusLine, "ECMP") {
		t.Errorf("expected no ECMP badge from hidden hop 4, got status line: %q", statusLine)
	}
	if !containsString(statusLine, "Hops: 2") {
		t.Errorf("expected Hops: 2 in status bar, got: %q", statusLine)
	}
}

func TestNoColor_AppliesToMTR(t *testing.T) {
	orig := lipgloss.ColorProfile()
	t.Cleanup(func() { lipgloss.SetColorProfile(orig) })
	lipgloss.SetColorProfile(termenv.TrueColor)

	populate := func(m *MTRModel) {
		var model tea.Model = m
		model, _ = model.Update(ProbeResultMsg{
			TTL:          1,
			IP:           net.ParseIP("192.0.2.1"),
			RTT:          5 * time.Millisecond,
			MPLS:         []hop.MPLSLabel{{Label: 100, Exp: 0, S: true, TTL: 64}},
			MTU:          1400,
			MTUBlackhole: true,
			NAT:          true,
			Enrichment:   hop.Enrichment{ASN: 64500, Hostname: "gw.example"},
		})
		model, _ = model.Update(ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.2"),
			RTT:        7 * time.Millisecond,
			Enrichment: hop.Enrichment{ASN: 64501, Hostname: "gw2.example"},
		})
		model, _ = model.Update(ProbeResultMsg{TTL: 2, Timeout: true})
		model, _ = model.Update(CycleCompleteMsg{Cycle: 1, Reached: false})
		m.mu.Lock()
		m.showECMP = true
		m.mu.Unlock()
	}

	m := NewMTRModel("target.example", "192.0.2.10")
	populate(m)

	sm := NewSplitMTRModel([]string{"a.example", "b.example"}, []string{"192.0.2.10", "198.51.100.10"})
	populate(sm.models[0])
	populate(sm.models[1])

	if !strings.Contains(m.View(), "\x1b[") {
		t.Fatal("expected ANSI sequences in MTR view when TrueColor profile is forced")
	}

	DisableColors()

	if view := m.View(); strings.Contains(view, "\x1b[") {
		t.Errorf("expected no ANSI escape sequences in running MTR view after DisableColors, got:\n%q", view)
	}
	if view := sm.View(); strings.Contains(view, "\x1b[") {
		t.Errorf("expected no ANSI escape sequences in running SplitMTR view after DisableColors, got:\n%q", view)
	}

	m.Update(RunDoneMsg{TargetIndex: 0, Err: nil})
	if view := m.View(); strings.Contains(view, "\x1b[") {
		t.Errorf("expected no ANSI escape sequences in completed MTR view after DisableColors, got:\n%q", view)
	}
}
