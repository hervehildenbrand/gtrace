package display

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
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

	model.HandleEvent(ProbeResultMsg{
		TTL:     1,
		IP:      ip,
		RTT:     10 * time.Millisecond,
		Timeout: false,
	})

	if len(model.stats) != 1 {
		t.Fatalf("expected 1 stats entry, got %d", len(model.stats))
	}

	stats := model.stats[1]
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

	model.HandleEvent(ProbeResultMsg{
		TTL:     1,
		Timeout: true,
	})

	stats := model.stats[1]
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

	model.HandleEvent(ProbeResultMsg{
		TTL:     1,
		IP:      ip,
		RTT:     10 * time.Millisecond,
		Timeout: false,
		MPLS:    labels,
	})

	stats := model.stats[1]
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

	model.HandleEvent(ProbeResultMsg{
		TTL:        1,
		IP:         ip,
		RTT:        10 * time.Millisecond,
		Timeout:    false,
		Enrichment: enrichment,
	})

	stats := model.stats[1]
	if stats.Enrichment.ASN != 12345 {
		t.Errorf("expected ASN 12345, got %d", stats.Enrichment.ASN)
	}
}

func TestMTRModel_CycleCompleteMsg(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	model.HandleEvent(CycleCompleteMsg{Cycle: 1, Reached: true})

	if model.cycles != 1 {
		t.Errorf("expected cycles 1, got %d", model.cycles)
	}
}

func TestMTRModel_KeyMsg_Quit(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	quit := model.HandleEvent(KeyEvent{Key: "q"})
	if !quit {
		t.Error("expected quit=true on 'q' key")
	}
}

func TestMTRModel_KeyMsg_Pause(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	var paused atomic.Bool
	model.pausedAtomic = &paused

	model.HandleEvent(KeyEvent{Key: "p"})
	if !model.paused {
		t.Error("expected paused true after 'p' key")
	}
	if !paused.Load() {
		t.Error("expected pausedAtomic true after 'p' key")
	}

	model.HandleEvent(KeyEvent{Key: "p"})
	if model.paused {
		t.Error("expected paused false after second 'p' key")
	}
	if paused.Load() {
		t.Error("expected pausedAtomic false after second 'p' key")
	}
}

func TestMTRModel_KeyMsg_Reset(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	model.HandleEvent(ProbeResultMsg{TTL: 1, IP: ip, RTT: 10 * time.Millisecond})
	model.HandleEvent(CycleCompleteMsg{Cycle: 1, Reached: false})
	model.HandleEvent(KeyEvent{Key: "r"})

	if model.cycles != 0 {
		t.Errorf("expected cycles 0 after reset, got %d", model.cycles)
	}
	if len(model.stats) != 0 {
		t.Errorf("expected empty stats after reset, got %d", len(model.stats))
	}
}

func TestMTRModel_View_Header(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	view := model.View()
	if len(view) == 0 {
		t.Error("expected non-empty view")
	}
}

func TestMTRModel_GetStats(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	for ttl := 1; ttl <= 3; ttl++ {
		model.HandleEvent(ProbeResultMsg{TTL: ttl, IP: ip, RTT: time.Duration(ttl) * 10 * time.Millisecond})
	}

	orderedStats := model.GetOrderedStats()
	if len(orderedStats) != 3 {
		t.Fatalf("expected 3 ordered stats, got %d", len(orderedStats))
	}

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

	for _, ttl := range []int{1, 5, 3} {
		model.HandleEvent(ProbeResultMsg{TTL: ttl, IP: ip, RTT: 10 * time.Millisecond})
	}

	if model.maxTTL != 5 {
		t.Errorf("expected maxTTL 5, got %d", model.maxTTL)
	}
}

func TestMTRModel_KeyMsg_ToggleDisplayMode(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	if model.displayMode != DisplayModeHostname {
		t.Errorf("expected initial displayMode to be DisplayModeHostname, got %d", model.displayMode)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	if model.displayMode != DisplayModeIP {
		t.Errorf("expected displayMode DisplayModeIP after first 'n', got %d", model.displayMode)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	if model.displayMode != DisplayModeBoth {
		t.Errorf("expected displayMode DisplayModeBoth after second 'n', got %d", model.displayMode)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	if model.displayMode != DisplayModeHostname {
		t.Errorf("expected displayMode DisplayModeHostname after third 'n', got %d", model.displayMode)
	}
}

func TestMTRModel_IPv6Detection(t *testing.T) {
	modelV4 := NewMTRModel("google.com", "8.8.8.8")
	if modelV4.isIPv6 {
		t.Error("expected isIPv6 false for IPv4 target")
	}
	if !strings.Contains(StripANSI(modelV4.View()), "IPv4") {
		t.Errorf("expected IPv4 metadata in IPv4 view, got:\n%s", StripANSI(modelV4.View()))
	}

	modelV6 := NewMTRModel("google.com", "2001:4860:4860::8888")
	if !modelV6.isIPv6 {
		t.Error("expected isIPv6 true for IPv6 target")
	}
	if !strings.Contains(StripANSI(modelV6.View()), "IPv6") {
		t.Errorf("expected IPv6 metadata in IPv6 view, got:\n%s", StripANSI(modelV6.View()))
	}
}

func TestMTRModel_View_DisplayModeIndicator(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	view := StripANSI(model.View())
	if !containsString(view, "host:dns") {
		t.Errorf("expected host:dns indicator in view for DisplayModeHostname, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	view = StripANSI(model.View())
	if !containsString(view, "host:ip") {
		t.Errorf("expected host:ip indicator in view for DisplayModeIP, got:\n%s", view)
	}

	model.HandleEvent(KeyEvent{Key: "n"})
	view = StripANSI(model.View())
	if !containsString(view, "host:both") {
		t.Errorf("expected host:both indicator in view for DisplayModeBoth, got:\n%s", view)
	}
}

func TestMTRModel_View_StdDevColumn(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("192.168.1.1")

	rtts := []time.Duration{
		10 * time.Millisecond,
		20 * time.Millisecond,
		30 * time.Millisecond,
		15 * time.Millisecond,
		25 * time.Millisecond,
	}
	for _, rtt := range rtts {
		model.HandleEvent(ProbeResultMsg{TTL: 1, IP: ip, RTT: rtt})
	}

	view := StripANSI(model.View())
	if !containsString(view, "StDv") {
		t.Errorf("expected 'StDv' column header in MTR view, got:\n%s", view)
	}

	stats := model.stats[1]
	if stats == nil {
		t.Fatal("expected stats for TTL 1")
	}
	if stats.StdDev() == 0 {
		t.Error("expected non-zero StdDev for varied RTTs")
	}
}

// containsString checks if a string contains a substring (helper for tests)
func containsString(s, substr string) bool {
	return strings.Contains(s, substr)
}

func TestMTRModel_ECMP_Detection(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")

	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 12 * time.Millisecond})

	stats := model.stats[2]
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

	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 12 * time.Millisecond})

	view := StripANSI(model.View())
	if !containsString(view, "ECMP×2") {
		t.Errorf("expected 'ECMP×2' indicator in hop row, got:\n%s", view)
	}
}

func TestMTRModel_NoECMP_SingleIP(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip := net.ParseIP("10.0.0.1")

	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip, RTT: 10 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip, RTT: 12 * time.Millisecond})

	stats := model.stats[2]
	if stats.HasECMP() {
		t.Error("expected HasECMP false for single IP")
	}

	view := StripANSI(model.View())
	if containsString(view, "ECMP×") {
		t.Errorf("expected no ECMP indicator for single IP, got:\n%s", view)
	}
}

func TestMTRModel_KeyMsg_ToggleECMP(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")

	if model.showECMP {
		t.Error("expected showECMP false initially")
	}

	model.HandleEvent(KeyEvent{Key: "e"})
	if !model.showECMP {
		t.Error("expected showECMP true after first 'e' press")
	}

	model.HandleEvent(KeyEvent{Key: "e"})
	if model.showECMP {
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

	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond, Enrichment: e1})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 11 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 12 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 15 * time.Millisecond, Enrichment: e2})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 16 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip3, RTT: 20 * time.Millisecond, Enrichment: e3})

	model.HandleEvent(KeyEvent{Key: "e"})
	view := StripANSI(model.View())

	if !containsString(view, "├─") {
		t.Errorf("expected '├─' tree connector in expanded ECMP view, got:\n%s", view)
	}
	if !containsString(view, "└─") {
		t.Errorf("expected '└─' tree connector in expanded ECMP view, got:\n%s", view)
	}
	if !containsString(view, "10.0.0.2") {
		t.Errorf("expected secondary IP 10.0.0.2 in expanded ECMP view, got:\n%s", view)
	}
	if !containsString(view, "10.0.0.3") {
		t.Errorf("expected secondary IP 10.0.0.3 in expanded ECMP view, got:\n%s", view)
	}
}

func TestMTRModel_ECMP_Expand_HiddenByDefault(t *testing.T) {
	model := NewMTRModel("google.com", "8.8.8.8")
	ip1 := net.ParseIP("10.0.0.1")
	ip2 := net.ParseIP("10.0.0.2")

	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 15 * time.Millisecond})

	view := StripANSI(model.View())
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

	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 10 * time.Millisecond, Enrichment: e1})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 11 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip1, RTT: 12 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: ip2, RTT: 15 * time.Millisecond, Enrichment: e2})

	stats := model.stats[2]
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

	quit := model.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: wantErr})
	if !quit {
		t.Fatal("expected quit=true on RunDoneMsg")
	}
	if model.IsRunning() {
		t.Error("expected running to be false after RunDoneMsg")
	}
	if !errors.Is(model.Err(), wantErr) {
		t.Errorf("expected stored error %v, got %v", wantErr, model.Err())
	}
}

func TestMTRModel_Reset_ResetsCycleCount(t *testing.T) {
	model := NewMTRModel("example.com", "192.0.2.1")
	ip := net.ParseIP("192.0.2.2")

	for c := 1; c <= 5; c++ {
		model.HandleEvent(ProbeResultMsg{TTL: 1, IP: ip, RTT: 10 * time.Millisecond})
		model.HandleEvent(CycleCompleteMsg{Cycle: c, Reached: true})
	}
	if got := model.cycles; got != 5 {
		t.Fatalf("expected cycles 5 before reset, got %d", got)
	}

	model.HandleEvent(KeyEvent{Key: "p"})
	model.HandleEvent(KeyEvent{Key: "r"})
	if got := model.cycles; got != 0 {
		t.Fatalf("expected cycles 0 after reset, got %d", got)
	}
	model.HandleEvent(KeyEvent{Key: "r"})
	model.HandleEvent(KeyEvent{Key: "p"})

	model.HandleEvent(CycleCompleteMsg{Cycle: 6, Reached: true})
	if got := model.cycles; got != 1 {
		t.Errorf("expected cycles 1 on next cycle after reset, got %d", got)
	}
}

func TestMTRView_ShowsMTUAndNAT(t *testing.T) {
	model := NewMTRModel("example.com", "192.0.2.10")
	model.HandleEvent(ProbeResultMsg{
		TTL:          1,
		IP:           net.ParseIP("192.0.2.1"),
		RTT:          5 * time.Millisecond,
		MTU:          1400,
		MTUBlackhole: true,
		NAT:          true,
	})
	model.HandleEvent(ProbeResultMsg{
		TTL:     2,
		Timeout: true,
		MTU:     1492,
	})

	view := StripANSI(model.View())
	if !containsString(view, "MTU 1400!") {
		t.Errorf("expected MTU 1400! in view, got:\n%s", view)
	}
	if !containsString(view, "NAT") {
		t.Errorf("expected NAT in view, got:\n%s", view)
	}
	if !containsString(view, "MTU 1492") {
		t.Errorf("expected MTU 1492 on silent timeout hop in view, got:\n%s", view)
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

	model := NewMTRModel("target.example", "192.0.2.9")
	model.HandleEvent(ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 3, IP: target, RTT: 3 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 4, IP: net.ParseIP("192.0.2.8"), RTT: 4 * time.Millisecond})

	ordered := model.GetOrderedStats()
	if len(ordered) != 2 || ordered[1].TTL != 2 {
		t.Fatalf("expected visible TTLs [1, 2], got %d rows", len(ordered))
	}
	if containsString(model.View(), "192.0.2.8") {
		t.Errorf("expected phantom row TTL 4 (192.0.2.8) to be hidden")
	}

	model.HandleEvent(ProbeResultMsg{TTL: 2, IP: net.ParseIP("192.0.2.2"), RTT: 2 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 3, IP: net.ParseIP("192.0.2.3"), RTT: 3 * time.Millisecond})
	model.HandleEvent(ProbeResultMsg{TTL: 4, IP: target, RTT: 4 * time.Millisecond})

	ordered = model.GetOrderedStats()
	if len(ordered) != 4 || ordered[3].TTL != 4 {
		t.Fatalf("expected TTLs [1..4] after path lengthens, got %d rows", len(ordered))
	}
}

func TestMTR_ResetWhilePaused_KeepsNames(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	model := NewMTRModel("example.com", "192.0.2.10")
	model.HandleEvent(ProbeResultMsg{TTL: 1, IP: ip, RTT: 5 * time.Millisecond})
	model.HandleEvent(EnrichmentMsg{
		IP:         "192.0.2.1",
		Enrichment: hop.Enrichment{ASN: 64500, Hostname: "gw.example"},
	})
	model.HandleEvent(CycleCompleteMsg{Cycle: 2, Reached: false})

	model.HandleEvent(KeyEvent{Key: "p"})
	model.HandleEvent(KeyEvent{Key: "r"})
	model.HandleEvent(KeyEvent{Key: "p"})

	if model.cycles != 0 || len(model.stats) != 0 {
		t.Fatalf("expected cycles=0 and empty stats after reset, got cycles=%d stats=%d", model.cycles, len(model.stats))
	}

	model.HandleEvent(ProbeResultMsg{TTL: 1, IP: ip, RTT: 4 * time.Millisecond})
	if model.stats[1].Sent != 1 {
		t.Errorf("expected Sent=1 after reset + 1 probe, got %d", model.stats[1].Sent)
	}
	view := StripANSI(model.View())
	if !containsString(view, "gw.example") {
		t.Errorf("expected cached hostname 'gw.example' preserved after reset, got:\n%s", view)
	}
	if !containsString(view, "AS64500") {
		t.Errorf("expected cached ASN 'AS64500' preserved after reset, got:\n%s", view)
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

	events := make(chan Event, 32)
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
		pool.Enqueue(ip)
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
		bEvents := make(chan Event, totalIPs)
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
		cEvents := make(chan Event, totalIPs)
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
		m := NewMTRModel("target.example", "192.0.2.10")
		m.HandleEvent(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})
		m.HandleEvent(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})
		m.HandleEvent(ProbeResultMsg{TTL: 2, IP: ipB, RTT: 6 * time.Millisecond})
		m.HandleEvent(EnrichmentMsg{IP: ipB.String(), Enrichment: enrichB})

		s := m.stats[2]
		if !s.PrimaryIP().Equal(ipA) {
			t.Fatalf("primary IP = %v, want %v", s.PrimaryIP(), ipA)
		}
		if pe := s.PrimaryEnrichment(); pe != (hop.Enrichment{}) {
			t.Errorf("PrimaryEnrichment() = %+v, want empty (must not inherit secondary IP B)", pe)
		}
		view := StripANSI(m.View())
		if containsString(view, "router-b.example") || containsString(view, "AS64502") {
			t.Errorf("collapsed row for primary IP A must not show secondary IP B's enrichment:\n%s", view)
		}
		if got := s.IPEnrichments[ipB.String()]; got != enrichB {
			t.Errorf("secondary IP B enrichment = %+v, want %+v", got, enrichB)
		}
	})

	t.Run("earlier_primary_enriched_before_new_primary_takes_over", func(t *testing.T) {
		m := NewMTRModel("target.example", "192.0.2.10")
		m.HandleEvent(ProbeResultMsg{TTL: 2, IP: ipB, RTT: 6 * time.Millisecond})
		m.HandleEvent(EnrichmentMsg{IP: ipB.String(), Enrichment: enrichB})
		m.HandleEvent(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})
		m.HandleEvent(ProbeResultMsg{TTL: 2, IP: ipA, RTT: 5 * time.Millisecond})

		s := m.stats[2]
		if !s.PrimaryIP().Equal(ipA) {
			t.Fatalf("primary IP = %v, want %v", s.PrimaryIP(), ipA)
		}
		if pe := s.PrimaryEnrichment(); pe != (hop.Enrichment{}) {
			t.Errorf("PrimaryEnrichment() = %+v, want empty (must not fall back to IP B)", pe)
		}
		view := StripANSI(m.View())
		if containsString(view, "router-b.example") || containsString(view, "AS64502") {
			t.Errorf("collapsed row for new primary IP A must not show IP B's enrichment:\n%s", view)
		}
	})
}

func TestMTRModel_View_CompletedOmitsFooter(t *testing.T) {
	t.Run("quit_key_omits_footer", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		model.HandleEvent(KeyEvent{Key: "q"})
		if model.running {
			t.Fatal("expected running=false after 'q'")
		}
		if model.Completed() {
			t.Error("expected completed=false after 'q'")
		}
		view := StripANSI(model.View())
		if containsString(view, "p pause") || containsString(view, "q quit") {
			t.Errorf("expected interactive prompt omitted after 'q', got:\n%s", view)
		}
	})

	t.Run("quit_then_rundone_stays_incomplete", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		model.HandleEvent(KeyEvent{Key: "q"})
		model.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: nil})
		if model.Completed() {
			t.Error("expected completed=false when 'q' preceded RunDoneMsg{Err: nil}")
		}
	})

	t.Run("run_done_error_omits_footer", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		model.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: errors.New("boom")})
		if model.running {
			t.Fatal("expected running=false after RunDoneMsg error")
		}
		if model.Completed() {
			t.Error("expected completed=false after RunDoneMsg error")
		}
		view := StripANSI(model.View())
		if containsString(view, "p pause") || containsString(view, "q quit") {
			t.Errorf("expected interactive prompt omitted after error, got:\n%s", view)
		}
	})

	t.Run("run_done_clean_omits_footer", func(t *testing.T) {
		model := NewMTRModel("example.com", "192.0.2.1")
		model.HandleEvent(ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: 5 * time.Millisecond})
		model.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: nil})
		if model.running {
			t.Fatal("expected running=false after RunDoneMsg")
		}
		if !model.Completed() {
			t.Error("expected completed=true after RunDoneMsg{Err: nil}")
		}
		view := StripANSI(model.View())
		if !containsString(view, "192.0.2.1") {
			t.Errorf("expected hop data retained in final view, got:\n%s", view)
		}
		if containsString(view, "p pause") || containsString(view, "q quit") {
			t.Errorf("expected interactive prompt omitted after clean completion, got:\n%s", view)
		}
	})
}

func TestMTRModel_ShortenedRoute_NoFalseRateLimitOrBadges(t *testing.T) {
	target := net.ParseIP("192.0.2.9")
	m := NewMTRModel("target.example", target.String())

	// Initial 4-hop route: hop 2 times out once (no ECMP), hops 1/3/4 at 0% loss, hop 4 reaches target with MPLS and ECMP.
	m.HandleEvent(ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: 1 * time.Millisecond})
	m.HandleEvent(ProbeResultMsg{TTL: 2, Timeout: true})
	m.HandleEvent(ProbeResultMsg{TTL: 3, IP: net.ParseIP("192.0.2.3"), RTT: 3 * time.Millisecond})
	m.HandleEvent(ProbeResultMsg{TTL: 4, IP: net.ParseIP("192.0.2.4"), RTT: 4 * time.Millisecond})
	m.HandleEvent(ProbeResultMsg{
		TTL:  4,
		IP:   target,
		RTT:  4 * time.Millisecond,
		MPLS: []hop.MPLSLabel{{Label: 100, Exp: 0, S: true, TTL: 64}},
	})

	// Route shortens to target at hop 2 with 25% loss (3 recv / 4 sent, single IP so no ECMP at hop 2).
	m.HandleEvent(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	m.HandleEvent(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	m.HandleEvent(ProbeResultMsg{TTL: 2, IP: target, RTT: 2 * time.Millisecond})
	m.HandleEvent(CycleCompleteMsg{Cycle: 2, Reached: true})

	if m.stats[2].RateLimited {
		t.Errorf("hop 2 (now target) must not be flagged RateLimited by hidden downstream hops 3-4")
	}
	if m.stats[3].RateLimited || m.stats[4].RateLimited {
		t.Errorf("hidden hops 3-4 must have RateLimited=false")
	}

	view := StripANSI(m.View())
	if containsString(view, "RL?") {
		t.Errorf("expected no RL? marker for shortened route target, got:\n%s", view)
	}
	if containsString(view, "MPLS") {
		t.Errorf("expected no MPLS badge from hidden hop 4, got:\n%s", view)
	}
	if containsString(view, "ECMP") {
		t.Errorf("expected no ECMP badge from hidden hop 4, got:\n%s", view)
	}
	if !containsString(view, "2 hops") {
		t.Errorf("expected '2 hops' in header, got:\n%s", view)
	}
}

func TestNoColor_AppliesToMTR(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	populate := func(m *MTRModel) {
		m.HandleEvent(ProbeResultMsg{
			TTL:          1,
			IP:           net.ParseIP("192.0.2.1"),
			RTT:          5 * time.Millisecond,
			MPLS:         []hop.MPLSLabel{{Label: 100, Exp: 0, S: true, TTL: 64}},
			MTU:          1400,
			MTUBlackhole: true,
			NAT:          true,
			Enrichment:   hop.Enrichment{ASN: 64500, Hostname: "gw.example"},
		})
		m.HandleEvent(ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.2"),
			RTT:        7 * time.Millisecond,
			Enrichment: hop.Enrichment{ASN: 64501, Hostname: "gw2.example"},
		})
		m.HandleEvent(ProbeResultMsg{TTL: 2, Timeout: true})
		m.HandleEvent(CycleCompleteMsg{Cycle: 1, Reached: false})
		m.HandleEvent(KeyEvent{Key: "e"})
	}

	m := NewMTRModel("target.example", "192.0.2.10")
	populate(m)

	sm := NewSplitMTRModel([]string{"a.example", "b.example"}, []string{"192.0.2.10", "198.51.100.10"})
	populate(sm.models[0])
	populate(sm.models[1])

	if !strings.Contains(m.View(), "\x1b[") {
		t.Fatal("expected ANSI sequences in MTR view when colors are enabled")
	}

	DisableColors()

	if view := m.View(); strings.Contains(view, "\x1b[") {
		t.Errorf("expected no ANSI escape sequences in running MTR view after DisableColors, got:\n%q", view)
	}
	if view := sm.View(); strings.Contains(view, "\x1b[") {
		t.Errorf("expected no ANSI escape sequences in running SplitMTR view after DisableColors, got:\n%q", view)
	}

	m.HandleEvent(RunDoneMsg{TargetIndex: 0, Err: nil})
	if view := m.View(); strings.Contains(view, "\x1b[") {
		t.Errorf("expected no ANSI escape sequences in completed MTR view after DisableColors, got:\n%q", view)
	}
}

func TestMTRModel_View_HeaderShowsGtraceMetaAndState(t *testing.T) {
	opts := MTROptions{
		Protocol:    "tcp",
		Port:        443,
		DiscoverMTU: true,
		Width:       108,
		NoColor:     true,
	}
	m := NewMTRModelWithOptions("cloudflare.com", "104.16.132.229", opts)

	live := m.View()
	if strings.Contains(live, "gtr →") {
		t.Errorf("header still contains legacy 'gtr →':\n%s", live)
	}
	for _, want := range []string{"gtrace", "cloudflare.com", "104.16.132.229", "TCP:443 · IPv4 · MTU", "● live", "0s"} {
		if !strings.Contains(live, want) {
			t.Errorf("live header missing %q:\n%s", want, live)
		}
	}
	// Whole-second elapsed format (never decimal milliseconds like 0.123s or 12ms)
	firstLine := strings.Split(live, "\n")[0]
	if strings.Contains(firstLine, "ms") {
		t.Errorf("header elapsed should use whole seconds, got %q", firstLine)
	}

	// Paused state
	m.HandleEvent(KeyEvent{Key: "p"})
	if paused := m.View(); !strings.Contains(paused, "⏸ paused") || !strings.Contains(paused, "p resume") {
		t.Errorf("paused view missing '⏸ paused' or 'p resume':\n%s", paused)
	}
	m.HandleEvent(KeyEvent{Key: "p"})

	// Clean completion state
	doneModel := NewMTRModelWithOptions("cloudflare.com", "104.16.132.229", opts)
	doneModel.HandleEvent(RunDoneMsg{Err: nil})
	if done := doneModel.View(); !strings.Contains(done, "✓ done") {
		t.Errorf("completed view missing '✓ done':\n%s", done)
	}

	// User stopped state
	stopModel := NewMTRModelWithOptions("cloudflare.com", "104.16.132.229", opts)
	stopModel.HandleEvent(KeyEvent{Key: "q"})
	if stopped := stopModel.View(); !strings.Contains(stopped, "■ stopped") {
		t.Errorf("stopped view missing '■ stopped':\n%s", stopped)
	}

	// Error state
	errModel := NewMTRModelWithOptions("cloudflare.com", "104.16.132.229", opts)
	errModel.HandleEvent(RunDoneMsg{Err: errors.New("socket error")})
	if errored := errModel.View(); !strings.Contains(errored, "✕ error") {
		t.Errorf("error view missing '✕ error':\n%s", errored)
	}
}

func TestMTRModel_View_ResponsiveWidthTiers(t *testing.T) {
	makeModel := func(width int) *MTRModel {
		m := NewMTRModelWithOptions("cloudflare.com", "104.16.132.229", MTROptions{
			Width:   width,
			NoColor: true,
		})
		m.HandleEvent(ProbeResultMsg{
			TTL: 1,
			IP:  net.ParseIP("192.168.1.1"),
			RTT: 2 * time.Millisecond,
			Enrichment: hop.Enrichment{
				Hostname: "very-long-router-hostname-in-東京-datacenter.example.net",
			},
		})
		m.HandleEvent(ProbeResultMsg{
			TTL: 2,
			IP:  net.ParseIP("62.115.140.12"),
			RTT: 58 * time.Millisecond,
			Enrichment: hop.Enrichment{
				ASN:      1299,
				ASOrg:    "Arelion",
				City:     "Paris",
				Country:  "FR",
				Hostname: "par-b1-link.ip.twelve99.net",
			},
			MPLS: []hop.MPLSLabel{{Label: 100, S: true}},
		})
		return m
	}

	// Narrow (80 cols): omits Best/Wrst/StDv/Notes; every line <= 80 cells.
	narrow := makeModel(80).View()
	for _, col := range []string{"Best", "Wrst", "StDv", "Notes"} {
		if strings.Contains(narrow, col) {
			t.Errorf("narrow (80) tier should omit %q:\n%s", col, narrow)
		}
	}
	for i, line := range strings.Split(narrow, "\n") {
		if w := DisplayWidth(line); w > 80 {
			t.Errorf("narrow line %d DisplayWidth = %d > 80: %q", i, w, line)
		}
	}

	// Standard (108 cols): includes full stats + Notes; omits Network/Location; every line <= 108 cells.
	std := makeModel(108).View()
	for _, col := range []string{"#", "Host", "ASN", "Loss%", "Snt", "Best", "Avg", "Wrst", "Last", "StDv", "Trend", "Notes"} {
		if !strings.Contains(std, col) {
			t.Errorf("standard (108) tier missing column %q:\n%s", col, std)
		}
	}
	if !strings.Contains(std, "priv") {
		t.Errorf("standard tier should label private IP as 'priv':\n%s", std)
	}
	for i, line := range strings.Split(std, "\n") {
		if w := DisplayWidth(line); w > 108 {
			t.Errorf("standard line %d DisplayWidth = %d > 108: %q", i, w, line)
		}
	}

	// Wide (144 cols): adds Network (AS org) and Location; every line <= 144 cells.
	wide := makeModel(144).View()
	for _, want := range []string{"Network", "Location", "Arelion", "Paris, FR"} {
		if !strings.Contains(wide, want) {
			t.Errorf("wide (144) tier missing %q:\n%s", want, wide)
		}
	}
	for i, line := range strings.Split(wide, "\n") {
		if w := DisplayWidth(line); w > 144 {
			t.Errorf("wide line %d DisplayWidth = %d > 144: %q", i, w, line)
		}
	}
}

func TestMTRModel_View_SemanticColorsAndZeroLossDim(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	m := NewMTRModelWithOptions("target.example", "192.0.2.10", MTROptions{Width: 108})
	// Hop 1: fast (<50ms, 0% loss)
	m.HandleEvent(ProbeResultMsg{TTL: 1, IP: net.ParseIP("192.0.2.1"), RTT: 12 * time.Millisecond})
	// Hop 2: medium (60ms) + rate-limited loss (>10%, downstream 0%)
	m.HandleEvent(ProbeResultMsg{TTL: 2, IP: net.ParseIP("192.0.2.2"), RTT: 60 * time.Millisecond})
	m.HandleEvent(ProbeResultMsg{TTL: 2, Timeout: true})
	// Hop 3: slow (180ms, 0% loss)
	m.HandleEvent(ProbeResultMsg{TTL: 3, IP: net.ParseIP("192.0.2.10"), RTT: 180 * time.Millisecond})
	m.HandleEvent(CycleCompleteMsg{Cycle: 2, Reached: true})

	view := m.View()
	if !strings.Contains(view, "\x1b[32m") {
		t.Errorf("expected green ANSI (32) for <50ms RTT:\n%q", view)
	}
	if !strings.Contains(view, "\x1b[33m") {
		t.Errorf("expected yellow ANSI (33) for 60ms RTT and RL? loss:\n%q", view)
	}
	if !strings.Contains(view, "\x1b[31m") {
		t.Errorf("expected red ANSI (31) for 180ms RTT:\n%q", view)
	}
	if !strings.Contains(view, "\x1b[2m  0.0%\x1b[0m") {
		t.Errorf("expected dim ANSI (2) for 0.0%% loss:\n%q", view)
	}
	if !strings.Contains(view, "\x1b[33m 50.0%\x1b[0m") {
		t.Errorf("expected yellow ANSI (33) for rate-limited 50.0%% loss (not bold red):\n%q", view)
	}

	DisableColors()
	if plain := m.View(); strings.Contains(plain, "\x1b[") {
		t.Errorf("DisableColors emitted ANSI:\n%q", plain)
	}
}

func TestMTRModel_ResizeEvent_UpdatesTier(t *testing.T) {
	m := NewMTRModelWithOptions("target.example", "192.0.2.10", MTROptions{NoColor: true})
	m.HandleEvent(ProbeResultMsg{
		TTL: 1,
		IP:  net.ParseIP("62.115.140.12"),
		RTT: 10 * time.Millisecond,
		Enrichment: hop.Enrichment{
			ASN:     1299,
			ASOrg:   "Arelion",
			IX:      "DE-CIX",
			City:    "Frankfurt",
			Country: "DE",
		},
	})

	m.HandleEvent(ResizeEvent{Width: 80, Height: 24})
	if v := m.View(); strings.Contains(v, "Best") || strings.Contains(v, "Location") {
		t.Errorf("expected narrow tier after ResizeEvent(80,24), got:\n%s", v)
	}

	m.HandleEvent(ResizeEvent{Width: 144, Height: 30})
	if v := m.View(); !strings.Contains(v, "Network") || !strings.Contains(v, "Location") || !strings.Contains(v, "DE-CIX") {
		t.Errorf("expected wide tier with IX location after ResizeEvent(144,30), got:\n%s", v)
	}
}

func TestMTRModel_HelpOverlayToggleAndDismiss(t *testing.T) {
	m := NewMTRModelWithOptions("cloudflare.com", "104.16.132.229", MTROptions{
		Width:   108,
		NoColor: true,
	})
	m.HandleEvent(ProbeResultMsg{
		TTL:        1,
		IP:         net.ParseIP("192.0.2.1"),
		RTT:        5 * time.Millisecond,
		Enrichment: hop.Enrichment{Hostname: "gw.example.net"},
	})
	m.HandleEvent(CycleCompleteMsg{Cycle: 1, Reached: false})

	normal := m.View()
	if !strings.Contains(normal, "? help") {
		t.Errorf("normal running footer missing '? help':\n%s", normal)
	}
	if !strings.Contains(normal, "gw.example.net") {
		t.Fatalf("expected seeded hop in normal view:\n%s", normal)
	}

	// Open with '?'.
	if quit := m.HandleEvent(KeyEvent{Key: "?"}); quit {
		t.Fatal("'?' should not quit")
	}
	helpView := m.View()
	for _, want := range []string{
		"gtrace", "cloudflare.com", "● live",
		"Keys", "Legend",
		"Pause / resume", "Reset statistics", "Cycle host display", "Toggle ECMP", "? / h", "Quit",
		"<50ms", "50-150ms", ">=150ms",
		"0%", "1-10%", ">10%",
		"MPLS", "ECMP", "RL?", "FLAP", "NAT", "MTU!", "^TTL",
		"? close help", "esc close", "q quit",
	} {
		if !strings.Contains(helpView, want) {
			t.Errorf("help overlay missing %q:\n%s", want, helpView)
		}
	}
	if strings.Contains(helpView, "gw.example.net") {
		t.Errorf("help overlay should hide hop rows:\n%s", helpView)
	}

	// Toggle off with '?'.
	if quit := m.HandleEvent(KeyEvent{Key: "?"}); quit {
		t.Fatal("second '?' should not quit")
	}
	restored := m.View()
	if !strings.Contains(restored, "gw.example.net") || strings.Contains(restored, "? close help") {
		t.Errorf("second '?' should restore hop rows and close help:\n%s", restored)
	}

	// Open with 'h', dismiss with 'esc'.
	if quit := m.HandleEvent(KeyEvent{Key: "h"}); quit {
		t.Fatal("'h' should not quit")
	}
	if v := m.View(); !strings.Contains(v, "Keys") || !strings.Contains(v, "Legend") {
		t.Errorf("'h' should open help overlay:\n%s", v)
	}
	if quit := m.HandleEvent(KeyEvent{Key: "esc"}); quit {
		t.Fatal("'esc' should close help without quitting")
	}
	if v := m.View(); !strings.Contains(v, "gw.example.net") || strings.Contains(v, "? close help") {
		t.Errorf("'esc' should restore hop rows:\n%s", v)
	}

	// 'esc' when help is already closed is a no-op.
	if quit := m.HandleEvent(KeyEvent{Key: "esc"}); quit {
		t.Fatal("'esc' when help is closed should not quit")
	}
	if !m.IsRunning() {
		t.Error("model should still be running after 'esc' with help closed")
	}
}

func TestMTRModel_HelpOverlayBlocksMutatingKeysAndKeepsProbing(t *testing.T) {
	var pausedFlag atomic.Bool
	m := NewMTRModelWithOptions("target.example", "192.0.2.10", MTROptions{
		Width:   108,
		NoColor: true,
	})
	m.pausedAtomic = &pausedFlag
	m.HandleEvent(ProbeResultMsg{
		TTL:        1,
		IP:         net.ParseIP("192.0.2.1"),
		RTT:        4 * time.Millisecond,
		Enrichment: hop.Enrichment{Hostname: "hop1.example"},
	})
	m.HandleEvent(CycleCompleteMsg{Cycle: 1, Reached: false})

	// Open help overlay.
	m.HandleEvent(KeyEvent{Key: "?"})

	// Mutating keys must be ignored while help is open.
	for _, k := range []string{"r", "p", "n", "e"} {
		if quit := m.HandleEvent(KeyEvent{Key: k}); quit {
			t.Fatalf("key %q should not quit while help is open", k)
		}
	}
	if len(m.GetOrderedStats()) != 1 {
		t.Errorf("stats reset while help open: got %d hops, want 1", len(m.GetOrderedStats()))
	}
	if m.cycles != 1 {
		t.Errorf("cycles changed while help open: got %d, want 1", m.cycles)
	}
	if m.IsPaused() || pausedFlag.Load() {
		t.Error("paused toggled while help open")
	}
	if m.displayMode != DisplayModeHostname {
		t.Errorf("displayMode changed while help open: got %v, want DisplayModeHostname", m.displayMode)
	}
	if m.showECMP {
		t.Error("showECMP toggled while help open")
	}

	// Background probing continues while help is open.
	m.HandleEvent(ProbeResultMsg{
		TTL:        2,
		IP:         net.ParseIP("192.0.2.10"),
		RTT:        11 * time.Millisecond,
		Enrichment: hop.Enrichment{Hostname: "target.example"},
	})
	m.HandleEvent(CycleCompleteMsg{Cycle: 2, Reached: true})

	// Close help: new hop and cycle must appear.
	m.HandleEvent(KeyEvent{Key: "esc"})
	view := m.View()
	if !strings.Contains(view, "hop1.example") || !strings.Contains(view, "target.example") {
		t.Errorf("restored table missing hops accumulated while help was open:\n%s", view)
	}
	if !strings.Contains(view, "2 cycles") {
		t.Errorf("restored header missing updated cycle count:\n%s", view)
	}
}

func TestMTRModel_HelpOverlayAutoHidesOnQuitAndCompletion(t *testing.T) {
	seed := func() *MTRModel {
		m := NewMTRModelWithOptions("target.example", "192.0.2.10", MTROptions{
			Width:   108,
			NoColor: true,
		})
		m.HandleEvent(ProbeResultMsg{
			TTL:        1,
			IP:         net.ParseIP("192.0.2.10"),
			RTT:        8 * time.Millisecond,
			Enrichment: hop.Enrichment{Hostname: "hop1.example"},
		})
		m.HandleEvent(CycleCompleteMsg{Cycle: 1, Reached: true})
		m.HandleEvent(KeyEvent{Key: "?"})
		return m
	}

	t.Run("quit via q", func(t *testing.T) {
		m := seed()
		if quit := m.HandleEvent(KeyEvent{Key: "q"}); !quit {
			t.Fatal("'q' should quit even when help is open")
		}
		final := m.View()
		if !strings.Contains(final, "hop1.example") {
			t.Errorf("final frame missing hop rows:\n%s", final)
		}
		if strings.Contains(final, "Keys") || strings.Contains(final, "Legend") || strings.Contains(final, "? close help") || strings.Contains(final, "? help") {
			t.Errorf("final frame after quit should omit help overlay and footer:\n%s", final)
		}
	})

	t.Run("quit via ctrl+c", func(t *testing.T) {
		m := seed()
		if quit := m.HandleEvent(KeyEvent{Key: "ctrl+c"}); !quit {
			t.Fatal("'ctrl+c' should quit even when help is open")
		}
		final := m.View()
		if !strings.Contains(final, "hop1.example") || strings.Contains(final, "Keys") || strings.Contains(final, "Legend") {
			t.Errorf("final frame after ctrl+c should show hop rows without help:\n%s", final)
		}
	})

	t.Run("completion via RunDoneMsg", func(t *testing.T) {
		m := seed()
		if quit := m.HandleEvent(RunDoneMsg{Err: nil}); !quit {
			t.Fatal("RunDoneMsg should end live view")
		}
		final := m.View()
		if !strings.Contains(final, "✓ done") || !strings.Contains(final, "hop1.example") {
			t.Errorf("final frame after completion missing '✓ done' or hop rows:\n%s", final)
		}
		if strings.Contains(final, "Keys") || strings.Contains(final, "Legend") || strings.Contains(final, "? close help") || strings.Contains(final, "? help") {
			t.Errorf("final frame after completion should omit help overlay and footer:\n%s", final)
		}
	})
}

func TestMTRModel_HelpOverlayWidthAndHeightBounds(t *testing.T) {
	orig := ColorsEnabled()
	t.Cleanup(func() { SetColorsEnabled(orig) })
	SetColorsEnabled(true)

	for _, width := range []int{40, 60, 80, 108} {
		for _, noColor := range []bool{false, true} {
			m := NewMTRModelWithOptions("cloudflare.com", "104.16.132.229", MTROptions{
				Width:   width,
				NoColor: noColor,
			})
			m.HandleEvent(KeyEvent{Key: "?"})
			view := m.View()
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
			// Even at 40 columns, key descriptions wrap cleanly instead of clipping words.
			plain := StripANSI(view)
			for _, word := range []string{"hostname", "IP", "both)", "ECMP", "Ctrl+C"} {
				if !strings.Contains(plain, word) {
					t.Errorf("width=%d noColor=%v clipped key description word %q:\n%s", width, noColor, word, plain)
				}
			}
		}
	}
}
