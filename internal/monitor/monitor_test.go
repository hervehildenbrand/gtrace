package monitor

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

func TestNewMonitor_CreatesMonitor(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMonitor(cfg)

	if m == nil {
		t.Fatal("expected non-nil monitor")
	}
}

func TestMonitorConfig_DefaultValues(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Interval != 10*time.Second {
		t.Errorf("expected interval 10s, got %v", cfg.Interval)
	}
	if cfg.LatencyThreshold != 0 {
		t.Error("expected no latency threshold by default")
	}
	if cfg.LossThreshold != 0 {
		t.Error("expected no loss threshold by default")
	}
}

func TestMonitor_DetectChanges_DetectsRouteChange(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMonitor(cfg)

	// Previous trace
	prev := createTrace([]string{"192.168.1.1", "10.0.0.1", "8.8.8.8"})
	// Current trace with different hop 2
	curr := createTrace([]string{"192.168.1.1", "10.0.0.2", "8.8.8.8"})

	changes := m.DetectChanges(prev, curr)

	if len(changes) == 0 {
		t.Fatal("expected route change to be detected")
	}

	hasRouteChange := false
	for _, c := range changes {
		if c.Type == ChangeTypeRoute {
			hasRouteChange = true
			break
		}
	}
	if !hasRouteChange {
		t.Error("expected ChangeTypeRoute")
	}
}

func TestMonitor_DetectChanges_DetectsNewHop(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMonitor(cfg)

	prev := createTrace([]string{"192.168.1.1", "8.8.8.8"})
	curr := createTrace([]string{"192.168.1.1", "10.0.0.1", "8.8.8.8"})

	changes := m.DetectChanges(prev, curr)

	if len(changes) == 0 {
		t.Fatal("expected changes to be detected")
	}
}

func TestMonitor_DetectChanges_DetectsLatencyIncrease(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LatencyThreshold = 50 * time.Millisecond
	m := NewMonitor(cfg)

	prev := createTraceWithRTT("8.8.8.8", 10*time.Millisecond)
	curr := createTraceWithRTT("8.8.8.8", 100*time.Millisecond)

	changes := m.DetectChanges(prev, curr)

	hasLatencyChange := false
	for _, c := range changes {
		if c.Type == ChangeTypeLatency {
			hasLatencyChange = true
			break
		}
	}
	if !hasLatencyChange {
		t.Error("expected ChangeTypeLatency")
	}
}

func TestMonitor_DetectChanges_DetectsLossIncrease(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LossThreshold = 5.0
	m := NewMonitor(cfg)

	prev := createTraceWithLoss("8.8.8.8", 0)
	curr := createTraceWithLoss("8.8.8.8", 50) // 50% loss

	changes := m.DetectChanges(prev, curr)

	hasLossChange := false
	for _, c := range changes {
		if c.Type == ChangeTypeLoss {
			hasLossChange = true
			break
		}
	}
	if !hasLossChange {
		t.Error("expected ChangeTypeLoss")
	}
}

func TestMonitor_DetectChanges_NoChangeForIdentical(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMonitor(cfg)

	trace := createTrace([]string{"192.168.1.1", "10.0.0.1", "8.8.8.8"})

	changes := m.DetectChanges(trace, trace)

	if len(changes) != 0 {
		t.Errorf("expected no changes, got %d", len(changes))
	}
}

func TestChange_String_FormatsNicely(t *testing.T) {
	change := Change{
		Type:    ChangeTypeRoute,
		Hop:     2,
		Message: "IP changed from 10.0.0.1 to 10.0.0.2",
	}

	str := change.String()

	if str == "" {
		t.Error("expected non-empty string")
	}
}

// Helper functions

func createTrace(ips []string) *hop.TraceResult {
	tr := hop.NewTraceResult("target", ips[len(ips)-1])
	for i, ipStr := range ips {
		h := hop.NewHop(i + 1)
		h.AddProbe(net.ParseIP(ipStr), 5*time.Millisecond)
		tr.AddHop(h)
	}
	return tr
}

func createTraceWithRTT(ip string, rtt time.Duration) *hop.TraceResult {
	tr := hop.NewTraceResult("target", ip)
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP(ip), rtt)
	tr.AddHop(h)
	return tr
}

func createTraceWithLoss(ip string, lossCount int) *hop.TraceResult {
	tr := hop.NewTraceResult("target", ip)
	h := hop.NewHop(1)

	// Add some successful probes and some timeouts
	for i := 0; i < 3-lossCount; i++ {
		h.AddProbe(net.ParseIP(ip), 5*time.Millisecond)
	}
	for i := 0; i < lossCount; i++ {
		h.AddTimeout()
	}

	tr.AddHop(h)
	return tr
}

func createSilentHopTrace(ttl int) *hop.TraceResult {
	tr := hop.NewTraceResult("target", "203.0.113.9")
	for i := 1; i < ttl; i++ {
		h := hop.NewHop(i)
		h.AddProbe(net.ParseIP("203.0.113.1"), 5*time.Millisecond)
		tr.AddHop(h)
	}
	silent := hop.NewHop(ttl)
	silent.AddTimeout()
	silent.AddTimeout()
	silent.AddTimeout()
	tr.AddHop(silent)
	return tr
}

func TestMonitor_SilentHop_NoMPLSAlert(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMonitor(cfg)

	withMPLS := hop.NewTraceResult("target", "203.0.113.1")
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("203.0.113.1"), 5*time.Millisecond)
	h.SetMPLS([]hop.MPLSLabel{{Label: 100, S: true, TTL: 1}})
	withMPLS.AddHop(h)

	silent := createSilentHopTrace(1)

	for _, tc := range []struct {
		name       string
		prev, curr *hop.TraceResult
	}{
		{"responding with MPLS to silent", withMPLS, silent},
		{"silent to responding with MPLS", silent, withMPLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, c := range m.DetectChanges(tc.prev, tc.curr) {
				if c.Type == ChangeTypeMPLS {
					t.Errorf("unexpected MPLS alert for silent hop transition: %s", c)
				}
			}
		})
	}
}

func TestMonitor_NewSilentHop_ShowsStar(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMonitor(cfg)

	short := createTrace([]string{"203.0.113.1"})
	withSilent := createSilentHopTrace(2)

	t.Run("new silent hop", func(t *testing.T) {
		changes := m.DetectChanges(short, withSilent)
		if len(changes) != 1 {
			t.Fatalf("expected 1 change, got %d: %v", len(changes), changes)
		}
		if !strings.Contains(changes[0].Message, "*") {
			t.Errorf("expected '*' in message, got %q", changes[0].Message)
		}
		if strings.Contains(changes[0].Message, "<nil>") {
			t.Errorf("message must not contain <nil>: %q", changes[0].Message)
		}
	})

	t.Run("disappeared silent hop", func(t *testing.T) {
		changes := m.DetectChanges(withSilent, short)
		if len(changes) != 1 {
			t.Fatalf("expected 1 change, got %d: %v", len(changes), changes)
		}
		if !strings.Contains(changes[0].Message, "*") {
			t.Errorf("expected '*' in message, got %q", changes[0].Message)
		}
		if strings.Contains(changes[0].Message, "<nil>") {
			t.Errorf("message must not contain <nil>: %q", changes[0].Message)
		}
	})
}

func TestMonitor_ThresholdCrossing(t *testing.T) {
	countType := func(changes []Change, typ ChangeType) int {
		n := 0
		for _, c := range changes {
			if c.Type == typ {
				n++
			}
		}
		return n
	}

	t.Run("latency crossing, steady, recovery, recross", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.LatencyThreshold = 100 * time.Millisecond
		m := NewMonitor(cfg)

		t50 := createTraceWithRTT("203.0.113.1", 50*time.Millisecond)
		t300 := createTraceWithRTT("203.0.113.1", 300*time.Millisecond)
		t301 := createTraceWithRTT("203.0.113.1", 301*time.Millisecond)

		if got := countType(m.DetectChanges(t50, t300), ChangeTypeLatency); got != 1 {
			t.Fatalf("50->300ms: got %d latency alerts, want 1", got)
		}
		if got := countType(m.DetectChanges(t300, t300), ChangeTypeLatency); got != 0 {
			t.Fatalf("300->300ms: got %d latency alerts, want 0", got)
		}
		if got := countType(m.DetectChanges(t300, t301), ChangeTypeLatency); got != 0 {
			t.Fatalf("300->301ms: got %d latency alerts, want 0", got)
		}
		if got := countType(m.DetectChanges(t301, t50), ChangeTypeLatency); got != 0 {
			t.Fatalf("301->50ms: got %d latency alerts, want 0", got)
		}
		if got := countType(m.DetectChanges(t50, t300), ChangeTypeLatency); got != 1 {
			t.Fatalf("50->300ms after recovery: got %d latency alerts, want 1", got)
		}
	})

	t.Run("latency cycle 1 alerts immediately in DetectChanges and Run", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Interval = 5 * time.Millisecond
		cfg.LatencyThreshold = 100 * time.Millisecond

		t50 := createTraceWithRTT("203.0.113.1", 50*time.Millisecond)
		t300 := createTraceWithRTT("203.0.113.1", 300*time.Millisecond)

		m := NewMonitor(cfg)
		if got := countType(m.DetectChanges(nil, t300), ChangeTypeLatency); got != 1 {
			t.Fatalf("DetectChanges cycle 1 at 300ms: got %d latency alerts, want 1", got)
		}
		if got := countType(m.DetectChanges(t300, t300), ChangeTypeLatency); got != 0 {
			t.Fatalf("DetectChanges cycle 2 at 300ms: got %d latency alerts, want 0", got)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		traces := []*hop.TraceResult{t300, t300, t50, t300}
		idx := 0
		var cycles [][]Change
		runMon := NewMonitor(cfg)
		runMon.SetCallback(func(c []Change) {
			cycles = append(cycles, c)
		})
		_ = runMon.Run(ctx, func(context.Context) (*hop.TraceResult, error) {
			if idx >= len(traces) {
				cancel()
				return traces[len(traces)-1], context.Canceled
			}
			tr := traces[idx]
			idx++
			return tr, nil
		})
		total := 0
		for _, batch := range cycles {
			total += countType(batch, ChangeTypeLatency)
		}
		if total != 2 {
			t.Fatalf("Run cycles [300,300,50,300]: got %d latency alerts, want 2 (cycles=%v)", total, cycles)
		}
	})

	t.Run("loss cycle 1 alerts for 100% loss and re-alerts after recovery", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Interval = 5 * time.Millisecond
		cfg.LossThreshold = 1.0

		loss100 := createTraceWithLoss("203.0.113.1", 3)
		loss0 := createTraceWithLoss("203.0.113.1", 0)

		m := NewMonitor(cfg)
		if got := countType(m.DetectChanges(nil, loss100), ChangeTypeLoss); got != 1 {
			t.Fatalf("cycle 1 100%% loss: got %d loss alerts, want 1", got)
		}
		if got := countType(m.DetectChanges(loss100, loss100), ChangeTypeLoss); got != 0 {
			t.Fatalf("cycle 2 100%% loss: got %d loss alerts, want 0", got)
		}
		if got := countType(m.DetectChanges(loss100, loss0), ChangeTypeLoss); got != 0 {
			t.Fatalf("recovery to 0%% loss: got %d loss alerts, want 0", got)
		}
		if got := countType(m.DetectChanges(loss0, loss100), ChangeTypeLoss); got != 1 {
			t.Fatalf("re-cross to 100%% loss: got %d loss alerts, want 1", got)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		traces := []*hop.TraceResult{loss100, loss100, loss0, loss100}
		idx := 0
		var total int
		runMon := NewMonitor(cfg)
		runMon.SetCallback(func(c []Change) {
			total += countType(c, ChangeTypeLoss)
		})
		_ = runMon.Run(ctx, func(context.Context) (*hop.TraceResult, error) {
			if idx >= len(traces) {
				cancel()
				return traces[len(traces)-1], context.Canceled
			}
			tr := traces[idx]
			idx++
			return tr, nil
		})
		if total != 2 {
			t.Fatalf("Run loss cycles [100,100,0,100]: got %d loss alerts, want 2", total)
		}
	})

	t.Run("silent hop keeps active latency alert", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.LatencyThreshold = 100 * time.Millisecond
		m := NewMonitor(cfg)

		t300 := createTraceWithRTT("203.0.113.1", 300*time.Millisecond)
		silent := createSilentHopTrace(1)

		if got := countType(m.DetectChanges(nil, t300), ChangeTypeLatency); got != 1 {
			t.Fatalf("initial 300ms: got %d latency alerts, want 1", got)
		}
		if got := countType(m.DetectChanges(t300, silent), ChangeTypeLatency); got != 0 {
			t.Fatalf("300ms->silent: got %d latency alerts, want 0", got)
		}
		if !m.latencyActive[1] {
			t.Fatalf("silent hop must not clear latencyActive[1]")
		}
		if got := countType(m.DetectChanges(silent, t300), ChangeTypeLatency); got != 0 {
			t.Fatalf("silent->300ms after active alert: got %d latency alerts, want 0", got)
		}
	})

	t.Run("silent to slow hop alerts without from 0.0ms wording", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.LatencyThreshold = 100 * time.Millisecond
		m := NewMonitor(cfg)

		silent := createSilentHopTrace(1)
		t300 := createTraceWithRTT("203.0.113.1", 300*time.Millisecond)

		changes := m.DetectChanges(silent, t300)
		var latency []Change
		for _, c := range changes {
			if c.Type == ChangeTypeLatency {
				latency = append(latency, c)
			}
		}
		if len(latency) != 1 {
			t.Fatalf("silent->300ms: got %d latency alerts, want 1 (%v)", len(latency), changes)
		}
		if strings.Contains(latency[0].Message, "from 0.0ms") {
			t.Errorf("latency message must not say 'from 0.0ms': %q", latency[0].Message)
		}
		if want := "Latency 300.0ms exceeded threshold 100.0ms"; latency[0].Message != want {
			t.Errorf("latency message = %q, want %q", latency[0].Message, want)
		}
	})
}
