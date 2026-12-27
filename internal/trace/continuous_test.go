package trace

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// mockContinuousTracer is a mock implementation of Tracer for testing.
type mockContinuousTracer struct {
	traceFn func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error)
}

func (m *mockContinuousTracer) Trace(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
	return m.traceFn(ctx, target, callback)
}

func TestNewContinuousTracer(t *testing.T) {
	cfg := DefaultConfig()
	mockTracer := &mockContinuousTracer{}

	ct := NewContinuousTracer(cfg, mockTracer, time.Second)

	if ct == nil {
		t.Fatal("expected non-nil ContinuousTracer")
	}
	if ct.interval != time.Second {
		t.Errorf("expected interval 1s, got %v", ct.interval)
	}
}

func TestContinuousTracer_Run_SingleCycle(t *testing.T) {
	cfg := DefaultConfig()

	// Track callback invocations
	var results []ProbeResult
	var mu sync.Mutex

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			result := hop.NewTraceResult(target.String(), target.String())

			// Simulate 3 hops
			for ttl := 1; ttl <= 3; ttl++ {
				h := hop.NewHop(ttl)
				h.AddProbe(net.ParseIP("192.168.1."+string(rune('0'+ttl))), time.Duration(ttl)*10*time.Millisecond)
				result.AddHop(h)
				if callback != nil {
					callback(h)
				}
			}

			result.ReachedTarget = true
			return result, nil
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 100*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	target := net.ParseIP("8.8.8.8")

	probeCallback := func(result ProbeResult) {
		mu.Lock()
		results = append(results, result)
		mu.Unlock()
	}

	cycleCallback := func(cycle int, reached bool) {
		// Cycle completed
	}

	err := ct.Run(ctx, target, probeCallback, cycleCallback)

	// Should complete due to context timeout
	if err != nil && err != context.DeadlineExceeded {
		t.Errorf("unexpected error: %v", err)
	}

	mu.Lock()
	resultCount := len(results)
	mu.Unlock()

	// Should have at least 3 results (from one cycle)
	if resultCount < 3 {
		t.Errorf("expected at least 3 probe results, got %d", resultCount)
	}
}

func TestContinuousTracer_Run_MultipleCycles(t *testing.T) {
	cfg := DefaultConfig()

	cycleCount := 0
	var mu sync.Mutex

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			mu.Lock()
			cycleCount++
			mu.Unlock()

			result := hop.NewTraceResult(target.String(), target.String())

			h := hop.NewHop(1)
			h.AddProbe(net.ParseIP("192.168.1.1"), 10*time.Millisecond)
			result.AddHop(h)
			if callback != nil {
				callback(h)
			}

			result.ReachedTarget = true
			return result, nil
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 50*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	defer cancel()

	target := net.ParseIP("8.8.8.8")

	err := ct.Run(ctx, target, func(ProbeResult) {}, func(int, bool) {})

	if err != nil && err != context.DeadlineExceeded {
		t.Errorf("unexpected error: %v", err)
	}

	mu.Lock()
	cycles := cycleCount
	mu.Unlock()

	// With 180ms timeout and 50ms interval, should get at least 2 cycles
	if cycles < 2 {
		t.Errorf("expected at least 2 cycles, got %d", cycles)
	}
}

func TestContinuousTracer_Run_CycleCallback(t *testing.T) {
	cfg := DefaultConfig()

	var cycles []int
	var mu sync.Mutex

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			result := hop.NewTraceResult(target.String(), target.String())
			h := hop.NewHop(1)
			h.AddProbe(net.ParseIP("192.168.1.1"), 10*time.Millisecond)
			result.AddHop(h)
			result.ReachedTarget = true
			return result, nil
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 30*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	target := net.ParseIP("8.8.8.8")

	cycleCallback := func(cycle int, reached bool) {
		mu.Lock()
		cycles = append(cycles, cycle)
		mu.Unlock()
	}

	err := ct.Run(ctx, target, func(ProbeResult) {}, cycleCallback)

	if err != nil && err != context.DeadlineExceeded {
		t.Errorf("unexpected error: %v", err)
	}

	mu.Lock()
	cycleList := cycles
	mu.Unlock()

	// Should have at least 2 cycles recorded
	if len(cycleList) < 2 {
		t.Errorf("expected at least 2 cycle callbacks, got %d", len(cycleList))
	}

	// Cycles should be sequential
	for i, c := range cycleList {
		if c != i+1 {
			t.Errorf("expected cycle %d at index %d, got %d", i+1, i, c)
		}
	}
}

func TestContinuousTracer_Run_Cancellation(t *testing.T) {
	cfg := DefaultConfig()

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			// Check for cancellation
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}

			result := hop.NewTraceResult(target.String(), target.String())
			h := hop.NewHop(1)
			h.AddProbe(net.ParseIP("192.168.1.1"), 10*time.Millisecond)
			result.AddHop(h)
			return result, nil
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, time.Second)

	ctx, cancel := context.WithCancel(context.Background())

	target := net.ParseIP("8.8.8.8")

	// Cancel immediately
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()

	err := ct.Run(ctx, target, func(ProbeResult) {}, func(int, bool) {})

	if err != context.Canceled {
		t.Errorf("expected context.Canceled error, got %v", err)
	}
}

func TestContinuousTracer_Run_ProbeResultConversion(t *testing.T) {
	cfg := DefaultConfig()

	var results []ProbeResult
	var mu sync.Mutex

	targetIP := net.ParseIP("8.8.8.8")
	hopIP := net.ParseIP("192.168.1.1")

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			result := hop.NewTraceResult(target.String(), target.String())

			h := hop.NewHop(1)
			h.AddProbe(hopIP, 10*time.Millisecond)
			h.SetMPLS([]hop.MPLSLabel{{Label: 100, Exp: 0, S: true, TTL: 64}})
			result.AddHop(h)

			if callback != nil {
				callback(h)
			}

			result.ReachedTarget = true
			return result, nil
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 100*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	probeCallback := func(pr ProbeResult) {
		mu.Lock()
		results = append(results, pr)
		mu.Unlock()
	}

	ct.Run(ctx, targetIP, probeCallback, func(int, bool) {})

	mu.Lock()
	defer mu.Unlock()

	if len(results) < 1 {
		t.Fatal("expected at least 1 probe result")
	}

	pr := results[0]
	if pr.TTL != 1 {
		t.Errorf("expected TTL 1, got %d", pr.TTL)
	}
	if !pr.IP.Equal(hopIP) {
		t.Errorf("expected IP %v, got %v", hopIP, pr.IP)
	}
	if pr.RTT != 10*time.Millisecond {
		t.Errorf("expected RTT 10ms, got %v", pr.RTT)
	}
	if pr.Timeout {
		t.Error("expected Timeout false")
	}
	if len(pr.MPLS) != 1 {
		t.Errorf("expected 1 MPLS label, got %d", len(pr.MPLS))
	}
}

func TestContinuousTracer_Run_TimeoutProbe(t *testing.T) {
	cfg := DefaultConfig()

	var results []ProbeResult
	var mu sync.Mutex

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			result := hop.NewTraceResult(target.String(), target.String())

			h := hop.NewHop(1)
			h.AddTimeout() // Timeout probe
			result.AddHop(h)

			if callback != nil {
				callback(h)
			}

			return result, nil
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 100*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	probeCallback := func(pr ProbeResult) {
		mu.Lock()
		results = append(results, pr)
		mu.Unlock()
	}

	ct.Run(ctx, net.ParseIP("8.8.8.8"), probeCallback, func(int, bool) {})

	mu.Lock()
	defer mu.Unlock()

	if len(results) < 1 {
		t.Fatal("expected at least 1 probe result")
	}

	pr := results[0]
	if !pr.Timeout {
		t.Error("expected Timeout true for timeout probe")
	}
	if pr.IP != nil {
		t.Error("expected nil IP for timeout probe")
	}
}

func TestContinuousTracer_Run_ErrorWaitsInterval(t *testing.T) {
	cfg := DefaultConfig()

	var traceCalls atomic.Int64
	var cycleCalls atomic.Int64

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			if traceCalls.Add(1) == 1 {
				result := hop.NewTraceResult(target.String(), target.String())
				h := hop.NewHop(1)
				h.AddProbe(net.ParseIP("192.0.2.2"), 1*time.Millisecond)
				result.AddHop(h)
				result.ReachedTarget = true
				return result, nil
			}
			return nil, errors.New("network is unreachable")
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 30*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	err := ct.Run(ctx, net.ParseIP("192.0.2.1"), nil, func(int, bool) {
		cycleCalls.Add(1)
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if got := cycleCalls.Load(); got != 1 {
		t.Errorf("expected cycleCallback called once for initial success, got %d calls", got)
	}
	if got := traceCalls.Load(); got < 2 || got > 4 {
		t.Errorf("expected bounded Trace calls in [2, 4] over 80ms with 30ms interval, got %d", got)
	}
}

func TestContinuousTracer_StopsAtCycles(t *testing.T) {
	cfg := DefaultConfig()
	var traceCalls atomic.Int64
	var cycles []int

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			traceCalls.Add(1)
			result := hop.NewTraceResult(target.String(), target.String())
			result.ReachedTarget = true
			return result, nil
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 5*time.Millisecond)
	ct.Cycles = 3

	err := ct.Run(context.Background(), net.ParseIP("192.0.2.1"), nil, func(cycle int, reached bool) {
		cycles = append(cycles, cycle)
	})
	if err != nil {
		t.Fatalf("expected nil error when cycles complete, got %v", err)
	}
	if got := traceCalls.Load(); got != 3 {
		t.Errorf("expected 3 trace calls, got %d", got)
	}
	if len(cycles) != 3 || cycles[0] != 1 || cycles[1] != 2 || cycles[2] != 3 {
		t.Errorf("expected cycles [1 2 3], got %v", cycles)
	}
}

func TestContinuousTracer_FirstError_Returned(t *testing.T) {
	cfg := DefaultConfig()
	wantErr := errors.New("operation not permitted")
	var traceCalls atomic.Int64
	var cycleCalls atomic.Int64

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			traceCalls.Add(1)
			return nil, wantErr
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 5*time.Second)

	start := time.Now()
	err := ct.Run(context.Background(), net.ParseIP("192.0.2.1"), nil, func(int, bool) {
		cycleCalls.Add(1)
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected error %v, got %v", wantErr, err)
	}
	if got := traceCalls.Load(); got != 1 {
		t.Errorf("expected 1 trace attempt on first-cycle error, got %d", got)
	}
	if got := cycleCalls.Load(); got != 0 {
		t.Errorf("expected 0 cycle callbacks, got %d", got)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("expected immediate return on first-cycle error, took %v", elapsed)
	}
}

func TestContinuousTracer_LaterErrors_WaitInterval(t *testing.T) {
	cfg := DefaultConfig()
	var traceCalls atomic.Int64

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			if traceCalls.Add(1) == 1 {
				result := hop.NewTraceResult(target.String(), target.String())
				result.ReachedTarget = true
				return result, nil
			}
			return nil, errors.New("temporary failure")
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 20*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_ = ct.Run(ctx, net.ParseIP("192.0.2.1"), nil, nil)
	elapsed := time.Since(start)

	if elapsed < 3*20*time.Millisecond {
		t.Errorf("expected later errors to wait interval (elapsed >= 60ms), took %v", elapsed)
	}
	if got := traceCalls.Load(); got > 6 {
		t.Errorf("expected at most 6 trace calls in 100ms with 20ms interval, got %d", got)
	}
	if got := traceCalls.Load(); got < 2 {
		t.Errorf("expected at least 2 trace calls, got %d", got)
	}
}

func TestContinuousTracer_FailedCyclesAreBounded(t *testing.T) {
	cfg := DefaultConfig()
	transientErr := errors.New("network unreachable")
	var traceCalls atomic.Int64
	var cycleCalls atomic.Int64

	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			if traceCalls.Add(1) == 1 {
				result := hop.NewTraceResult(target.String(), target.String())
				result.ReachedTarget = true
				return result, nil
			}
			return nil, transientErr
		},
	}

	ct := NewContinuousTracer(cfg, mockTracer, 1*time.Millisecond)
	ct.Cycles = 3

	err := ct.Run(context.Background(), net.ParseIP("192.0.2.1"), nil, func(int, bool) {
		cycleCalls.Add(1)
	})
	if err == nil {
		t.Fatal("expected error after 5 consecutive failures, got nil")
	}
	if !errors.Is(err, transientErr) {
		t.Errorf("expected wrapped error %v, got %v", transientErr, err)
	}
	if got := cycleCalls.Load(); got != 1 {
		t.Errorf("expected only 1 successful cycle callback, got %d", got)
	}
	if got := traceCalls.Load(); got != 6 {
		t.Errorf("expected 1 success + 5 consecutive failures = 6 calls, got %d", got)
	}
}

func TestContinuousTracer_Pause(t *testing.T) {
	cfg := DefaultConfig()
	var paused atomic.Bool
	paused.Store(true)

	var traceCalls atomic.Int64
	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			traceCalls.Add(1)
			result := hop.NewTraceResult(target.String(), target.String())
			result.ReachedTarget = true
			return result, nil
		},
	}

	// Sub-check 1: while paused, no trace starts and cancelling ctx exits cleanly.
	ct := NewContinuousTracer(cfg, mockTracer, 5*time.Millisecond)
	ct.Paused = &paused

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	err := ct.Run(ctx, net.ParseIP("192.0.2.1"), nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded while paused, got %v", err)
	}
	if got := traceCalls.Load(); got != 0 {
		t.Errorf("expected 0 trace calls while paused, got %d", got)
	}

	// Sub-check 2: unpausing resumes cycles and completes.
	ct2 := NewContinuousTracer(cfg, mockTracer, 5*time.Millisecond)
	ct2.Paused = &paused
	ct2.Cycles = 2

	done := make(chan error, 1)
	go func() {
		done <- ct2.Run(context.Background(), net.ParseIP("192.0.2.1"), nil, nil)
	}()

	time.Sleep(50 * time.Millisecond)
	if got := traceCalls.Load(); got != 0 {
		t.Fatalf("expected 0 trace calls before unpause, got %d", got)
	}

	paused.Store(false)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error after unpause and completing cycles, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tracer to resume after unpause")
	}

	if got := traceCalls.Load(); got != 2 {
		t.Errorf("expected 2 trace calls after unpause, got %d", got)
	}
}

func TestContinuousTracer_CarriesMTUAndNAT(t *testing.T) {
	cfg := DefaultConfig()
	mockTracer := &mockContinuousTracer{
		traceFn: func(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
			result := hop.NewTraceResult(target.String(), target.String())

			h1 := hop.NewHop(1)
			h1.AddProbe(net.ParseIP("192.0.2.1"), 5*time.Millisecond)
			h1.MTU = 1400
			h1.MTUBlackhole = true
			h1.NAT = true
			result.AddHop(h1)
			if callback != nil {
				callback(h1)
			}

			h2 := hop.NewHop(2)
			h2.AddTimeout()
			h2.MTU = 1492
			result.AddHop(h2)
			if callback != nil {
				callback(h2)
			}

			result.ReachedTarget = true
			return result, nil
		},
	}

	var got []ProbeResult
	ct := NewContinuousTracer(cfg, mockTracer, time.Millisecond)
	ct.Cycles = 1

	err := ct.Run(context.Background(), net.ParseIP("192.0.2.10"), func(pr ProbeResult) {
		got = append(got, pr)
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 probe results, got %d", len(got))
	}

	if got[0].MTU != 1400 || !got[0].MTUBlackhole || !got[0].NAT {
		t.Errorf("hop 1 = {MTU:%d MTUBlackhole:%v NAT:%v}, want {1400 true true}",
			got[0].MTU, got[0].MTUBlackhole, got[0].NAT)
	}
	if !got[1].Timeout || got[1].MTU != 1492 || got[1].MTUBlackhole || got[1].NAT {
		t.Errorf("hop 2 = {Timeout:%v MTU:%d MTUBlackhole:%v NAT:%v}, want {true 1492 false false}",
			got[1].Timeout, got[1].MTU, got[1].MTUBlackhole, got[1].NAT)
	}
}
