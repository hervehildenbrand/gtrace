package trace

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

const (
	pausePollInterval    = 100 * time.Millisecond
	maxConsecutiveErrors = 5
)

// ProbeResult represents a single probe result for continuous tracing.
type ProbeResult struct {
	TTL           int
	IP            net.IP
	RTT           time.Duration
	Timeout       bool
	MPLS          []hop.MPLSLabel
	ICMPType      int
	ICMPCode      int
	OriginalTTL   int
	FlowID        int
	TransportInfo *hop.TransportInfo
	MTU           int
	MTUBlackhole  bool
	NAT           bool
}

// ProbeCallback is called for each probe result.
type ProbeCallback func(ProbeResult)

// CycleCallback is called when a trace cycle completes.
type CycleCallback func(cycle int, reached bool)

// ContinuousTracer runs traces continuously in a loop.
type ContinuousTracer struct {
	config   *Config
	tracer   Tracer
	interval time.Duration
	Cycles   int
	Paused   *atomic.Bool
}

// NewContinuousTracer creates a new continuous tracer.
func NewContinuousTracer(cfg *Config, tracer Tracer, interval time.Duration) *ContinuousTracer {
	return &ContinuousTracer{
		config:   cfg,
		tracer:   tracer,
		interval: interval,
	}
}

// Run executes continuous traces to the target.
// It calls probeCallback for each probe result and cycleCallback when each cycle completes.
// It stops after Cycles successful cycles when Cycles > 0, returns immediately on a
// first-cycle error, aborts after 5 consecutive errors following a prior success,
// and otherwise returns when the context is cancelled.
func (ct *ContinuousTracer) Run(ctx context.Context, target net.IP, probeCallback ProbeCallback, cycleCallback CycleCallback) error {
	cycle := 0
	consecutiveErrs := 0

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if ct.Paused != nil && ct.Paused.Load() {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pausePollInterval):
			}
			continue
		}

		cycleStart := time.Now()

		// Run a single trace
		result, err := ct.tracer.Trace(ctx, target, func(h *hop.Hop) {
			// Convert hop probes to ProbeResults
			for _, p := range h.Probes {
				pr := ProbeResult{
					TTL:           h.TTL,
					IP:            p.IP,
					RTT:           p.RTT,
					Timeout:       p.Timeout,
					MPLS:          h.MPLS,
					ICMPType:      p.ICMPType,
					ICMPCode:      p.ICMPCode,
					OriginalTTL:   p.OriginalTTL,
					FlowID:        p.FlowID,
					TransportInfo: p.TransportInfo,
					MTU:           h.MTU,
					MTUBlackhole:  h.MTUBlackhole,
					NAT:           h.NAT,
				}
				if probeCallback != nil {
					probeCallback(pr)
				}
			}
		})

		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if cycle == 0 {
				return err
			}
			consecutiveErrs++
			if consecutiveErrs >= maxConsecutiveErrors {
				return fmt.Errorf("trace failed %d consecutive times: %w", consecutiveErrs, err)
			}
		} else {
			consecutiveErrs = 0
			cycle++
			if cycleCallback != nil {
				reached := result != nil && result.ReachedTarget
				cycleCallback(cycle, reached)
			}
			if ct.Cycles > 0 && cycle >= ct.Cycles {
				return nil
			}
		}

		// Wait for next cycle interval
		elapsed := time.Since(cycleStart)
		if elapsed < ct.interval {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(ct.interval - elapsed):
			}
		}
	}
}
