//go:build linux

package trace

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestLoopback_ConcurrentTraces_NoCrossTalk(t *testing.T) {
	// Skip when raw ICMP sockets are unavailable (e.g. unprivileged runner).
	pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("raw ICMP socket not permitted: %v", err)
		}
		t.Fatalf("failed to probe raw ICMP socket: %v", err)
	}
	pc.Close()

	targets := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"}
	const rounds = 50

	cases := []struct {
		name      string
		protocol  Protocol
		newTracer func(*Config) Tracer
	}{
		{
			name:     "icmp",
			protocol: ProtocolICMP,
			newTracer: func(cfg *Config) Tracer {
				return NewICMPTracer(cfg)
			},
		},
		{
			name:     "udp",
			protocol: ProtocolUDP,
			newTracer: func(cfg *Config) Tracer {
				return NewUDPTracer(cfg)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tracers := make([]Tracer, len(targets))
			for i := range targets {
				cfg := DefaultConfig()
				cfg.Protocol = tc.protocol
				cfg.MaxHops = 1
				cfg.PacketsPerHop = 1
				cfg.Timeout = 200 * time.Millisecond
				tracers[i] = tc.newTracer(cfg)
			}

			var crossTalk, timeouts, traceErrs, total atomic.Int64

			for round := 0; round < rounds; round++ {
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i, addr := range targets {
					wg.Add(1)
					go func(idx int, targetAddr string) {
						defer wg.Done()
						targetIP := net.ParseIP(targetAddr)
						<-start
						res, err := tracers[idx].Trace(context.Background(), targetIP, nil)
						total.Add(1)
						if err != nil {
							traceErrs.Add(1)
							t.Errorf("round %d target %s: Trace error: %v", round, targetAddr, err)
							return
						}
						if len(res.Hops) == 0 || len(res.Hops[0].Probes) == 0 {
							timeouts.Add(1)
							t.Errorf("round %d target %s: missing hop/probe", round, targetAddr)
							return
						}
						p := res.Hops[0].Probes[0]
						if p.Timeout || p.IP == nil {
							timeouts.Add(1)
							return
						}
						if !p.IP.Equal(targetIP) {
							crossTalk.Add(1)
						}
					}(i, addr)
				}
				close(start)
				wg.Wait()
			}

			t.Logf("%s: total=%d crossTalk=%d timeouts=%d errors=%d",
				tc.name, total.Load(), crossTalk.Load(), timeouts.Load(), traceErrs.Load())

			if crossTalk.Load() != 0 {
				t.Errorf("%s: got %d cross-talk replies out of %d probes, want 0",
					tc.name, crossTalk.Load(), total.Load())
			}
			if timeouts.Load() != 0 {
				t.Errorf("%s: got %d timeouts out of %d probes, want 0",
					tc.name, timeouts.Load(), total.Load())
			}
			if traceErrs.Load() != 0 {
				t.Errorf("%s: got %d trace errors out of %d probes, want 0",
					tc.name, traceErrs.Load(), total.Load())
			}
		})
	}
}

func TestLoopback_TCPNoRoute_NotReached(t *testing.T) {
	// Skip when raw ICMP sockets are unavailable (e.g. unprivileged runner).
	pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("raw ICMP socket not permitted: %v", err)
		}
		t.Fatalf("failed to probe raw ICMP socket: %v", err)
	}
	pc.Close()

	cfg := DefaultConfig()
	cfg.Protocol = ProtocolTCP
	cfg.Port = 80
	cfg.MaxHops = 1
	cfg.PacketsPerHop = 1
	cfg.Timeout = 200 * time.Millisecond

	tracer := NewTCPTracer(cfg)
	res, err := tracer.Trace(context.Background(), net.ParseIP("192.0.2.1"), nil)
	if err != nil {
		t.Logf("Trace returned error (acceptable for unreachable target): %v", err)
	}
	if res != nil && res.ReachedTarget {
		t.Fatalf("expected not reached, got ReachedTarget=true")
	}
}

func TestLoopback_NoRoute_ReturnsError(t *testing.T) {
	// Skip when raw ICMP sockets are unavailable (e.g. unprivileged runner).
	pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("raw ICMP socket not permitted: %v", err)
		}
		t.Fatalf("failed to probe raw ICMP socket: %v", err)
	}
	pc.Close()

	cases := []struct {
		name      string
		protocol  Protocol
		newTracer func(*Config) Tracer
	}{
		{"icmp", ProtocolICMP, func(cfg *Config) Tracer { return NewICMPTracer(cfg) }},
		{"udp", ProtocolUDP, func(cfg *Config) Tracer { return NewUDPTracer(cfg) }},
	}

	target := net.ParseIP("192.0.2.1")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Protocol = tc.protocol
			cfg.MaxHops = 1
			cfg.PacketsPerHop = 1
			cfg.Timeout = 200 * time.Millisecond

			res, err := tc.newTracer(cfg).Trace(context.Background(), target, nil)
			if err == nil {
				t.Fatalf("%s: expected error for unreachable target %s, got nil", tc.name, target)
			}
			if res != nil && len(res.Hops) != 0 {
				t.Errorf("%s: got %d hops, want 0", tc.name, len(res.Hops))
			}
		})
	}
}

func TestLoopback_IPv6UDPMTU_ReachesTarget(t *testing.T) {
	pc, err := net.ListenPacket("ip6:ipv6-icmp", "::1")
	if err != nil {
		t.Skipf("IPv6 raw ICMP socket or ::1 unavailable: %v", err)
	}
	pc.Close()

	cfg := DefaultConfig()
	cfg.Protocol = ProtocolUDP
	cfg.DiscoverMTU = true
	cfg.MaxHops = 1
	cfg.PacketsPerHop = 1
	cfg.Timeout = 200 * time.Millisecond

	res, err := NewUDPTracer(cfg).Trace(context.Background(), net.ParseIP("::1"), nil)
	if err != nil {
		t.Fatalf("IPv6 UDP MTU trace failed: %v", err)
	}
	if !res.ReachedTarget {
		t.Fatalf("expected ReachedTarget=true at hop 1, got false (hops=%d)", len(res.Hops))
	}
	if len(res.Hops) != 1 {
		t.Fatalf("expected 1 hop, got %d", len(res.Hops))
	}
}
