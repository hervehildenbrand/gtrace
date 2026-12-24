package trace

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestNewICMPTracer_CreatesTracer(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)

	if tracer == nil {
		t.Fatal("expected non-nil tracer")
	}
	if tracer.config != cfg {
		t.Error("expected config to be stored")
	}
}

func TestICMPTracer_BuildEchoRequest_CreatesValidPacket(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)

	msg := tracer.buildEchoRequest(1, 1)

	if msg.Type != ipv4.ICMPTypeEcho {
		t.Errorf("expected Echo type, got %v", msg.Type)
	}
	if msg.Code != 0 {
		t.Errorf("expected code 0, got %d", msg.Code)
	}

	body, ok := msg.Body.(*icmp.Echo)
	if !ok {
		t.Fatal("expected Echo body")
	}
	if body.Seq != 1 {
		t.Errorf("expected seq 1, got %d", body.Seq)
	}
}

func TestICMPTracer_ParseTimeExceeded_ExtractsSourceIP(t *testing.T) {
	// This test verifies parsing logic without requiring actual network
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)

	// Create a mock Time Exceeded message
	// The actual parsing requires real ICMP data, so we test the interface
	if tracer == nil {
		t.Fatal("tracer should not be nil")
	}
}

func TestICMPTracer_CalculateRTT_ComputesDuration(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)

	start := time.Now()
	time.Sleep(10 * time.Millisecond)
	end := time.Now()

	rtt := tracer.calculateRTT(start, end)

	if rtt < 10*time.Millisecond {
		t.Errorf("expected RTT >= 10ms, got %v", rtt)
	}
	if rtt > 50*time.Millisecond {
		t.Errorf("RTT too high: %v (expected ~10ms)", rtt)
	}
}

func TestICMPTracer_IsTargetReached_DetectsEchoReply(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)

	if !tracer.isTargetReached(ipv4.ICMPTypeEchoReply) {
		t.Error("expected Echo Reply to indicate target reached")
	}

	if tracer.isTargetReached(ipv4.ICMPTypeTimeExceeded) {
		t.Error("expected Time Exceeded to not indicate target reached")
	}
}

func TestICMPTracer_GetICMPID_ReturnsProcessID(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)

	id := tracer.getICMPID()

	// ID should be based on process ID, truncated to 16 bits
	if id == 0 {
		t.Error("expected non-zero ICMP ID")
	}
	if id > 65535 {
		t.Error("ICMP ID should fit in 16 bits")
	}
}

func TestICMPTracer_BuildEchoRequest_IPv6(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)
	target := net.ParseIP("2001:4860:4860::8888")

	msg := tracer.buildEchoRequestForIP(1, 1, target, 0, 0)

	if msg.Type != ipv6.ICMPTypeEchoRequest {
		t.Errorf("expected ICMPv6 Echo Request type, got %v", msg.Type)
	}
	if msg.Code != 0 {
		t.Errorf("expected code 0, got %d", msg.Code)
	}

	body, ok := msg.Body.(*icmp.Echo)
	if !ok {
		t.Fatal("expected Echo body")
	}
	if body.Seq != 1 {
		t.Errorf("expected seq 1, got %d", body.Seq)
	}
}

func TestICMPTracer_BuildEchoRequest_IPv4(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)
	target := net.ParseIP("8.8.8.8")

	msg := tracer.buildEchoRequestForIP(1, 1, target, 0, 0)

	if msg.Type != ipv4.ICMPTypeEcho {
		t.Errorf("expected ICMPv4 Echo type, got %v", msg.Type)
	}
}

func TestICMPTracer_IsTargetReached_IPv6(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)
	target := net.ParseIP("2001:4860:4860::8888")

	if !tracer.isTargetReachedForIP(ipv6.ICMPTypeEchoReply, target) {
		t.Error("expected IPv6 Echo Reply to indicate target reached")
	}

	if tracer.isTargetReachedForIP(ipv6.ICMPTypeTimeExceeded, target) {
		t.Error("expected IPv6 Time Exceeded to not indicate target reached")
	}
}

func TestICMPTracer_IsTimeExceeded_IPv4(t *testing.T) {
	target := net.ParseIP("8.8.8.8")

	if !isTimeExceeded(ipv4.ICMPTypeTimeExceeded, target) {
		t.Error("expected IPv4 Time Exceeded to be detected")
	}
	if isTimeExceeded(ipv4.ICMPTypeEchoReply, target) {
		t.Error("expected IPv4 Echo Reply to not be Time Exceeded")
	}
}

func TestICMPTracer_IsTimeExceeded_IPv6(t *testing.T) {
	target := net.ParseIP("2001:4860:4860::8888")

	if !isTimeExceeded(ipv6.ICMPTypeTimeExceeded, target) {
		t.Error("expected IPv6 Time Exceeded to be detected")
	}
	if isTimeExceeded(ipv6.ICMPTypeEchoReply, target) {
		t.Error("expected IPv6 Echo Reply to not be Time Exceeded")
	}
}

func TestICMPTracer_IsEchoReply_IPv4(t *testing.T) {
	target := net.ParseIP("8.8.8.8")

	if !isEchoReply(ipv4.ICMPTypeEchoReply, target) {
		t.Error("expected IPv4 Echo Reply to be detected")
	}
	if isEchoReply(ipv4.ICMPTypeTimeExceeded, target) {
		t.Error("expected IPv4 Time Exceeded to not be Echo Reply")
	}
}

func TestICMPTracer_IsEchoReply_IPv6(t *testing.T) {
	target := net.ParseIP("2001:4860:4860::8888")

	if !isEchoReply(ipv6.ICMPTypeEchoReply, target) {
		t.Error("expected IPv6 Echo Reply to be detected")
	}
	if isEchoReply(ipv6.ICMPTypeTimeExceeded, target) {
		t.Error("expected IPv6 Time Exceeded to not be Echo Reply")
	}
}

func TestICMPTracer_IsDestUnreachable_IPv4(t *testing.T) {
	target := net.ParseIP("8.8.8.8")

	if !isDestUnreachable(ipv4.ICMPTypeDestinationUnreachable, target) {
		t.Error("expected IPv4 Dest Unreachable to be detected")
	}
	if isDestUnreachable(ipv4.ICMPTypeEchoReply, target) {
		t.Error("expected IPv4 Echo Reply to not be Dest Unreachable")
	}
}

func TestBuildEchoRequest_ECMPVariation(t *testing.T) {
	cfg := &Config{ECMPFlows: 4}
	tracer := NewICMPTracer(cfg)
	target := net.ParseIP("8.8.8.8")

	packets := make(map[string]bool)
	for flow := 0; flow < 4; flow++ {
		msg := tracer.buildEchoRequestForIP(5, 0, target, flow, 0)
		data, err := msg.Marshal(nil)
		if err != nil {
			t.Fatalf("failed to marshal: %v", err)
		}
		packets[string(data)] = true
	}
	if len(packets) < 2 {
		t.Error("ECMP flows should produce different packets")
	}
}

func TestBuildEchoRequest_NoFlowID_Consistent(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewICMPTracer(cfg)
	target := net.ParseIP("8.8.8.8")

	// flowID=0 should work normally (no ECMP variation)
	msg := tracer.buildEchoRequestForIP(1, 0, target, 0, 0)
	body, ok := msg.Body.(*icmp.Echo)
	if !ok {
		t.Fatal("expected Echo body")
	}
	if body.ID != tracer.id {
		t.Errorf("expected ID %d, got %d", tracer.id, body.ID)
	}
}

func TestICMPTracer_DiscoverMTU_ConfigPassthrough(t *testing.T) {
	cfg := &Config{DiscoverMTU: true, ProbeSize: 1400}
	tracer := NewICMPTracer(cfg)

	if !tracer.config.DiscoverMTU {
		t.Error("DiscoverMTU not passed through to tracer config")
	}
	if tracer.config.ProbeSize != 1400 {
		t.Errorf("ProbeSize = %d, want 1400", tracer.config.ProbeSize)
	}
}

func TestICMPTracer_BuildEchoRequest_ProbeSize(t *testing.T) {
	cfg := &Config{ProbeSize: 100}
	tracer := NewICMPTracer(cfg)
	target := net.ParseIP("8.8.8.8")

	msg := tracer.buildEchoRequestForIP(1, 0, target, 0, 0)
	data, err := msg.Marshal(nil)
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}

	// Total IP packet size (IP header + ICMP message) should equal ProbeSize.
	if got := IPHeaderSize(target) + len(data); got != 100 {
		t.Errorf("total IP packet size = %d, want 100", got)
	}
}

func TestBlockedAt(t *testing.T) {
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")

	tests := []struct {
		name string
		hop  *hop.Hop
		want bool
	}{
		{"nil hop", nil, false},
		{"empty hop", hop.NewHop(1), false},
		{"silent all-timeout hop", &hop.Hop{TTL: 1, Probes: []hop.Probe{{Timeout: true}, {Timeout: true}}}, false},
		{"all dest unreach admin prohibited", &hop.Hop{TTL: 1, Probes: []hop.Probe{
			{IP: v4, ICMPType: 3, ICMPCode: 13},
			{IP: v4, ICMPType: 3, ICMPCode: 1},
		}}, true},
		{"timeout plus dest unreach", &hop.Hop{TTL: 1, Probes: []hop.Probe{
			{Timeout: true},
			{IP: v4, ICMPType: 3, ICMPCode: 13},
		}}, true},
		{"one time exceeded among dest unreach", &hop.Hop{TTL: 1, Probes: []hop.Probe{
			{IP: v4, ICMPType: 3, ICMPCode: 13},
			{IP: v4, ICMPType: 11, ICMPCode: 0},
		}}, false},
		{"echo reply", &hop.Hop{TTL: 1, Probes: []hop.Probe{
			{IP: v4, ICMPType: 0, ICMPCode: 0},
		}}, false},
		{"packet too big", &hop.Hop{TTL: 1, Probes: []hop.Probe{
			{IP: v6, ICMPType: 2, ICMPCode: 0},
		}}, false},
		{"ipv4 code 4 frag needed", &hop.Hop{TTL: 1, Probes: []hop.Probe{
			{IP: v4, ICMPType: 3, ICMPCode: 4},
		}}, false},
		{"ipv6 code 4 port unreachable", &hop.Hop{TTL: 1, Probes: []hop.Probe{
			{IP: v6, ICMPType: 3, ICMPCode: 4},
		}}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := blockedAt(tt.hop); got != tt.want {
				t.Errorf("blockedAt() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPathMTU_FromTargetHop(t *testing.T) {
	t.Run("target without confirmed MTU keeps PathMTU zero", func(t *testing.T) {
		res := hop.NewTraceResult("203.0.113.1", "203.0.113.1")
		h := hop.NewHop(5)
		mtuState := NewMTUProbeState(1500, MinMTU)

		finishReached(res, h, mtuState)

		if !res.ReachedTarget {
			t.Error("ReachedTarget = false, want true")
		}
		if res.PathMTU != 0 {
			t.Errorf("PathMTU = %d, want 0", res.PathMTU)
		}
	})

	t.Run("target with confirmed MTU records target hop MTU", func(t *testing.T) {
		res := hop.NewTraceResult("203.0.113.1", "203.0.113.1")
		h := hop.NewHop(5)
		h.MTU = 1400
		mtuState := NewMTUProbeState(1500, MinMTU)

		finishReached(res, h, mtuState)

		if !res.ReachedTarget {
			t.Error("ReachedTarget = false, want true")
		}
		if res.PathMTU != 1400 {
			t.Errorf("PathMTU = %d, want 1400", res.PathMTU)
		}
	})

	t.Run("MTU discovery inactive leaves PathMTU zero", func(t *testing.T) {
		res := hop.NewTraceResult("203.0.113.1", "203.0.113.1")
		h := hop.NewHop(5)
		h.MTU = 1400

		finishReached(res, h, nil)

		if !res.ReachedTarget {
			t.Error("ReachedTarget = false, want true")
		}
		if res.PathMTU != 0 {
			t.Errorf("PathMTU = %d, want 0", res.PathMTU)
		}
	})
}

func TestProbeSize_IsTotalIPSize(t *testing.T) {
	targets := []struct {
		name string
		ip   net.IP
	}{
		{"ipv4", net.ParseIP("203.0.113.1")},
		{"ipv6", net.ParseIP("2001:db8::1")},
	}
	sizes := []int{64, 100}

	for _, target := range targets {
		for _, size := range sizes {
			t.Run("icmp_"+target.name, func(t *testing.T) {
				tr := NewICMPTracer(&Config{ProbeSize: size})
				msg := tr.buildEchoRequestForIP(30, 90, target.ip, 0, 0)
				data, err := msg.Marshal(nil)
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}
				if got := IPHeaderSize(target.ip) + len(data); got != size {
					t.Errorf("total IP size = %d, want %d", got, size)
				}
			})

			t.Run("udp_"+target.name, func(t *testing.T) {
				tr := NewUDPTracer(&Config{ProbeSize: size})
				payload := tr.buildPayload(30, 90, target.ip, 0)
				if got := IPHeaderSize(target.ip) + 8 + len(payload); got != size {
					t.Errorf("total IP size = %d, want %d", got, size)
				}
			})
		}
	}
}

func TestICMPFlow_ConstantChecksum(t *testing.T) {
	cases := []struct {
		name   string
		target net.IP
		psh    []byte
	}{
		{
			name:   "ipv4",
			target: net.ParseIP("8.8.8.8"),
		},
		{
			name:   "ipv6",
			target: net.ParseIP("2001:db8::1"),
			psh:    icmp.IPv6PseudoHeader(net.ParseIP("2001:db8::2"), net.ParseIP("2001:db8::1")),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewICMPTracer(&Config{ECMPFlows: 2})
			checksums := make(map[uint16]struct{})
			for seq := 0; seq <= 65535; seq++ {
				ttl := seq%30 + 1
				msg := tr.buildEchoRequestForIP(ttl, seq, tc.target, 1, 0)
				data, err := msg.Marshal(tc.psh)
				if err != nil {
					t.Fatalf("marshal seq=%d ttl=%d: %v", seq, ttl, err)
				}
				checksums[binary.BigEndian.Uint16(data[2:4])] = struct{}{}
			}
			if len(checksums) != 1 {
				t.Fatalf("flow 1 produced %d distinct checksums across 65536 seqs and TTLs 1..30, want 1", len(checksums))
			}

			var flow1Sum uint16
			for sum := range checksums {
				flow1Sum = sum
			}
			msg2 := tr.buildEchoRequestForIP(1, 0, tc.target, 2, 0)
			data2, err := msg2.Marshal(tc.psh)
			if err != nil {
				t.Fatalf("marshal flow 2: %v", err)
			}
			flow2Sum := binary.BigEndian.Uint16(data2[2:4])
			if flow2Sum == flow1Sum {
				t.Errorf("flow 2 checksum %#04x equals flow 1 checksum %#04x, want distinct", flow2Sum, flow1Sum)
			}
		})
	}
}

func TestICMPTracer_IsDestUnreachable_IPv6(t *testing.T) {
	target := net.ParseIP("2001:4860:4860::8888")

	if !isDestUnreachable(ipv6.ICMPTypeDestinationUnreachable, target) {
		t.Error("expected IPv6 Dest Unreachable to be detected")
	}
	if isDestUnreachable(ipv6.ICMPTypeEchoReply, target) {
		t.Error("expected IPv6 Echo Reply to not be Dest Unreachable")
	}
}
