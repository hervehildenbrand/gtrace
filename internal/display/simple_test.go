package display

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

func TestSimpleRenderer_RenderHop_FormatsBasicHop(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("192.168.1.1"), 5*time.Millisecond)
	h.AddProbe(net.ParseIP("192.168.1.1"), 6*time.Millisecond)
	h.AddProbe(net.ParseIP("192.168.1.1"), 4*time.Millisecond)

	result := r.RenderHop(h)

	if !strings.Contains(result, "1") {
		t.Error("expected hop number in output")
	}
	if !strings.Contains(result, "192.168.1.1") {
		t.Error("expected IP address in output")
	}
	if !strings.Contains(result, "5.00ms") || !strings.Contains(result, "6.00ms") || !strings.Contains(result, "4.00ms") {
		t.Errorf("expected RTT values in output, got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsTimeoutAsAsterisk(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("192.168.1.1"), 5*time.Millisecond)
	h.AddTimeout()
	h.AddProbe(net.ParseIP("192.168.1.1"), 6*time.Millisecond)

	result := r.RenderHop(h)

	if !strings.Contains(result, "*") {
		t.Error("expected asterisk for timeout")
	}
}

func TestSimpleRenderer_RenderHop_ShowsAllTimeouts(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddTimeout()
	h.AddTimeout()
	h.AddTimeout()

	result := r.RenderHop(h)

	if !strings.Contains(result, "* * *") {
		t.Errorf("expected '* * *' for all timeouts, got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsHostname(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("1.1.1.1"), 5*time.Millisecond)
	h.SetEnrichment(hop.Enrichment{
		Hostname: "one.one.one.one",
	})

	result := r.RenderHop(h)

	if !strings.Contains(result, "one.one.one.one") {
		t.Error("expected hostname in output")
	}
}

func TestSimpleRenderer_RenderHop_ShowsASN(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("1.1.1.1"), 5*time.Millisecond)
	h.SetEnrichment(hop.Enrichment{
		ASN:   13335,
		ASOrg: "Cloudflare",
	})

	result := r.RenderHop(h)

	if !strings.Contains(result, "AS13335") {
		t.Error("expected ASN in output")
	}
}

func TestSimpleRenderer_RenderHop_ShowsMPLS(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	h.SetMPLS([]hop.MPLSLabel{
		{Label: 24015, Exp: 0, S: true, TTL: 1},
	})

	result := r.RenderHop(h)

	if !strings.Contains(result, "MPLS") || !strings.Contains(result, "24015") {
		t.Errorf("expected MPLS label info in output, got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsECMP(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	h.AddProbe(net.ParseIP("10.0.0.2"), 6*time.Millisecond)

	result := r.RenderHop(h)

	if !strings.Contains(result, "10.0.0.1") || !strings.Contains(result, "10.0.0.2") {
		t.Error("expected both IPs shown for ECMP")
	}
}

func TestSimpleRenderer_RenderTrace_OutputsAllHops(t *testing.T) {
	r := NewSimpleRenderer()
	tr := hop.NewTraceResult("google.com", "8.8.8.8")

	h1 := hop.NewHop(1)
	h1.AddProbe(net.ParseIP("192.168.1.1"), 1*time.Millisecond)
	tr.AddHop(h1)

	h2 := hop.NewHop(2)
	h2.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	tr.AddHop(h2)

	var buf bytes.Buffer
	r.RenderTrace(&buf, tr)
	result := buf.String()

	if !strings.Contains(result, "google.com") {
		t.Error("expected target in output")
	}
	if !strings.Contains(result, "192.168.1.1") {
		t.Error("expected hop 1 IP in output")
	}
	if !strings.Contains(result, "10.0.0.1") {
		t.Error("expected hop 2 IP in output")
	}
}

func TestSimpleRenderer_RenderTrace_ShowsHeader(t *testing.T) {
	r := NewSimpleRenderer()
	tr := hop.NewTraceResult("google.com", "8.8.8.8")

	var buf bytes.Buffer
	r.RenderTrace(&buf, tr)
	result := buf.String()

	if !strings.Contains(result, "gtrace") || !strings.Contains(result, "google.com") {
		t.Errorf("expected gtrace header, got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsNAT(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	h.NAT = true

	result := r.RenderHop(h)

	if !strings.Contains(result, "NAT") {
		t.Errorf("expected NAT in output, got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsMTU(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	h.MTU = 1400

	result := r.RenderHop(h)

	if !strings.Contains(result, "MTU 1400") {
		t.Errorf("expected MTU 1400 in output, got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsMTU_AllTimeouts(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.AddTimeout()
	h.AddTimeout()
	h.AddTimeout()
	h.MTU = 1500

	result := r.RenderHop(h)

	if !strings.Contains(result, "MTU 1500") {
		t.Errorf("expected MTU 1500 on all-timeout hop, got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsICMPCode(t *testing.T) {
	tests := []struct {
		name     string
		icmpType int
		icmpCode int
		expected string
	}{
		{"network unreachable", 3, 0, "[!N]"},
		{"host unreachable", 3, 1, "[!H]"},
		{"port unreachable", 3, 3, "[!P]"},
		{"fragmentation needed", 3, 4, "[!F]"},
		{"admin prohibited", 3, 13, "[!X]"},
		{"time exceeded - no indicator", 11, 0, ""},
		{"echo reply - no indicator", 0, 0, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewSimpleRenderer()
			h := hop.NewHop(1)
			h.Probes = append(h.Probes, hop.Probe{
				IP:       net.ParseIP("10.0.0.1"),
				RTT:      5 * time.Millisecond,
				ICMPType: tt.icmpType,
				ICMPCode: tt.icmpCode,
			})

			result := r.RenderHop(h)

			if tt.expected != "" {
				if !strings.Contains(result, tt.expected) {
					t.Errorf("expected %q in output, got %q", tt.expected, result)
				}
			} else {
				if strings.Contains(result, "[!") {
					t.Errorf("expected no ICMP indicator in output, got %q", result)
				}
			}
		})
	}
}

func TestSimpleRenderer_RenderHop_ShowsICMPv6Code(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(1)
	h.Probes = append(h.Probes, hop.Probe{
		IP:       net.ParseIP("2001:db8::1"),
		RTT:      5 * time.Millisecond,
		ICMPType: 3,
		ICMPCode: 2, // IPv6 beyond scope
	})

	result := r.RenderHop(h)
	if !strings.Contains(result, "[!S]") {
		t.Errorf("expected [!S] in IPv6 output, got %q", result)
	}
}

func TestSimpleRenderer_FormatRTT_FormatsMilliseconds(t *testing.T) {
	r := NewSimpleRenderer()

	result := r.FormatRTT(5 * time.Millisecond)
	if result != "5.00ms" {
		t.Errorf("expected '5.00ms', got %q", result)
	}

	result = r.FormatRTT(500 * time.Microsecond)
	if result != "0.50ms" {
		t.Errorf("expected '0.50ms', got %q", result)
	}
}

func TestSimpleRenderer_RenderHop_ShowsMTUBlackhole(t *testing.T) {
	r := NewSimpleRenderer()
	h := hop.NewHop(3)
	h.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	h.MTU = 1400
	h.MTUBlackhole = true

	result := r.RenderHop(h)

	if !strings.Contains(result, "MTU 1400 blackhole") {
		t.Errorf("expected MTU 1400 blackhole in output, got %q", result)
	}
}

func TestSimpleRenderer_StyledHeaderHopSummary(t *testing.T) {
	var buf bytes.Buffer
	r := NewStyledSimpleRenderer(&buf, false)
	// Non-TTY buffer defaults to plain (zero ANSI).
	if r.Palette.Enabled {
		t.Fatal("expected NewStyledSimpleRenderer on non-TTY buffer to disable colors")
	}

	// Enable palette explicitly to test semantic colors.
	r.SetPalette(NewPalette(true))
	r.RenderHeader(&buf, "www.internet2.edu", "207.75.164.248", "icmp", 30, "MTU")

	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("203.0.113.9"), 10*time.Millisecond)
	h.AddTimeout()
	h.AddProbe(net.ParseIP("203.0.113.9"), 180*time.Millisecond)
	h.MTU = 1400
	h.MTUBlackhole = true
	hopLine := r.RenderHop(h)

	if !strings.Contains(hopLine, "\x1b[32m10.00ms\x1b[0m") {
		t.Errorf("expected green RTT for 10ms, got %q", hopLine)
	}
	if !strings.Contains(hopLine, "\x1b[2m*\x1b[0m") {
		t.Errorf("expected dim '*' for timeout probe, got %q", hopLine)
	}
	if !strings.Contains(hopLine, "\x1b[31m180.00ms\x1b[0m") {
		t.Errorf("expected red RTT for 180ms, got %q", hopLine)
	}
	if !strings.Contains(hopLine, "\x1b[31mMTU 1400 blackhole\x1b[0m") {
		t.Errorf("expected red 'MTU 1400 blackhole', got %q", hopLine)
	}

	trReached := hop.NewTraceResult("www.internet2.edu", "207.75.164.248")
	trReached.AddHop(h)
	trReached.ReachedTarget = true
	trReached.PathMTU = 1400
	var sumReached bytes.Buffer
	r.RenderSummary(&sumReached, trReached)
	if !strings.Contains(StripANSI(sumReached.String()), "✓ Reached www.internet2.edu in 1 hop") || !strings.Contains(StripANSI(sumReached.String()), "Path MTU: 1400") {
		t.Errorf("unexpected reached summary: %q", StripANSI(sumReached.String()))
	}

	trMiss := hop.NewTraceResult("www.internet2.edu", "207.75.164.248")
	trMiss.AddHop(h)
	var sumMiss bytes.Buffer
	r.RenderSummary(&sumMiss, trMiss)
	if !strings.Contains(StripANSI(sumMiss.String()), "✕ Target not reached") {
		t.Errorf("unexpected not-reached summary: %q", StripANSI(sumMiss.String()))
	}

	// Disabled palette emits zero ANSI across header, hop, and summary.
	r.SetPalette(NewPalette(false))
	var plain bytes.Buffer
	r.RenderTrace(&plain, trReached)
	if strings.Contains(plain.String(), "\x1b[") {
		t.Errorf("disabled palette emitted ANSI: %q", plain.String())
	}
}

func TestSimpleRenderer_80ColWidth_DoesNotWrapRule(t *testing.T) {
	var buf bytes.Buffer
	// Non-TTY buffer has TermWidth == 80; rule must not exceed 80 cols.
	r := NewStyledSimpleRenderer(&buf, true)
	r.RenderHeader(&buf, "8.8.8.8", "8.8.8.8", "icmp", 30)
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected header + rule lines, got %q", buf.String())
	}
	if w := DisplayWidth(lines[1]); w > 80 {
		t.Errorf("simple header rule DisplayWidth = %d, want <= 80: %q", w, lines[1])
	}
}
