package display

import (
	"bytes"
	"strings"
	"testing"

	"github.com/hervehildenbrand/gtrace/internal/globalping"
)

func TestRemoteMTRRenderer_RenderProbe_DirectAndTimeoutHops(t *testing.T) {
	pr := &globalping.MTRProbeResult{
		Probe: globalping.ProbeInfo{
			City:    "Paris",
			Country: "FR",
			Network: "OVH SAS",
			ASN:     16276,
		},
		Result: globalping.MTRResult{
			ResolvedAddress: "8.8.8.8",
			Hops: []globalping.MTRHop{
				{
					ResolvedAddress:  "51.89.217.252",
					ResolvedHostname: "vl20.rbx-g1.ovh.net",
					ASN:              []uint32{16276},
					Stats:            globalping.MTRStats{Total: 3, Rcv: 3, Loss: 0, Min: 0.5, Avg: 0.6, Max: 0.8},
				},
				{
					// All-timeout hop
					Stats: globalping.MTRStats{Total: 3, Rcv: 0, Drop: 3, Loss: 100},
				},
				{
					ResolvedAddress:  "8.8.8.8",
					ResolvedHostname: "dns.google",
					ASN:              []uint32{15169},
					Stats:            globalping.MTRStats{Total: 3, Rcv: 3, Loss: 0, Min: 4.8, Avg: 5.1, Max: 5.4},
				},
			},
		},
	}
	tr := pr.ToTraceResult("dns.google")

	var plain bytes.Buffer
	r := NewRemoteMTRRenderer(&plain, true)
	r.RenderProbe("dns.google", pr, tr)

	out := plain.String()
	if strings.Contains(out, "\x1b[") {
		t.Errorf("plain remote MTR emitted ANSI:\n%q", out)
	}
	if strings.Contains(out, "=== MTR from") {
		t.Errorf("remote MTR should not use legacy '=== MTR from' header:\n%s", out)
	}
	for _, want := range []string{
		"gtrace", "dns.google", "8.8.8.8", "GlobalPing MTR", "Paris",
		"✓ 3 hops", "vl20.rbx-g1.ovh.net", "AS16276", "no response", "100.0%", "AS15169",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plain remote MTR missing %q:\n%s", want, out)
		}
	}

	// Colored output
	var colored bytes.Buffer
	rc := NewRemoteMTRRenderer(&colored, false)
	rc.SetPalette(NewPalette(true))
	rc.RenderProbe("dns.google", pr, tr)
	if !strings.Contains(colored.String(), "\x1b[32m") || !strings.Contains(colored.String(), "\x1b[31m") {
		t.Errorf("expected green/red semantic ANSI in colored remote MTR:\n%q", colored.String())
	}
}

func TestRemoteMTRRenderer_RenderProbe_LegacyResolversAndNotReached(t *testing.T) {
	pr := &globalping.MTRProbeResult{
		Probe: globalping.ProbeInfo{
			City:    "Tokyo",
			Country: "JP",
			Network: "IIJ",
			ASN:     2497,
		},
		Result: globalping.MTRResult{
			ResolvedAddress: "9.9.9.9",
			Hops: []globalping.MTRHop{
				{
					Resolvers: []globalping.MTRHopResolver{
						{
							Address:  "203.0.113.1",
							Hostname: "tky001bb01.IIJ.Net",
							ASN:      2497,
							Stats:    globalping.MTRStats{Total: 3, Rcv: 3, Loss: 0, Min: 1.0, Avg: 65.0, Max: 160.0},
						},
					},
				},
			},
		},
	}
	tr := pr.ToTraceResult("9.9.9.9")

	var buf bytes.Buffer
	r := NewRemoteMTRRenderer(&buf, true)
	r.RenderProbe("9.9.9.9", pr, tr)

	out := buf.String()
	for _, want := range []string{"gtrace", "9.9.9.9", "Tokyo", "✕ not reached", "tky001bb01.IIJ.Net", "AS2497", "65.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("legacy resolvers remote MTR missing %q:\n%s", want, out)
		}
	}
}

func TestRemoteMTRRenderer_80ColWidth_DoesNotWrap(t *testing.T) {
	pr := &globalping.MTRProbeResult{
		Probe: globalping.ProbeInfo{City: "Paris", Country: "FR", Network: "OVH SAS", ASN: 16276},
		Result: globalping.MTRResult{
			ResolvedAddress: "8.8.8.8",
			Hops: []globalping.MTRHop{
				{
					ResolvedAddress:  "8.8.8.8",
					ResolvedHostname: "very-long-hostname-for-eighty-col-check.example.net",
					ASN:              []uint32{15169},
					Stats:            globalping.MTRStats{Total: 3, Rcv: 3, Loss: 0, Min: 1.0, Avg: 2.0, Max: 3.0},
				},
			},
		},
	}
	tr := pr.ToTraceResult("dns.google")

	var buf bytes.Buffer
	// Non-TTY buffer has TermWidth == 80; every line must stay <= 80 cols.
	r := NewRemoteMTRRenderer(&buf, true)
	r.RenderProbe("dns.google", pr, tr)
	for i, line := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if w := DisplayWidth(line); w > 80 {
			t.Errorf("line %d DisplayWidth = %d > 80: %q", i, w, line)
		}
	}
}
