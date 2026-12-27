package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/hervehildenbrand/gtrace/internal/enrich"
	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/hervehildenbrand/gtrace/internal/trace"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
	mcplib "github.com/mark3labs/mcp-go/mcp"
)

func TestNewServer_RegistersAllTools(t *testing.T) {
	s := NewServer("1.0.0-test", "")

	tools := s.ListTools()

	expected := map[string]bool{
		"list_probes": false,
		"traceroute":  false,
		"mtr":         false,
		"globalping":  false,
		"ping":        false,
		"dns":         false,
		"asn_lookup":  false,
		"geo_lookup":  false,
		"reverse_dns": false,
	}

	for name := range tools {
		if _, ok := expected[name]; ok {
			expected[name] = true
		}
	}

	for name, found := range expected {
		if !found {
			t.Errorf("tool %q not registered", name)
		}
	}

	if len(tools) != 9 {
		t.Errorf("expected 9 tools, got %d", len(tools))
	}
}

func TestTracerouteTool_HasRequiredParams(t *testing.T) {
	tool := tracerouteTool()

	if tool.Name != "traceroute" {
		t.Errorf("expected name 'traceroute', got %q", tool.Name)
	}

	found := false
	for _, r := range tool.InputSchema.Required {
		if r == "target" {
			found = true
			break
		}
	}
	if !found {
		t.Error("'target' should be required")
	}
}

func TestMTRTool_HasRequiredParams(t *testing.T) {
	tool := mtrTool()

	if tool.Name != "mtr" {
		t.Errorf("expected name 'mtr', got %q", tool.Name)
	}

	found := false
	for _, r := range tool.InputSchema.Required {
		if r == "target" {
			found = true
			break
		}
	}
	if !found {
		t.Error("'target' should be required")
	}
}

func TestGlobalPingTool_HasRequiredParams(t *testing.T) {
	tool := globalPingTool()

	requiredMap := make(map[string]bool)
	for _, r := range tool.InputSchema.Required {
		requiredMap[r] = true
	}

	if !requiredMap["target"] {
		t.Error("'target' should be required")
	}
	if !requiredMap["from"] {
		t.Error("'from' should be required")
	}
}

func TestHandleASNLookup_InvalidIP(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{
		"ip": "not-an-ip",
	}

	result, err := h.handleASNLookup(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsError {
		t.Error("expected error result for invalid IP")
	}
}

func TestHandleASNLookup_MissingIP(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{}

	result, err := h.handleASNLookup(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsError {
		t.Error("expected error result for missing IP")
	}
}

func TestHandleGeoLookup_InvalidIP(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{
		"ip": "invalid",
	}

	result, err := h.handleGeoLookup(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsError {
		t.Error("expected error result for invalid IP")
	}
}

func TestHandleReverseDNS_InvalidIP(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{
		"ip": "invalid",
	}

	result, err := h.handleReverseDNS(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsError {
		t.Error("expected error result for invalid IP")
	}
}

func TestHandleGlobalPing_MissingFrom(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{
		"target": "example.com",
	}

	result, err := h.handleGlobalPing(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsError {
		t.Error("expected error when 'from' is missing")
	}
}

func TestHandleTraceroute_MissingTarget(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{}

	result, err := h.handleTraceroute(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsError {
		t.Error("expected error for missing target")
	}
}

func TestHandleMTR_MissingTarget(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{}

	result, err := h.handleMTR(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsError {
		t.Error("expected error for missing target")
	}
}

func TestGetAddressFamily(t *testing.T) {
	tests := []struct {
		name     string
		args     map[string]any
		expected string
	}{
		{"default", map[string]any{}, "auto"},
		{"ipv4", map[string]any{"ipv4": true}, "ipv4"},
		{"ipv6", map[string]any{"ipv6": true}, "ipv6"},
		{"both_ipv4_wins", map[string]any{"ipv4": true, "ipv6": true}, "ipv4"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := mcplib.CallToolRequest{}
			req.Params.Arguments = tt.args

			af := getAddressFamily(req)
			var got string
			switch af {
			case 0:
				got = "auto"
			case 1:
				got = "ipv4"
			case 2:
				got = "ipv6"
			}
			if got != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, got)
			}
		})
	}
}

// --- Formatting Tests ---

func TestFormatTraceResult(t *testing.T) {
	tr := hop.NewTraceResult("example.com", "93.184.216.34")
	tr.Protocol = "icmp"
	tr.ReachedTarget = true

	h1 := hop.NewHop(1)
	h1.AddProbe(net.ParseIP("192.168.1.1"), 1*time.Millisecond)
	h1.SetEnrichment(hop.Enrichment{
		Hostname: "gateway.local",
		ASN:      64496,
		ASOrg:    "Example ISP",
	})
	tr.AddHop(h1)

	h2 := hop.NewHop(2)
	h2.AddTimeout()
	tr.AddHop(h2)

	h3 := hop.NewHop(3)
	h3.AddProbe(net.ParseIP("93.184.216.34"), 10*time.Millisecond)
	tr.AddHop(h3)

	result := formatTraceResult(tr)

	checks := []string{
		"example.com",
		"93.184.216.34",
		"icmp",
		"192.168.1.1",
		"gateway.local",
		"AS64496",
		"* * *",
		"Target reached in 3 hops",
	}

	for _, check := range checks {
		if !strings.Contains(result, check) {
			t.Errorf("result missing %q:\n%s", check, result)
		}
	}
}

func TestFormatMTRStats(t *testing.T) {
	stats := make(map[int]*display.HopStats)

	s1 := display.NewHopStats(1)
	for i := 0; i < 10; i++ {
		s1.AddProbe(net.ParseIP("192.168.1.1"), time.Duration(i+1)*time.Millisecond)
	}
	s1.SetEnrichment(hop.Enrichment{Hostname: "gw.local"})
	stats[1] = s1

	s2 := display.NewHopStats(2)
	for i := 0; i < 10; i++ {
		s2.AddTimeout()
	}
	stats[2] = s2

	// Hop 3: target with responses (makes hop 2 an intermediate timeout hop)
	s3 := display.NewHopStats(3)
	for i := 0; i < 10; i++ {
		s3.AddProbe(net.ParseIP("8.8.8.8"), time.Duration(i+5)*time.Millisecond)
	}
	stats[3] = s3

	result := formatMTRStats(stats, mtrMeta{
		target:          "example.com",
		targetIP:        net.ParseIP("8.8.8.8"),
		completedCycles: 10,
		requestedCycles: 10,
		reached:         true,
	})

	checks := []string{
		"MTR report to example.com",
		"10 cycles",
		"gw.local",
		"192.168.1.1",
		"100.0%", // hop 2 intermediate timeout
		"8.8.8.8",
	}

	for _, check := range checks {
		if !strings.Contains(result, check) {
			t.Errorf("result missing %q:\n%s", check, result)
		}
	}
}

func TestFormatASNResult(t *testing.T) {
	result := formatASNResult(&enrich.ASNResult{
		ASN:      15169,
		Name:     "GOOGLE",
		Prefix:   "8.8.8.0/24",
		Country:  "US",
		Registry: "arin",
		Date:     "2014-03-14",
	})

	checks := []string{"AS15169", "GOOGLE", "8.8.8.0/24", "US", "arin", "2014-03-14"}
	for _, check := range checks {
		if !strings.Contains(result, check) {
			t.Errorf("result missing %q:\n%s", check, result)
		}
	}
}

func TestFormatGeoResult(t *testing.T) {
	result := formatGeoResult(&enrich.GeoResult{
		City:        "Mountain View",
		Country:     "US",
		CountryName: "United States",
		Region:      "California",
		Latitude:    37.386,
		Longitude:   -122.0838,
		Timezone:    "America/Los_Angeles",
	})

	checks := []string{"Mountain View", "California", "United States", "US", "37.3860", "America/Los_Angeles"}
	for _, check := range checks {
		if !strings.Contains(result, check) {
			t.Errorf("result missing %q:\n%s", check, result)
		}
	}
}

func TestFormatRDNSResult(t *testing.T) {
	result := formatRDNSResult("8.8.8.8", "dns.google")

	if !strings.Contains(result, "8.8.8.8") {
		t.Errorf("result missing IP: %s", result)
	}
	if !strings.Contains(result, "dns.google") {
		t.Errorf("result missing hostname: %s", result)
	}
}

func TestFormatGlobalPingResults(t *testing.T) {
	tr := hop.NewTraceResult("example.com", "93.184.216.34")
	tr.Protocol = "icmp"
	tr.ReachedTarget = true

	h1 := hop.NewHop(1)
	h1.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	tr.AddHop(h1)

	results := []*globalPingProbeResult{
		{
			probe: probeInfo{
				City:    "Paris",
				Country: "FR",
				ASN:     12322,
				Network: "Free SAS",
			},
			trace: tr,
		},
	}

	output := formatGlobalPingResults(results)

	checks := []string{"Paris", "FR", "AS12322", "Free SAS", "example.com"}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("result missing %q:\n%s", check, output)
		}
	}
}

func TestFormatMTRStats_TrimsAfterTarget(t *testing.T) {
	stats := make(map[int]*display.HopStats)

	// Hop 1: gateway with responses
	s1 := display.NewHopStats(1)
	for i := 0; i < 5; i++ {
		s1.AddProbe(net.ParseIP("192.168.1.1"), 2*time.Millisecond)
	}
	stats[1] = s1

	// Hop 2: intermediate with responses
	s2 := display.NewHopStats(2)
	for i := 0; i < 5; i++ {
		s2.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	}
	stats[2] = s2

	// Hop 3: target reached
	s3 := display.NewHopStats(3)
	for i := 0; i < 5; i++ {
		s3.AddProbe(net.ParseIP("8.8.8.8"), 10*time.Millisecond)
	}
	stats[3] = s3

	// Hops 4-6: beyond target, all timeouts (should be trimmed)
	for ttl := 4; ttl <= 6; ttl++ {
		s := display.NewHopStats(ttl)
		for i := 0; i < 5; i++ {
			s.AddTimeout()
		}
		stats[ttl] = s
	}

	result := formatMTRStats(stats, mtrMeta{
		target:          "8.8.8.8",
		targetIP:        net.ParseIP("8.8.8.8"),
		completedCycles: 5,
		requestedCycles: 5,
		reached:         true,
	})

	// Should show hops 1-3
	if !strings.Contains(result, "192.168.1.1") {
		t.Error("expected hop 1 (192.168.1.1) in output")
	}
	if !strings.Contains(result, "8.8.8.8") {
		t.Error("expected hop 3 (8.8.8.8) in output")
	}

	// Should NOT show hops 4-6 (all timeouts after target)
	if strings.Contains(result, "???") {
		t.Errorf("expected trailing timeout hops to be trimmed, got:\n%s", result)
	}
}

func TestFormatHop_NoResponse(t *testing.T) {
	var sb strings.Builder
	h := hop.NewHop(5)
	h.AddTimeout()
	h.AddTimeout()
	h.AddTimeout()

	formatHop(&sb, h)
	result := sb.String()

	if !strings.Contains(result, "* * *") {
		t.Errorf("expected timeout markers in result: %s", result)
	}
	if !strings.Contains(result, "5") {
		t.Errorf("expected hop number 5 in result: %s", result)
	}
}

func TestFormatHop_WithNATAndMTU(t *testing.T) {
	var sb strings.Builder
	h := hop.NewHop(3)
	h.AddProbe(net.ParseIP("10.0.0.1"), 2*time.Millisecond)
	h.NAT = true
	h.MTU = 1400

	formatHop(&sb, h)
	result := sb.String()

	if !strings.Contains(result, "NAT detected") {
		t.Errorf("expected NAT marker in result: %s", result)
	}
	if !strings.Contains(result, "MTU: 1400") {
		t.Errorf("expected MTU in result: %s", result)
	}
}

func TestUpdateMCPRateLimitFlags(t *testing.T) {
	stats := map[int]*display.HopStats{
		1: display.NewHopStats(1),
		2: display.NewHopStats(2),
		3: display.NewHopStats(3),
	}

	// Hop 1: 0% loss
	for i := 0; i < 10; i++ {
		stats[1].AddProbe(net.ParseIP("10.0.0.1"), time.Millisecond)
	}
	// Hop 2: 50% loss (rate limited — downstream is fine)
	for i := 0; i < 5; i++ {
		stats[2].AddProbe(net.ParseIP("10.0.0.2"), time.Millisecond)
		stats[2].AddTimeout()
	}
	// Hop 3: 0% loss
	for i := 0; i < 10; i++ {
		stats[3].AddProbe(net.ParseIP("10.0.0.3"), time.Millisecond)
	}

	display.UpdateRateLimitFlags(stats, 0)

	if stats[1].RateLimited {
		t.Error("hop 1 should NOT be rate limited")
	}
	if !stats[2].RateLimited {
		t.Error("hop 2 SHOULD be rate limited (50% loss but downstream is 0%)")
	}
	if stats[3].RateLimited {
		t.Error("hop 3 should NOT be rate limited")
	}
}

func TestUpdateMCPRateLimitFlags_RealLoss(t *testing.T) {
	stats := map[int]*display.HopStats{
		1: display.NewHopStats(1),
		2: display.NewHopStats(2),
		3: display.NewHopStats(3),
	}

	// All hops have ~50% loss — this is real loss, not rate limiting
	for i := 0; i < 5; i++ {
		stats[1].AddProbe(net.ParseIP("10.0.0.1"), time.Millisecond)
		stats[1].AddTimeout()
		stats[2].AddProbe(net.ParseIP("10.0.0.2"), time.Millisecond)
		stats[2].AddTimeout()
		stats[3].AddProbe(net.ParseIP("10.0.0.3"), time.Millisecond)
		stats[3].AddTimeout()
	}

	display.UpdateRateLimitFlags(stats, 0)

	if stats[2].RateLimited {
		t.Error("hop 2 should NOT be rate limited when downstream also has loss")
	}
}

func TestUpdateMCPECMPClassification_PerFlow(t *testing.T) {
	stats := map[int]*display.HopStats{
		1: display.NewHopStats(1),
	}
	stats[1].AddProbe(net.ParseIP("10.0.0.1"), time.Millisecond)
	stats[1].AddProbe(net.ParseIP("10.0.0.2"), time.Millisecond)

	// Each flow consistently goes to one IP
	stats[1].FlowPaths[1] = map[string]int{"10.0.0.1": 3}
	stats[1].FlowPaths[2] = map[string]int{"10.0.0.2": 3}

	display.UpdateECMPClassification(stats)

	if stats[1].ECMPClassified != "per_flow" {
		t.Errorf("expected per_flow, got %q", stats[1].ECMPClassified)
	}
}

func TestUpdateMCPECMPClassification_PerPacket(t *testing.T) {
	stats := map[int]*display.HopStats{
		1: display.NewHopStats(1),
	}
	stats[1].AddProbe(net.ParseIP("10.0.0.1"), time.Millisecond)
	stats[1].AddProbe(net.ParseIP("10.0.0.2"), time.Millisecond)

	// A single flow hits multiple IPs — per-packet load balancing
	stats[1].FlowPaths[1] = map[string]int{"10.0.0.1": 2, "10.0.0.2": 1}

	display.UpdateECMPClassification(stats)

	if stats[1].ECMPClassified != "per_packet" {
		t.Errorf("expected per_packet, got %q", stats[1].ECMPClassified)
	}
}

func TestUpdateMCPECMPClassification_NoECMP(t *testing.T) {
	stats := map[int]*display.HopStats{
		1: display.NewHopStats(1),
	}
	stats[1].AddProbe(net.ParseIP("10.0.0.1"), time.Millisecond)

	display.UpdateECMPClassification(stats)

	if stats[1].ECMPClassified != "" {
		t.Errorf("expected empty, got %q", stats[1].ECMPClassified)
	}
}

func TestFormatHop_MTUBlackhole(t *testing.T) {
	h := hop.NewHop(3)
	h.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	h.MTU = 1400
	h.MTUBlackhole = true

	var sb strings.Builder
	formatHop(&sb, h)

	if !strings.Contains(sb.String(), "[MTU: 1400 blackhole]") {
		t.Errorf("expected blackhole marker in result: %s", sb.String())
	}
}

func TestFormatTraceResult_PathMTUFooter(t *testing.T) {
	tr := hop.NewTraceResult("example.com", "93.184.216.34")
	tr.ReachedTarget = true
	tr.PathMTU = 1400
	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("10.0.0.1"), 5*time.Millisecond)
	tr.AddHop(h)

	result := formatTraceResult(tr)

	if !strings.Contains(result, "Path MTU: 1400") {
		t.Errorf("expected Path MTU footer in result: %s", result)
	}
}

type fakeMCPTracer struct {
	traceFn func(ctx context.Context, target net.IP, cb trace.HopCallback) (*hop.TraceResult, error)
}

func (f *fakeMCPTracer) Trace(ctx context.Context, target net.IP, cb trace.HopCallback) (*hop.TraceResult, error) {
	return f.traceFn(ctx, target, cb)
}

func TestTracerouteConfig_Defaults(t *testing.T) {
	t.Run("tcp defaults", func(t *testing.T) {
		req := mcplib.CallToolRequest{}
		req.Params.Arguments = map[string]any{"target": "example.com", "protocol": "tcp"}

		cfg, err := tracerouteConfig(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Port != 80 {
			t.Errorf("Port = %d, want 80", cfg.Port)
		}
		if cfg.PacketsPerHop != 3 {
			t.Errorf("PacketsPerHop = %d, want 3", cfg.PacketsPerHop)
		}
		if cfg.ProbeSize != 64 {
			t.Errorf("ProbeSize = %d, want 64", cfg.ProbeSize)
		}
	})

	t.Run("explicit port preserved", func(t *testing.T) {
		req := mcplib.CallToolRequest{}
		req.Params.Arguments = map[string]any{"target": "example.com", "protocol": "tcp", "port": float64(443)}

		cfg, err := tracerouteConfig(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Port != 443 {
			t.Errorf("Port = %d, want 443", cfg.Port)
		}
	})

	t.Run("udp defaults to 33434", func(t *testing.T) {
		req := mcplib.CallToolRequest{}
		req.Params.Arguments = map[string]any{"target": "example.com", "protocol": "udp"}

		cfg, err := tracerouteConfig(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Port != 33434 {
			t.Errorf("Port = %d, want 33434", cfg.Port)
		}
	})
}

func TestGeoLookup_Failure_IsToolError(t *testing.T) {
	t.Run("private IP", func(t *testing.T) {
		h := &handlers{}
		req := mcplib.CallToolRequest{}
		req.Params.Arguments = map[string]any{"ip": "192.168.1.1"}

		res, err := h.handleGeoLookup(context.Background(), req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("expected IsError=true for private IP, got %+v", res)
		}
		text := resultText(t, res)
		if !strings.Contains(text, "no geolocation data for private IP") {
			t.Errorf("error text = %q, want substring %q", text, "no geolocation data for private IP")
		}
		if strings.Contains(text, "0.0000") {
			t.Errorf("error text must not contain coordinates 0.0000: %q", text)
		}
	})

	t.Run("api failure", func(t *testing.T) {
		h := &handlers{
			geoLookup: func(context.Context, net.IP) (*enrich.GeoResult, error) {
				return nil, errors.New("ip-api geo lookup failed")
			},
		}
		req := mcplib.CallToolRequest{}
		req.Params.Arguments = map[string]any{"ip": "8.8.8.8"}

		res, err := h.handleGeoLookup(context.Background(), req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("expected IsError=true on API failure, got %+v", res)
		}
		text := resultText(t, res)
		if !strings.Contains(text, "ip-api geo lookup failed") {
			t.Errorf("error text = %q, want API failure reason", text)
		}
	})

	t.Run("empty result", func(t *testing.T) {
		h := &handlers{
			geoLookup: func(context.Context, net.IP) (*enrich.GeoResult, error) {
				return &enrich.GeoResult{}, nil
			},
		}
		req := mcplib.CallToolRequest{}
		req.Params.Arguments = map[string]any{"ip": "8.8.8.8"}

		res, err := h.handleGeoLookup(context.Background(), req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("expected IsError=true on empty geo result, got %+v", res)
		}
	})
}

func TestTools_RejectBothIPVersions(t *testing.T) {
	h := &handlers{}
	ctx := context.Background()

	cases := []struct {
		name string
		fn   func(context.Context, mcplib.CallToolRequest) (*mcplib.CallToolResult, error)
		args map[string]any
	}{
		{"traceroute", h.handleTraceroute, map[string]any{"target": "example.com", "ipv4": true, "ipv6": true}},
		{"globalping", h.handleGlobalPing, map[string]any{"target": "example.com", "from": "Paris", "ipv4": true, "ipv6": true}},
		{"ping", h.handlePing, map[string]any{"target": "example.com", "from": "Paris", "ipv4": true, "ipv6": true}},
		{"dns", h.handleDNS, map[string]any{"target": "example.com", "from": "Paris", "ipv4": true, "ipv6": true}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := mcplib.CallToolRequest{}
			req.Params.Arguments = tc.args

			res, err := tc.fn(ctx, req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !res.IsError {
				t.Fatalf("expected IsError=true when both ipv4 and ipv6 are true")
			}
			if text := resultText(t, res); !strings.Contains(strings.ToLower(text), "mutually exclusive") {
				t.Errorf("error text = %q, want mention of mutually exclusive", text)
			}
		})
	}
}

func TestHandlers_ReuseEnrichmentCache(t *testing.T) {
	e := enrich.NewEnricher()
	h := &handlers{
		enricher:        e,
		checkPrivileges: func() error { return nil },
		newLocalTracer: func(*trace.Config) (trace.Tracer, error) {
			return &fakeMCPTracer{
				traceFn: func(ctx context.Context, target net.IP, cb trace.HopCallback) (*hop.TraceResult, error) {
					tr := hop.NewTraceResult("127.0.0.1", "127.0.0.1")
					tr.ReachedTarget = true
					hp := hop.NewHop(1)
					hp.AddProbe(net.ParseIP("127.0.0.1"), time.Millisecond)
					tr.AddHop(hp)
					if cb != nil {
						cb(hp)
					}
					return tr, nil
				},
			}, nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	traceReq := mcplib.CallToolRequest{}
	traceReq.Params.Arguments = map[string]any{"target": "127.0.0.1", "format": "json"}
	res1, err := h.handleTraceroute(ctx, traceReq)
	if err != nil || res1.IsError {
		t.Fatalf("traceroute failed: err=%v res=%+v", err, res1)
	}

	mtrReq := mcplib.CallToolRequest{}
	mtrReq.Params.Arguments = map[string]any{"target": "127.0.0.1", "cycles": float64(1), "interval": "1ms", "format": "json"}
	res2, err := h.handleMTR(ctx, mtrReq)
	if err != nil || res2.IsError {
		t.Fatalf("mtr failed: err=%v res=%+v", err, res2)
	}

	stats := e.CacheStats()
	if stats.Misses != 1 || stats.Hits != 1 || stats.Size != 1 {
		t.Errorf("cache stats = %+v, want Misses=1 Hits=1 Size=1", stats)
	}
}

func TestHandleMTR_UnreachableShortBudget(t *testing.T) {
	h := &handlers{
		enricher:        enrich.NewEnricher(),
		mtrBudget:       80 * time.Millisecond,
		checkPrivileges: func() error { return nil },
		newLocalTracer: func(*trace.Config) (trace.Tracer, error) {
			return &fakeMCPTracer{
				traceFn: func(ctx context.Context, target net.IP, cb trace.HopCallback) (*hop.TraceResult, error) {
					tr := hop.NewTraceResult(target.String(), target.String())
					for ttl := 1; ttl <= 2; ttl++ {
						hp := hop.NewHop(ttl)
						hp.AddTimeout()
						tr.AddHop(hp)
						if cb != nil {
							cb(hp)
						}
					}
					<-ctx.Done()
					return tr, ctx.Err()
				},
			}, nil
		},
	}

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{
		"target":   "192.0.2.1",
		"cycles":   float64(10),
		"interval": "10ms",
		"format":   "json",
	}

	res, err := h.handleMTR(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError {
		t.Fatalf("budget timeout should return partial result, not error: %s", resultText(t, res))
	}

	report, ok := res.StructuredContent.(*mtrReport)
	if !ok {
		t.Fatalf("structuredContent is %T, want *mtrReport", res.StructuredContent)
	}
	if report.ReachedTarget {
		t.Error("ReachedTarget = true, want false")
	}
	if !report.Truncated {
		t.Error("Truncated = false, want true")
	}
	if len(report.Hops) != 2 {
		t.Errorf("hops = %d, want 2 silent hops preserved", len(report.Hops))
	}
}

func TestHandleMTR_ParentCancelReturnsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h := &handlers{
		enricher:        enrich.NewEnricher(),
		mtrBudget:       5 * time.Second,
		checkPrivileges: func() error { return nil },
		newLocalTracer: func(*trace.Config) (trace.Tracer, error) {
			return &fakeMCPTracer{
				traceFn: func(runCtx context.Context, target net.IP, cb trace.HopCallback) (*hop.TraceResult, error) {
					cancel()
					<-runCtx.Done()
					return nil, runCtx.Err()
				},
			}, nil
		},
	}

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{"target": "192.0.2.1", "cycles": float64(5)}

	res, err := h.handleMTR(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected IsError=true when parent context is canceled")
	}
}

func TestDNSHelpAndMCP_NoBlacklistedResolver(t *testing.T) {
	desc := dnsTool().Description
	if strings.Contains(desc, "1.1.1.1") {
		t.Errorf("MCP dns description still cites blacklisted 1.1.1.1:\n%s", desc)
	}
	if !strings.Contains(desc, "8.8.8.8") {
		t.Errorf("MCP dns description should cite 8.8.8.8:\n%s", desc)
	}
	if _, hasMaxHops := globalPingTool().InputSchema.Properties["max_hops"]; hasMaxHops {
		t.Error("MCP globalping tool must not expose dead max_hops parameter")
	}
}

func TestFailedProbe_ShownAsFailed_MCP(t *testing.T) {
	pingOut := formatPingResults([]globalping.PingProbeResult{{
		Probe:  globalping.ProbeInfo{City: "Paris", Country: "FR"},
		Result: globalping.PingResult{Status: "failed", RawOutput: "Network unreachable"},
	}}, "example.com")
	if !strings.Contains(pingOut, "Status: failed") || !strings.Contains(pingOut, "Network unreachable") {
		t.Errorf("ping output = %q, want Status: failed and reason", pingOut)
	}
	if strings.Contains(pingOut, "0.0% loss") {
		t.Errorf("failed ping must not display 0.0%% loss: %q", pingOut)
	}

	dnsOut := formatDNSResults([]globalping.DNSProbeResult{{
		Probe:  globalping.ProbeInfo{City: "Paris", Country: "FR"},
		Result: globalping.DNSResult{Status: "failed", RawOutput: "Resolver refused query"},
	}}, "example.com", false)
	if !strings.Contains(dnsOut, "Status: failed") || !strings.Contains(dnsOut, "Resolver refused query") {
		t.Errorf("dns output = %q, want Status: failed and reason", dnsOut)
	}
	if strings.Contains(dnsOut, "NOERROR") {
		t.Errorf("failed dns must not display NOERROR: %q", dnsOut)
	}
}

func TestHandleDNS_PortWithoutProtocolDefaultsToUDP(t *testing.T) {
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"protocol omitted", map[string]any{"target": "example.com", "from": "Paris", "port": float64(5353)}},
		{"protocol empty", map[string]any{"target": "example.com", "from": "Paris", "protocol": "", "port": float64(5353)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var captured globalping.MeasurementRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPost {
					_ = json.NewDecoder(r.Body).Decode(&captured)
					_ = json.NewEncoder(w).Encode(globalping.MeasurementResponse{ID: "d1", ProbesCount: 1})
					return
				}
				_ = json.NewEncoder(w).Encode(globalping.DNSMeasurementResult{
					ID:     "d1",
					Type:   globalping.MeasurementTypeDNS,
					Status: globalping.StatusFinished,
				})
			}))
			defer srv.Close()

			h := &handlers{
				newGlobalPingClient: func(apiKey string) *globalping.Client {
					c := globalping.NewClient(apiKey)
					c.SetBaseURL(srv.URL)
					return c
				},
			}
			req := mcplib.CallToolRequest{}
			req.Params.Arguments = tc.args

			res, err := h.handleDNS(context.Background(), req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.IsError {
				t.Fatalf("unexpected tool error: %s", resultText(t, res))
			}
			if captured.Options.Protocol != "UDP" {
				t.Errorf("Protocol = %q, want UDP", captured.Options.Protocol)
			}
			if captured.Options.Port != 5353 {
				t.Errorf("Port = %d, want 5353", captured.Options.Port)
			}
		})
	}
}

type fakeEnricher struct {
	enrichIPFn func(ctx context.Context, ip net.IP) (*hop.Enrichment, error)
}

func (f *fakeEnricher) EnrichIP(ctx context.Context, ip net.IP) (*hop.Enrichment, error) {
	return f.enrichIPFn(ctx, ip)
}

func (f *fakeEnricher) EnrichHop(context.Context, *hop.Hop) {}

func (f *fakeEnricher) EnrichTrace(context.Context, *hop.TraceResult) {}

func TestEnrichMTRStats_RespectsContextDeadline(t *testing.T) {
	t.Run("cancelled context skips lookups", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		called := false
		fe := &fakeEnricher{
			enrichIPFn: func(context.Context, net.IP) (*hop.Enrichment, error) {
				called = true
				return &hop.Enrichment{Hostname: "should-not-run"}, nil
			},
		}

		s1 := display.NewHopStats(1)
		s1.AddProbe(net.ParseIP("192.0.2.1"), time.Millisecond)
		stats := map[int]*display.HopStats{1: s1}

		enrichMTRStats(ctx, fe, stats)
		if called {
			t.Fatal("expected already-cancelled context to skip EnrichIP calls")
		}
	})

	t.Run("short deadline returns partial enrichment promptly", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		fastIP := "192.0.2.1"
		slowIP := "192.0.2.2"
		fe := &fakeEnricher{
			enrichIPFn: func(c context.Context, ip net.IP) (*hop.Enrichment, error) {
				if ip.String() == fastIP {
					return &hop.Enrichment{Hostname: "fast.example"}, nil
				}
				<-c.Done()
				return nil, c.Err()
			},
		}

		s1 := display.NewHopStats(1)
		s1.AddProbe(net.ParseIP(fastIP), time.Millisecond)
		s2 := display.NewHopStats(2)
		s2.AddProbe(net.ParseIP(slowIP), time.Millisecond)
		stats := map[int]*display.HopStats{1: s1, 2: s2}

		start := time.Now()
		enrichMTRStats(ctx, fe, stats)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("enrichMTRStats took %v, want prompt return near 50ms deadline", elapsed)
		}
		if got := s1.Enrichment.Hostname; got != "fast.example" {
			t.Errorf("fast hop hostname = %q, want %q", got, "fast.example")
		}
		if got := s2.Enrichment.Hostname; got != "" {
			t.Errorf("slow hop hostname = %q, want empty", got)
		}
	})
}

func TestHandleMTR_CapsEnrichmentTimeout(t *testing.T) {
	const capTimeout = 60 * time.Millisecond
	fastIP := "192.0.2.10"
	slowIP := "192.0.2.20"

	var (
		mu                sync.Mutex
		sawDeadline       bool
		deadlineRemaining time.Duration
	)
	fe := &fakeEnricher{
		enrichIPFn: func(ctx context.Context, ip net.IP) (*hop.Enrichment, error) {
			if d, ok := ctx.Deadline(); ok {
				mu.Lock()
				sawDeadline = true
				deadlineRemaining = time.Until(d)
				mu.Unlock()
			}
			if ip.String() == fastIP {
				return &hop.Enrichment{Hostname: "fast.local"}, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	h := &handlers{
		enricher:        fe,
		mtrBudget:       5 * time.Second,
		enrichTimeout:   capTimeout,
		checkPrivileges: func() error { return nil },
		newLocalTracer: func(*trace.Config) (trace.Tracer, error) {
			return &fakeMCPTracer{
				traceFn: func(ctx context.Context, target net.IP, cb trace.HopCallback) (*hop.TraceResult, error) {
					tr := hop.NewTraceResult(target.String(), target.String())
					tr.ReachedTarget = true
					for i, ipStr := range []string{fastIP, slowIP} {
						hp := hop.NewHop(i + 1)
						hp.AddProbe(net.ParseIP(ipStr), time.Millisecond)
						tr.AddHop(hp)
						if cb != nil {
							cb(hp)
						}
					}
					return tr, nil
				},
			}, nil
		},
	}

	req := mcplib.CallToolRequest{}
	req.Params.Arguments = map[string]any{
		"target":   slowIP,
		"cycles":   float64(1),
		"interval": "1ms",
		"format":   "json",
	}

	start := time.Now()
	res, err := h.handleMTR(context.Background(), req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected partial MTR result, got tool error: %s", resultText(t, res))
	}
	if !sawDeadline {
		t.Fatal("expected handleMTR to pass a context with a deadline to enrichMTRStats")
	}
	if deadlineRemaining <= 0 || deadlineRemaining > capTimeout+20*time.Millisecond {
		t.Errorf("enrichment deadline remaining = %v, want bounded by %v", deadlineRemaining, capTimeout)
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("handleMTR took %v, want prompt return after %v enrichment cap", elapsed, capTimeout)
	}
	report, ok := res.StructuredContent.(*mtrReport)
	if !ok {
		t.Fatalf("structuredContent is %T, want *mtrReport", res.StructuredContent)
	}
	if len(report.Hops) != 2 || report.Hops[0].Hostname != "fast.local" {
		t.Errorf("unexpected hops enrichment: %+v", report.Hops)
	}
}

func TestGlobalPingHandlers_UseClientFactory(t *testing.T) {
	cases := []struct {
		name string
		fn   func(*handlers, context.Context, mcplib.CallToolRequest) (*mcplib.CallToolResult, error)
		args map[string]any
	}{
		{"list_probes", (*handlers).handleListProbes, map[string]any{}},
		{"globalping", (*handlers).handleGlobalPing, map[string]any{"target": "example.com", "from": "Paris"}},
		{"ping", (*handlers).handlePing, map[string]any{"target": "example.com", "from": "Paris"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer srv.Close()

			called := false
			h := &handlers{
				newGlobalPingClient: func(apiKey string) *globalping.Client {
					called = true
					c := globalping.NewClient(apiKey)
					c.SetBaseURL(srv.URL)
					return c
				},
			}

			// Cancel context up front so no live HTTP call can occur even if the factory is bypassed.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			req := mcplib.CallToolRequest{}
			req.Params.Arguments = tc.args
			_, _ = tc.fn(h, ctx, req)

			if !called {
				t.Errorf("%s did not use h.globalPingClient()", tc.name)
			}
		})
	}
}
