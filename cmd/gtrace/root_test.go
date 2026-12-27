package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

func TestRootCommand_RequiresTarget(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{})

	err := cmd.Execute()

	if err == nil {
		t.Error("expected error when no target provided")
	}
}

func TestRootCommand_AcceptsTarget(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	// Use --dry-run to avoid actual traceroute
	cmd.SetArgs([]string{"google.com", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRootCommand_ParsesFromFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--from", "London", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	from, _ := cmd.Flags().GetString("from")
	if from != "London" {
		t.Errorf("expected from 'London', got %q", from)
	}
}

func TestRootCommand_ParsesProtocolFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--protocol", "tcp", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	protocol, _ := cmd.Flags().GetString("protocol")
	if protocol != "tcp" {
		t.Errorf("expected protocol 'tcp', got %q", protocol)
	}
}

func TestRootCommand_ParsesPortFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--port", "443", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	port, _ := cmd.Flags().GetInt("port")
	if port != 443 {
		t.Errorf("expected port 443, got %d", port)
	}
}

func TestRootCommand_ParsesMaxHopsFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--max-hops", "20", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	maxHops, _ := cmd.Flags().GetInt("max-hops")
	if maxHops != 20 {
		t.Errorf("expected max-hops 20, got %d", maxHops)
	}
}

func TestRootCommand_ParsesCompareFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--compare", "--from", "London", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	compare, _ := cmd.Flags().GetBool("compare")
	if !compare {
		t.Error("expected compare to be true")
	}
}

func TestRootCommand_ParsesMonitorFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--monitor", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	monitor, _ := cmd.Flags().GetBool("monitor")
	if !monitor {
		t.Error("expected monitor to be true")
	}
}

func TestRootCommand_ParsesOutputFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "-o", "results.json", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	output, _ := cmd.Flags().GetString("output")
	if output != "results.json" {
		t.Errorf("expected output 'results.json', got %q", output)
	}
}

func TestRootCommand_ParsesSimpleFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--simple", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	simple, _ := cmd.Flags().GetBool("simple")
	if !simple {
		t.Error("expected simple to be true")
	}
}

func TestRootCommand_ValidatesProtocol(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--protocol", "invalid", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Error("expected error for invalid protocol")
	}
}

func TestRootCommand_DefaultValues(t *testing.T) {
	cmd := NewRootCmd("dev")

	protocol, _ := cmd.Flags().GetString("protocol")
	if protocol != "icmp" {
		t.Errorf("expected default protocol 'icmp', got %q", protocol)
	}

	maxHops, _ := cmd.Flags().GetInt("max-hops")
	if maxHops != 30 {
		t.Errorf("expected default max-hops 30, got %d", maxHops)
	}

	packets, _ := cmd.Flags().GetInt("packets")
	if packets != 3 {
		t.Errorf("expected default packets 3, got %d", packets)
	}
}

func TestRootCommand_EnrichmentEnabledByDefault(t *testing.T) {
	cmd := NewRootCmd("dev")

	// Enrichment should be enabled by default (offline=false)
	offline, _ := cmd.Flags().GetBool("offline")
	if offline {
		t.Error("expected offline to be false by default (enrichment enabled)")
	}
}

func TestRootCommand_ParsesAlertLatencyFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--monitor", "--alert-latency", "100ms", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	alertLatency, _ := cmd.Flags().GetString("alert-latency")
	if alertLatency != "100ms" {
		t.Errorf("expected alert-latency '100ms', got %q", alertLatency)
	}
}

func TestRootCommand_ParsesAlertLossFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--monitor", "--alert-loss", "5%", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	alertLoss, _ := cmd.Flags().GetString("alert-loss")
	if alertLoss != "5%" {
		t.Errorf("expected alert-loss '5%%', got %q", alertLoss)
	}
}

func TestRootCommand_SimpleDefaultsFalse(t *testing.T) {
	cmd := NewRootCmd("dev")

	// TUI should be default, so --simple should default to false
	simple, _ := cmd.Flags().GetBool("simple")
	if simple {
		t.Error("expected simple to be false by default (TUI mode)")
	}
}

func TestParseLatencyThreshold_Valid(t *testing.T) {
	tests := []struct {
		input    string
		expected int64 // milliseconds
	}{
		{"100ms", 100},
		{"1s", 1000},
		{"50ms", 50},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			d, err := parseLatencyThreshold(tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if d.Milliseconds() != tt.expected {
				t.Errorf("expected %dms, got %dms", tt.expected, d.Milliseconds())
			}
		})
	}
}

func TestParseLossThreshold_Valid(t *testing.T) {
	tests := []struct {
		input    string
		expected float64
	}{
		{"5%", 5.0},
		{"10%", 10.0},
		{"0.5%", 0.5},
		{"5", 5.0}, // Allow without percent sign
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			pct, err := parseLossThreshold(tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if pct != tt.expected {
				t.Errorf("expected %.1f%%, got %.1f%%", tt.expected, pct)
			}
		})
	}
}

func TestRootCommand_DBStatus(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--db-status"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "GeoIP Database Status") {
		t.Errorf("expected output to contain 'GeoIP Database Status', got: %s", output)
	}
}

func TestRootCommand_DownloadDB(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--download-db"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "MaxMind") {
		t.Errorf("expected output to contain 'MaxMind', got: %s", output)
	}
}

func TestRootCommand_MTRModeDefaultValues(t *testing.T) {
	cmd := NewRootCmd("dev")

	// Check MTR mode default interval
	interval, _ := cmd.Flags().GetString("interval")
	if interval != "1s" {
		t.Errorf("expected default interval '1s', got %q", interval)
	}

	// Check MTR mode default cycles (0 = infinite)
	cycles, _ := cmd.Flags().GetInt("cycles")
	if cycles != 0 {
		t.Errorf("expected default cycles 0, got %d", cycles)
	}

	// Check MTR mode default timeout
	timeout, _ := cmd.Flags().GetString("timeout")
	if timeout != "500ms" {
		t.Errorf("expected default timeout '500ms' (MTR-style), got %q", timeout)
	}
}

func TestRootCommand_ParsesIntervalFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--interval", "500ms", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	interval, _ := cmd.Flags().GetString("interval")
	if interval != "500ms" {
		t.Errorf("expected interval '500ms', got %q", interval)
	}
}

func TestRootCommand_ParsesCyclesFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--cycles", "10", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	cycles, _ := cmd.Flags().GetInt("cycles")
	if cycles != 10 {
		t.Errorf("expected cycles 10, got %d", cycles)
	}
}

func TestRootCommand_CompareRequiresFrom(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	// --compare without --from should error
	cmd.SetArgs([]string{"google.com", "--compare", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error when --compare is used without --from")
	}
	if !strings.Contains(err.Error(), "--from") {
		t.Errorf("error should mention --from, got: %v", err)
	}
}

func TestRootCommand_ParsesIPv4Flag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "-4", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	ipv4, _ := cmd.Flags().GetBool("ipv4")
	if !ipv4 {
		t.Error("expected ipv4 to be true")
	}
}

func TestRootCommand_ParsesIPv6Flag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "-6", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	ipv6, _ := cmd.Flags().GetBool("ipv6")
	if !ipv6 {
		t.Error("expected ipv6 to be true")
	}
}

func TestRootCommand_IPv4AndIPv6AreMutuallyExclusive(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "-4", "-6", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error when both -4 and -6 are specified")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("error should mention mutual exclusivity, got: %v", err)
	}
}

func TestRootCommand_IPv4DefaultsFalse(t *testing.T) {
	cmd := NewRootCmd("dev")

	ipv4, _ := cmd.Flags().GetBool("ipv4")
	if ipv4 {
		t.Error("expected ipv4 to be false by default")
	}
}

func TestRootCommand_IPv6DefaultsFalse(t *testing.T) {
	cmd := NewRootCmd("dev")

	ipv6, _ := cmd.Flags().GetBool("ipv6")
	if ipv6 {
		t.Error("expected ipv6 to be false by default")
	}
}

func TestGetIPVersion_Default(t *testing.T) {
	cfg := &Config{}
	if v := getIPVersion(cfg); v != 0 {
		t.Errorf("expected 0 (auto) for default config, got %d", v)
	}
}

func TestGetIPVersion_IPv4Only(t *testing.T) {
	cfg := &Config{IPv4Only: true}
	if v := getIPVersion(cfg); v != 4 {
		t.Errorf("expected 4 for IPv4Only, got %d", v)
	}
}

func TestGetIPVersion_IPv6Only(t *testing.T) {
	cfg := &Config{IPv6Only: true}
	if v := getIPVersion(cfg); v != 6 {
		t.Errorf("expected 6 for IPv6Only, got %d", v)
	}
}

func TestRootCommand_FromRejectsTooManyLocations(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--from", "a,b,c,d,e,f", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error for 6 --from locations")
	}
	if !strings.Contains(err.Error(), "maximum") {
		t.Errorf("error should mention 'maximum', got: %v", err)
	}
}

func TestRootCommand_FromAcceptsFiveLocations(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--from", "Paris,London,Tokyo,NYC,Berlin", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error for 5 --from locations: %v", err)
	}
}

func TestDisplayMTRHop_ShowsASN(t *testing.T) {
	buf := new(bytes.Buffer)
	mh := &globalping.MTRHop{
		ResolvedAddress:  "80.10.255.25",
		ResolvedHostname: "host.example.net",
		ASN:              []uint32{3215},
		Stats: globalping.MTRStats{
			Loss:  0.0,
			Total: 3,
			Rcv:   3,
			Min:   0.5,
			Avg:   0.7,
			Max:   1.1,
		},
	}

	displayMTRHop(buf, 2, mh)

	output := buf.String()
	if !strings.Contains(output, "[AS3215]") {
		t.Errorf("expected output to contain '[AS3215]', got: %q", output)
	}
}

func TestDisplayMTRHop_NoASN(t *testing.T) {
	buf := new(bytes.Buffer)
	mh := &globalping.MTRHop{
		ResolvedAddress: "192.168.1.1",
		ASN:             []uint32{},
		Stats: globalping.MTRStats{
			Loss:  0.0,
			Total: 3,
			Rcv:   3,
			Min:   0.5,
			Avg:   0.7,
			Max:   1.1,
		},
	}

	displayMTRHop(buf, 1, mh)

	output := buf.String()
	if strings.Contains(output, "[AS") {
		t.Errorf("expected no ASN in output, got: %q", output)
	}
}

func TestDisplayMTRHop_MultipleASNs_ShowsFirst(t *testing.T) {
	buf := new(bytes.Buffer)
	mh := &globalping.MTRHop{
		ResolvedAddress: "1.1.1.1",
		ASN:             []uint32{13335, 15169},
		Stats: globalping.MTRStats{
			Loss:  0.0,
			Total: 3,
			Rcv:   3,
			Min:   0.5,
			Avg:   0.7,
			Max:   1.1,
		},
	}

	displayMTRHop(buf, 1, mh)

	output := buf.String()
	if !strings.Contains(output, "[AS13335]") {
		t.Errorf("expected output to contain '[AS13335]', got: %q", output)
	}
}

func TestDisplayMTRHop_LongHostnameWithASN_ShowsBoth(t *testing.T) {
	buf := new(bytes.Buffer)
	mh := &globalping.MTRHop{
		ResolvedAddress:  "129.250.2.133",
		ResolvedHostname: "ae-1.r22.sydnau05.au.bb.gin.ntt.net",
		ASN:              []uint32{2914},
		Stats: globalping.MTRStats{
			Loss: 0.0, Total: 3, Rcv: 3, Min: 0.6, Avg: 0.7, Max: 0.7,
		},
	}

	displayMTRHop(buf, 11, mh)

	output := buf.String()
	if !strings.Contains(output, "[AS2914]") {
		t.Errorf("ASN tag must not be truncated, got: %q", output)
	}
}

func TestParseFlags_DetectNAT(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--detect-nat", "--dry-run", "example.com"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	detectNAT, _ := cmd.Flags().GetBool("detect-nat")
	if !detectNAT {
		t.Error("expected detect-nat to be true")
	}
}

func TestParseFlags_ECMPFlows(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--ecmp-flows", "8", "--dry-run", "example.com"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	ecmpFlows, _ := cmd.Flags().GetInt("ecmp-flows")
	if ecmpFlows != 8 {
		t.Errorf("expected ecmp-flows 8, got %d", ecmpFlows)
	}
}

func TestParseFlags_ECMPFlowsNegative(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--ecmp-flows", "-1", "--dry-run", "example.com"})

	err := cmd.Execute()

	if err == nil {
		t.Error("expected error for negative ecmp-flows")
	}
	if !strings.Contains(err.Error(), "ecmp-flows") {
		t.Errorf("error should mention ecmp-flows, got: %v", err)
	}
}

func TestParseFlags_DiscoverMTU(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--discover-mtu", "--dry-run", "example.com"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	discoverMTU, _ := cmd.Flags().GetBool("discover-mtu")
	if !discoverMTU {
		t.Error("expected discover-mtu to be true")
	}
}

func TestParseFlags_ProbeSize(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--probe-size", "1400", "--dry-run", "example.com"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	probeSize, _ := cmd.Flags().GetInt("probe-size")
	if probeSize != 1400 {
		t.Errorf("expected probe-size 1400, got %d", probeSize)
	}
}

func TestParseFlags_ProbeSizeInvalid(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--probe-size", "0", "--dry-run", "example.com"})

	err := cmd.Execute()

	if err == nil {
		t.Error("expected error for zero probe-size")
	}
	if !strings.Contains(err.Error(), "probe-size") {
		t.Errorf("error should mention probe-size, got: %v", err)
	}
}

func TestDisplayMTRHop_ColumnsAligned(t *testing.T) {
	// Hop with ASN and hop without ASN should have stats at the same column position
	withASN := new(bytes.Buffer)
	mhWith := &globalping.MTRHop{
		ResolvedAddress: "80.10.255.25",
		ASN:             []uint32{3215},
		Stats: globalping.MTRStats{
			Loss: 0.0, Total: 3, Rcv: 3, Min: 0.5, Avg: 0.7, Max: 1.1,
		},
	}
	displayMTRHop(withASN, 2, mhWith)

	withoutASN := new(bytes.Buffer)
	mhWithout := &globalping.MTRHop{
		ResolvedAddress: "192.168.1.1",
		ASN:             []uint32{},
		Stats: globalping.MTRStats{
			Loss: 0.0, Total: 3, Rcv: 3, Min: 0.5, Avg: 0.7, Max: 1.1,
		},
	}
	displayMTRHop(withoutASN, 1, mhWithout)

	// Find the position of "0.0%" (the Loss column) in each output
	outWith := withASN.String()
	outWithout := withoutASN.String()
	posWith := strings.Index(outWith, "0.0%")
	posWithout := strings.Index(outWithout, "0.0%")

	if posWith != posWithout {
		t.Errorf("columns misaligned: with ASN Loss%% at position %d, without ASN at %d\nwith:    %q\nwithout: %q",
			posWith, posWithout, outWith, outWithout)
	}
}

func TestRootCommand_NoLocalImpliesCompare(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	// --no-local with two --from locations should work (implies --compare)
	cmd.SetArgs([]string{"google.com", "--no-local", "--from", "Paris,London", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	compare, _ := cmd.Flags().GetBool("compare")
	noLocal, _ := cmd.Flags().GetBool("no-local")
	if !compare {
		t.Error("--no-local should imply --compare=true")
	}
	if !noLocal {
		t.Error("expected no-local to be true")
	}
}

func TestRootCommand_NoLocalRequiresTwoLocations(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	// --no-local with only one --from location should error
	cmd.SetArgs([]string{"google.com", "--no-local", "--from", "Paris", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error when --no-local has only 1 location")
	}
	if !strings.Contains(err.Error(), "2") {
		t.Errorf("error should mention requiring >= 2 locations, got: %v", err)
	}
}

func TestRootCommand_NoLocalRequiresFrom(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	// --no-local without --from should error
	cmd.SetArgs([]string{"google.com", "--no-local", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error when --no-local is used without --from")
	}
	if !strings.Contains(err.Error(), "--from") {
		t.Errorf("error should mention --from, got: %v", err)
	}
}

func TestRootCommand_NoLocalSkipsLocalPrivilegeCheck(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	// --no-local should NOT require root privileges since local trace is skipped
	cmd.SetArgs([]string{"google.com", "--no-local", "--from", "Paris,London", "--dry-run"})

	err := cmd.Execute()

	// Should succeed with --dry-run even without root
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRootCommand_AcceptsMultipleTargets(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "cloudflare.com", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error for multiple targets: %v", err)
	}
}

func TestRootCommand_RejectsMoreThanFiveTargets(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"a.com", "b.com", "c.com", "d.com", "e.com", "f.com", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error for 6 targets")
	}
	if !strings.Contains(err.Error(), "5") {
		t.Errorf("error should mention max 5, got: %v", err)
	}
}

func TestRootCommand_MultipleTargetsPopulatesConfig(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "cloudflare.com", "example.com", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRootCommand_SingleTargetStillWorks(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--dry-run"})

	err := cmd.Execute()

	if err != nil {
		t.Errorf("unexpected error for single target: %v", err)
	}
}

func TestSetupCmd_UpgradeRegisteredForDevBuild(t *testing.T) {
	// Simulate what main() does — upgrade must be available even for dev builds
	cmd := SetupCmd("dev")

	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"upgrade", "--help"})

	err := cmd.Execute()
	if err != nil {
		t.Fatalf("upgrade --help should succeed in dev build, got: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Upgrade gtrace") {
		t.Error("upgrade --help should show the upgrade description")
	}
}

func TestSetupCmd_UpgradeRegisteredForReleaseBuild(t *testing.T) {
	cmd := SetupCmd("1.2.3")

	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"upgrade", "--help"})

	err := cmd.Execute()
	if err != nil {
		t.Fatalf("upgrade --help should succeed in release build, got: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Upgrade gtrace") {
		t.Error("upgrade --help should show the upgrade description")
	}
}

func TestRootCommand_GraphFlagDefaultsFalse(t *testing.T) {
	cmd := NewRootCmd("dev")

	f := cmd.Flags().Lookup("graph")
	if f == nil {
		t.Fatal("expected --graph flag to be registered")
	}
	if f.DefValue != "false" {
		t.Errorf("expected --graph default false, got %s", f.DefValue)
	}
}

func TestRootCommand_GraphAcceptsSingleTarget(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--graph", "--dry-run"})

	if err := cmd.Execute(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRootCommand_GraphWithMonitorRejected(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--graph", "--monitor", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error when --graph and --monitor are combined")
	}
	if !strings.Contains(err.Error(), "--graph") {
		t.Errorf("error should mention --graph, got: %v", err)
	}
}

func TestRootCommand_GraphWithMultipleTargetsRejected(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "cloudflare.com", "--graph", "--dry-run"})

	err := cmd.Execute()

	if err == nil {
		t.Fatal("expected error when --graph is used with multiple targets")
	}
	if !strings.Contains(err.Error(), "--graph") {
		t.Errorf("error should mention --graph, got: %v", err)
	}
}

func TestRootCommand_ParsesMTUFlag(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--mtu", "--dry-run"})

	if err := cmd.Execute(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	mtu, _ := cmd.Flags().GetBool("mtu")
	if !mtu {
		t.Error("expected mtu to be true")
	}
}

func TestRootCommand_DiscoverMTUFlagIsDeprecatedAlias(t *testing.T) {
	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"google.com", "--discover-mtu", "--dry-run"})

	if err := cmd.Execute(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	f := cmd.Flags().Lookup("discover-mtu")
	if f == nil {
		t.Fatal("discover-mtu flag missing")
	}
	if f.Deprecated == "" {
		t.Error("expected discover-mtu to be marked deprecated")
	}
	if !f.Hidden {
		t.Error("expected discover-mtu to be hidden")
	}
	if f.Value.String() != "true" {
		t.Error("expected --discover-mtu to still set the value")
	}
}

func TestRootCommand_ValidatesTraceConfigInDryRun(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"max-hops 0", []string{"example.com", "--max-hops", "0", "--dry-run"}, "max hops"},
		{"max-hops 256", []string{"example.com", "--max-hops", "256", "--dry-run"}, "max hops"},
		{"udp port 0", []string{"example.com", "--protocol", "udp", "--port", "0", "--dry-run"}, "port"},
		{"tcp port 65536", []string{"example.com", "--protocol", "tcp", "--port", "65536", "--dry-run"}, "port"},
		{"tcp with mtu", []string{"example.com", "--protocol", "tcp", "--mtu", "--dry-run"}, "icmp or udp"},
		{"tcp with ecmp-flows", []string{"example.com", "--protocol", "tcp", "--ecmp-flows", "4", "--dry-run"}, "ECMP"},
		{"invalid timeout", []string{"example.com", "--timeout", "notaduration", "--dry-run"}, "timeout"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := NewRootCmd("dev")
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(tt.args)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for %v, got nil", tt.args)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestRootCommand_RejectsInvalidCyclesCombinations(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"negative cycles", []string{"example.com", "--cycles", "-1", "--dry-run"}, "--cycles"},
		{"cycles with simple", []string{"example.com", "--cycles", "3", "--simple", "--dry-run"}, "--simple"},
		{"cycles with monitor", []string{"example.com", "--cycles", "3", "--monitor", "--dry-run"}, "--monitor"},
		{"cycles with graph", []string{"example.com", "--cycles", "3", "--graph", "--dry-run"}, "--graph"},
		{"cycles with compare", []string{"example.com", "--cycles", "3", "--compare", "--from", "Paris", "--dry-run"}, "--compare"},
		{"cycles with from", []string{"example.com", "--cycles", "3", "--from", "Paris", "--dry-run"}, "--from"},
		{"cycles with output", []string{"example.com", "--cycles", "3", "-o", "out.json", "--dry-run"}, "-o"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := NewRootCmd("dev")
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(tt.args)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for %v, got nil", tt.args)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

type fakeEnricher struct {
	calls atomic.Int64
	fn    func(ctx context.Context, h *hop.Hop)
}

func (f *fakeEnricher) EnrichIP(ctx context.Context, ip net.IP) (*hop.Enrichment, error) {
	return &hop.Enrichment{}, nil
}

func (f *fakeEnricher) EnrichHop(ctx context.Context, h *hop.Hop) {
	f.calls.Add(1)
	if f.fn != nil {
		f.fn(ctx, h)
	}
}

func (f *fakeEnricher) EnrichTrace(ctx context.Context, tr *hop.TraceResult) {}

func TestProbeEnrichCache_ReattachesEnrichmentWithoutRelookup(t *testing.T) {
	want := hop.Enrichment{ASN: 64500, Hostname: "gw.example.net"}
	fe := &fakeEnricher{
		fn: func(ctx context.Context, h *hop.Hop) {
			if ctx.Err() == nil {
				h.Enrichment = want
			}
		},
	}

	cache := newProbeEnrichCache()
	ip := net.ParseIP("192.0.2.1")

	// Nil inputs return empty without calling enricher.
	if got := cache.get(context.Background(), nil, 1, ip, time.Millisecond); got != (hop.Enrichment{}) {
		t.Fatalf("expected empty enrichment for nil enricher, got %+v", got)
	}
	if got := cache.get(context.Background(), fe, 1, nil, time.Millisecond); got != (hop.Enrichment{}) {
		t.Fatalf("expected empty enrichment for nil ip, got %+v", got)
	}
	if fe.calls.Load() != 0 {
		t.Fatalf("expected 0 enricher calls for nil inputs, got %d", fe.calls.Load())
	}

	// Cancelled context lookup must not poison cache.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := cache.get(cancelledCtx, fe, 1, ip, time.Millisecond); got != (hop.Enrichment{}) {
		t.Fatalf("expected empty enrichment on cancelled ctx, got %+v", got)
	}
	if fe.calls.Load() != 1 {
		t.Fatalf("expected 1 call on cancelled ctx, got %d", fe.calls.Load())
	}

	// First live lookup populates cache; second lookup (e.g., after reset) reuses it.
	got1 := cache.get(context.Background(), fe, 1, ip, 5*time.Millisecond)
	if got1 != want {
		t.Fatalf("expected %+v on first lookup, got %+v", want, got1)
	}
	got2 := cache.get(context.Background(), fe, 1, ip, 6*time.Millisecond)
	if got2 != want {
		t.Fatalf("expected cached %+v on subsequent lookup after reset, got %+v", want, got2)
	}
	if got := fe.calls.Load(); got != 2 {
		t.Errorf("expected exactly 2 enricher calls (1 cancelled + 1 cached), got %d", got)
	}
}
