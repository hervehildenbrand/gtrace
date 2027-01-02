package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/hervehildenbrand/gtrace/internal/export"
	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"github.com/spf13/cobra"
)

func TestRootCommand_BareShowsHelpAndExitsZero(t *testing.T) {
	t.Setenv("GTRACE_NO_UPDATE_CHECK", "1")
	cmd := SetupCmd("1.2.3")
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("bare gtrace returned unexpected error: %v", err)
	}
	if errBuf.Len() != 0 {
		t.Errorf("bare gtrace wrote to stderr: %q", errBuf.String())
	}
	out := outBuf.String()
	if strings.Contains(out, "\x1b[") {
		t.Errorf("bare gtrace emitted ANSI escapes on buffer:\n%q", out)
	}
	for _, want := range []string{
		"gtrace", "v1.2.3", "Usage", "Commands",
		"Probing", "Live MTR & Display", "Examples",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("bare gtrace help missing %q:\n%s", want, out)
		}
	}
}

func TestRootCommand_FlagsWithoutTargetRequiresTarget(t *testing.T) {
	cases := [][]string{
		{"--simple"},
		{"-4"},
		{"--dry-run"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			cmd := NewRootCmd("dev")
			var outBuf, errBuf bytes.Buffer
			cmd.SetOut(&outBuf)
			cmd.SetErr(&errBuf)
			cmd.SetArgs(args)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for %v with no target", args)
			}
			if !strings.Contains(err.Error(), "requires a target argument") {
				t.Errorf("error = %q, want substring %q", err.Error(), "requires a target argument")
			}
		})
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
	sentinelPath := filepath.Join(t.TempDir(), "out.json")
	const sentinelContent = "keep-me-unchanged"
	if err := os.WriteFile(sentinelPath, []byte(sentinelContent), 0o600); err != nil {
		t.Fatalf("failed to write sentinel file: %v", err)
	}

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
		{"cycles with output", []string{"example.com", "--cycles", "3", "-o", sentinelPath, "--dry-run"}, "-o"},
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

	got, err := os.ReadFile(sentinelPath)
	if err != nil {
		t.Fatalf("failed to read sentinel file: %v", err)
	}
	if string(got) != sentinelContent {
		t.Errorf("sentinel file content = %q, want %q", string(got), sentinelContent)
	}
}

func TestRootTCPDefaultPort(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantPort int
	}{
		{"tcp default is 80", []string{"example.com", "--protocol", "tcp", "--dry-run"}, 80},
		{"tcp explicit 443", []string{"example.com", "--protocol", "tcp", "--port", "443", "--dry-run"}, 443},
		{"udp default is 33434", []string{"example.com", "--protocol", "udp", "--dry-run"}, 33434},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := NewRootCmd("dev")
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(tt.args)

			if err := cmd.Execute(); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			got, err := cmd.Flags().GetInt("port")
			if err != nil {
				t.Fatalf("GetInt(port) failed: %v", err)
			}
			if got != tt.wantPort {
				t.Errorf("port = %d, want %d", got, tt.wantPort)
			}
		})
	}
}

func TestRootRejectsInvalidRemoteCombos(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"monitor with from", []string{"example.com", "--monitor", "--from", "Paris", "--dry-run"}, "--monitor"},
		{"monitor with compare", []string{"example.com", "--monitor", "--compare", "--from", "Paris", "--dry-run"}, "--monitor"},
		{"monitor with no-local", []string{"example.com", "--monitor", "--no-local", "--from", "Paris;London", "--dry-run"}, "--monitor"},
		{"multi-target with from", []string{"a.com", "b.com", "--from", "Paris", "--dry-run"}, "--from"},
		{"multi-target with simple", []string{"a.com", "b.com", "--simple", "--dry-run"}, "--simple"},
		{"multi-target with monitor", []string{"a.com", "b.com", "--monitor", "--dry-run"}, "--monitor"},
		{"multi-target with output", []string{"a.com", "b.com", "-o", "out.json", "--dry-run"}, "-o"},
		{"explicit max-hops with from", []string{"example.com", "--from", "Paris", "--max-hops", "15", "--dry-run"}, "--max-hops"},
		{"explicit packets with simple from", []string{"example.com", "--from", "Paris", "--simple", "--packets", "5", "--dry-run"}, "packets"},
		{"mixed magic and structured without semicolon", []string{"example.com", "--from", "Paris,city:Tokyo", "--dry-run"}, ";"},
		{"ipv6 literal mismatch", []string{"8.8.8.8", "--from", "Paris", "-6", "--dry-run"}, "IPv4"},
		{"delimiter-only from", []string{"example.com", "--from", " ; ", "--dry-run"}, "empty"},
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
				t.Errorf("error = %q, want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestRemoteModes_SendPort(t *testing.T) {
	modes := []struct {
		name string
		args []string
		want int
		key  string
	}{
		{"simple explicit port", []string{"example.com", "--from", "Paris", "--simple", "--protocol", "tcp", "--port", "443"}, 443, "port"},
		{"mtr explicit port", []string{"example.com", "--from", "Paris", "--protocol", "tcp", "--port", "443"}, 443, "port"},
		{"graph explicit port", []string{"example.com", "--from", "Paris", "--graph", "--protocol", "tcp", "--port", "443"}, 443, "port"},
		{"compare explicit port", []string{"example.com", "--from", "Paris;London", "--no-local", "--compare", "--protocol", "tcp", "--port", "443"}, 443, "port"},
		{"mtr omits default port", []string{"example.com", "--from", "Paris", "--protocol", "tcp"}, 0, "port"},
		{"mtr omits default packets", []string{"example.com", "--from", "Paris"}, 0, "packets"},
		{"mtr explicit packets", []string{"example.com", "--from", "Paris", "--packets", "5"}, 5, "packets"},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			var captured globalping.MeasurementRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == "POST" {
					_ = json.NewDecoder(r.Body).Decode(&captured)
					_ = json.NewEncoder(w).Encode(globalping.MeasurementResponse{ID: "m1", ProbesCount: 1})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":     "m1",
					"status": "finished",
					"results": []map[string]any{
						{
							"probe": map[string]any{"city": "Paris", "country": "FR"},
							"result": map[string]any{
								"status":          "finished",
								"resolvedAddress": "203.0.113.10",
								"hops": []map[string]any{
									{"resolvedAddress": "203.0.113.10", "stats": map[string]any{"total": 1, "rcv": 1, "avg": 5}},
								},
							},
						},
					},
				})
			}))
			defer srv.Close()

			orig := newGlobalPingClient
			newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
				c := globalping.NewClient(apiKey)
				c.SetBaseURL(srv.URL)
				return c
			}
			defer func() { newGlobalPingClient = orig }()

			cmd := NewRootCmd("dev")
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			got := captured.Options.Port
			if tc.key == "packets" {
				got = captured.Options.Packets
			}
			if got != tc.want {
				t.Errorf("%s = %d, want %d (opts=%+v)", tc.key, got, tc.want, captured.Options)
			}
		})
	}
}

func TestRemoteTrace_NoResults(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"simple", []string{"example.com", "--from", "Paris", "--simple"}},
		{"mtr", []string{"example.com", "--from", "Paris"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sentinelPath := filepath.Join(t.TempDir(), "existing.json")
			if err := os.WriteFile(sentinelPath, []byte("keep-me"), 0o600); err != nil {
				t.Fatal(err)
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == "POST" {
					_ = json.NewEncoder(w).Encode(globalping.MeasurementResponse{ID: "m1", ProbesCount: 1})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "m1", "status": "finished", "results": []any{}})
			}))
			defer srv.Close()

			orig := newGlobalPingClient
			newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
				c := globalping.NewClient(apiKey)
				c.SetBaseURL(srv.URL)
				return c
			}
			defer func() { newGlobalPingClient = orig }()

			cmd := NewRootCmd("dev")
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(append(tc.args, "-o", sentinelPath))

			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "no probe results") {
				t.Fatalf("err = %v, want 'no probe results'", err)
			}
			data, _ := os.ReadFile(sentinelPath)
			if string(data) != "keep-me" {
				t.Errorf("existing -o file modified: got %q, want %q", string(data), "keep-me")
			}
		})
	}
}

func TestProbesCmd_APIKey(t *testing.T) {
	var receivedAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]globalping.Probe{})
	}))
	defer srv.Close()

	orig := newGlobalPingClient
	newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
		c := globalping.NewClient(apiKey)
		c.SetBaseURL(srv.URL)
		return c
	}
	defer func() { newGlobalPingClient = orig }()

	cmd := NewProbesCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--api-key", "test"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if receivedAuth != "Bearer test" {
		t.Errorf("Authorization = %q, want %q", receivedAuth, "Bearer test")
	}
}

func TestDNSHelpAndMCP_NoBlacklistedResolver(t *testing.T) {
	cmd := NewDNSCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("dns --help failed: %v", err)
	}
	help := buf.String()
	if strings.Contains(help, "1.1.1.1") {
		t.Errorf("gtrace dns --help still cites blacklisted 1.1.1.1:\n%s", help)
	}
	if !strings.Contains(help, "8.8.8.8") {
		t.Errorf("gtrace dns --help should cite 8.8.8.8:\n%s", help)
	}
}

func TestFailedProbe_ShownAsFailed_CLI(t *testing.T) {
	t.Run("ping", func(t *testing.T) {
		cmd := NewPingCmd()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		displayPingResult(cmd, &globalping.PingProbeResult{
			Probe: globalping.ProbeInfo{City: "Paris", Country: "FR"},
			Result: globalping.PingResult{
				Status:    "failed",
				RawOutput: "Network unreachable",
			},
		}, "example.com")
		out := buf.String()
		if !strings.Contains(out, "Status: failed") || !strings.Contains(out, "Network unreachable") {
			t.Errorf("ping output = %q, want Status: failed and reason", out)
		}
		if strings.Contains(out, "0.0% loss") {
			t.Errorf("failed ping must not display 0.0%% loss: %q", out)
		}
	})

	t.Run("dns", func(t *testing.T) {
		cmd := NewDNSCmd()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		displayDNSResult(cmd, &globalping.DNSProbeResult{
			Probe: globalping.ProbeInfo{City: "Paris", Country: "FR"},
			Result: globalping.DNSResult{
				Status:    "failed",
				RawOutput: "Resolver refused query",
			},
		}, false)
		out := buf.String()
		if !strings.Contains(out, "Status: failed") || !strings.Contains(out, "Resolver refused query") {
			t.Errorf("dns output = %q, want Status: failed and reason", out)
		}
		if strings.Contains(out, "NOERROR") {
			t.Errorf("failed dns must not display NOERROR: %q", out)
		}
	})
}

func TestPingAndDNS_RejectInvalidPort(t *testing.T) {
	tests := []struct {
		name string
		cmd  func() *cobra.Command
		args []string
	}{
		{"ping port 0", NewPingCmd, []string{"example.com", "--from", "Paris", "--protocol", "tcp", "--port", "0"}},
		{"ping port 65536", NewPingCmd, []string{"example.com", "--from", "Paris", "--protocol", "tcp", "--port", "65536"}},
		{"dns port 0", NewDNSCmd, []string{"example.com", "--from", "Paris", "--port", "0"}},
		{"dns port 65536", NewDNSCmd, []string{"example.com", "--from", "Paris", "--port", "65536"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer srv.Close()

			orig := newGlobalPingClient
			newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
				t.Errorf("unexpected API client call for invalid port in %v", tc.args)
				c := globalping.NewClient(apiKey)
				c.SetBaseURL(srv.URL)
				return c
			}
			defer func() { newGlobalPingClient = orig }()

			cmd := tc.cmd()
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(tc.args)

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for %v, got nil", tc.args)
			}
			if !strings.Contains(err.Error(), "port must be between 1 and 65535") {
				t.Errorf("error = %q, want %q", err.Error(), "port must be between 1 and 65535")
			}
		})
	}
}

func TestRootCommand_PortHelpMentionsDefaults(t *testing.T) {
	cmd := NewRootCmd("dev")
	f := cmd.Flags().Lookup("port")
	if f == nil {
		t.Fatal("missing --port flag")
	}
	want := "Port for TCP/UDP (80 for TCP, 33434 for UDP)"
	if f.Usage != want {
		t.Errorf("--port usage = %q, want %q", f.Usage, want)
	}
}

func TestRootCommand_RejectsInvalidFormatUpfront(t *testing.T) {
	sentinel := filepath.Join(t.TempDir(), "out.dat")
	const wantContent = "keep-me-unchanged"
	if err := os.WriteFile(sentinel, []byte(wantContent), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--format", "xml", "-o", sentinel, "--dry-run", "8.8.8.8"})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for invalid --format xml, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported format") {
		t.Errorf("error = %v, want substring %q", err, "unsupported format")
	}

	got, err := os.ReadFile(sentinel)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(got) != wantContent {
		t.Errorf("sentinel file content = %q, want %q", string(got), wantContent)
	}

	for _, valid := range []string{"json", "csv", "text", "txt"} {
		t.Run("accepts "+valid, func(t *testing.T) {
			c := NewRootCmd("dev")
			b := new(bytes.Buffer)
			c.SetOut(b)
			c.SetErr(b)
			c.SetArgs([]string{"--format", valid, "-o", sentinel, "--dry-run", "8.8.8.8"})
			if err := c.Execute(); err != nil {
				t.Errorf("unexpected error for valid --format %s: %v", valid, err)
			}
		})
	}
}

func TestCompareMode_WritesOutput(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			_ = json.NewEncoder(w).Encode(globalping.MeasurementResponse{ID: "m1", ProbesCount: 2})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "m1",
			"status": "finished",
			"results": []map[string]any{
				{
					"probe": map[string]any{"city": "Paris", "country": "FR"},
					"result": map[string]any{
						"status":          "finished",
						"resolvedAddress": "203.0.113.10",
						"hops": []map[string]any{
							{"resolvedAddress": "198.51.100.1", "stats": map[string]any{"total": 1, "rcv": 1, "avg": 5}},
						},
					},
				},
				{
					"probe": map[string]any{"city": "London", "country": "GB"},
					"result": map[string]any{
						"status":          "finished",
						"resolvedAddress": "203.0.113.10",
						"hops": []map[string]any{
							{"resolvedAddress": "198.51.100.2", "stats": map[string]any{"total": 1, "rcv": 1, "avg": 8}},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	origClient := newGlobalPingClient
	newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
		c := globalping.NewClient(apiKey)
		c.SetBaseURL(srv.URL)
		return c
	}
	defer func() { newGlobalPingClient = origClient }()

	origLocal := runLocalCompareTrace
	runLocalCompareTrace = func(ctx context.Context, cfg *Config) (*hop.TraceResult, error) {
		tr := hop.NewTraceResult(cfg.Target, "203.0.113.10")
		tr.Protocol = cfg.Protocol
		h := hop.NewHop(1)
		h.AddProbe(net.ParseIP("192.0.2.1"), 2*time.Millisecond)
		tr.AddHop(h)
		return tr, nil
	}
	defer func() { runLocalCompareTrace = origLocal }()

	t.Run("local and remote", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "compare.json")
		cmd := NewRootCmd("dev")
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cfg := &Config{
			Target:   "example.com",
			From:     "Paris;London",
			Protocol: "tcp",
			Compare:  true,
			Output:   outPath,
			Format:   "json",
			NoColor:  true,
		}
		if err := runCompareMode(context.Background(), cmd, cfg); err != nil {
			t.Fatalf("runCompareMode failed: %v", err)
		}
		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		var out struct {
			Traces []export.ExportedTrace `json:"traces"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if len(out.Traces) != 3 {
			t.Fatalf("got %d traces, want 3 (Local + Paris + London): %s", len(out.Traces), string(data))
		}
		if out.Traces[0].Source != "Local" || out.Traces[1].Source != "Paris, FR" || out.Traces[2].Source != "London, GB" {
			t.Errorf("sources = [%q, %q, %q], want [Local, Paris, FR, London, GB]",
				out.Traces[0].Source, out.Traces[1].Source, out.Traces[2].Source)
		}
		for i, tr := range out.Traces {
			if tr.Target != "example.com" || tr.Protocol != "tcp" {
				t.Errorf("trace %d target/protocol = %q/%q, want example.com/tcp", i, tr.Target, tr.Protocol)
			}
		}
	})

	t.Run("no-local via CLI", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "nolocal.json")
		cmd := NewRootCmd("dev")
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"example.com", "--no-local", "--from", "Paris;London", "--protocol", "udp", "-o", outPath})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		var out struct {
			Traces []export.ExportedTrace `json:"traces"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if len(out.Traces) != 2 {
			t.Fatalf("got %d traces, want 2: %s", len(out.Traces), string(data))
		}
		for i, tr := range out.Traces {
			if tr.Target != "example.com" || tr.Protocol != "udp" {
				t.Errorf("trace %d target/protocol = %q/%q, want example.com/udp", i, tr.Target, tr.Protocol)
			}
		}
	})
}

func TestRemoteModes_ExportAllTraces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			_ = json.NewEncoder(w).Encode(globalping.MeasurementResponse{ID: "m1", ProbesCount: 2})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "m1",
			"status": "finished",
			"results": []map[string]any{
				{
					"probe": map[string]any{"city": "Paris", "country": "FR"},
					"result": map[string]any{
						"status":          "finished",
						"resolvedAddress": "203.0.113.10",
						"hops": []map[string]any{
							{"resolvedAddress": "198.51.100.1", "stats": map[string]any{"total": 1, "rcv": 1, "avg": 5}},
						},
					},
				},
				{
					"probe": map[string]any{"city": "Tokyo", "country": "JP"},
					"result": map[string]any{
						"status":          "finished",
						"resolvedAddress": "203.0.113.10",
						"hops": []map[string]any{
							{"resolvedAddress": "198.51.100.2", "stats": map[string]any{"total": 1, "rcv": 1, "avg": 12}},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	origClient := newGlobalPingClient
	newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
		c := globalping.NewClient(apiKey)
		c.SetBaseURL(srv.URL)
		return c
	}
	defer func() { newGlobalPingClient = origClient }()

	modes := []struct {
		name      string
		args      []string
		wantProto string
	}{
		{"globalping simple", []string{"example.com", "--from", "Paris;Tokyo", "--simple", "--protocol", "udp"}, "udp"},
		{"globalping mtr", []string{"example.com", "--from", "Paris;Tokyo", "--protocol", "tcp"}, "tcp"},
		{"globalping graph", []string{"example.com", "--from", "Paris;Tokyo", "--graph", "--protocol", "icmp"}, "icmp"},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "out.json")
			cmd := NewRootCmd("dev")
			buf := new(bytes.Buffer)
			cmd.SetOut(buf)
			cmd.SetErr(buf)
			cmd.SetArgs(append(tc.args, "-o", outPath))
			if err := cmd.Execute(); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			data, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatalf("ReadFile failed: %v", err)
			}
			var out struct {
				Traces []export.ExportedTrace `json:"traces"`
			}
			if err := json.Unmarshal(data, &out); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}
			if len(out.Traces) != 2 {
				t.Fatalf("got %d traces, want 2: %s", len(out.Traces), string(data))
			}
			if out.Traces[0].Source != "Paris, FR" || out.Traces[1].Source != "Tokyo, JP" {
				t.Errorf("sources = [%q, %q], want [Paris, FR, Tokyo, JP]", out.Traces[0].Source, out.Traces[1].Source)
			}
			for i, tr := range out.Traces {
				if tr.Target != "example.com" || tr.Protocol != tc.wantProto {
					t.Errorf("trace %d target/protocol = %q/%q, want example.com/%s", i, tr.Target, tr.Protocol, tc.wantProto)
				}
			}
		})
	}
}

func TestMonitorInterval(t *testing.T) {
	t.Run("explicit interval 5s", func(t *testing.T) {
		cmd := NewRootCmd("dev")
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"example.com", "--monitor", "--interval", "5s", "--dry-run"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		interval, _ := cmd.Flags().GetString("interval")
		monCfg, err := buildMonitorConfig(cmd, &Config{Interval: interval})
		if err != nil {
			t.Fatalf("buildMonitorConfig failed: %v", err)
		}
		if monCfg.Interval != 5*time.Second {
			t.Errorf("monCfg.Interval = %v, want 5s", monCfg.Interval)
		}
	})

	t.Run("omitted interval defaults to 10s", func(t *testing.T) {
		cmd := NewRootCmd("dev")
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"example.com", "--monitor", "--dry-run"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		interval, _ := cmd.Flags().GetString("interval")
		monCfg, err := buildMonitorConfig(cmd, &Config{Interval: interval})
		if err != nil {
			t.Fatalf("buildMonitorConfig failed: %v", err)
		}
		if monCfg.Interval != 10*time.Second {
			t.Errorf("monCfg.Interval = %v, want 10s", monCfg.Interval)
		}
	})

	t.Run("zero interval rejected", func(t *testing.T) {
		cmd := NewRootCmd("dev")
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"example.com", "--monitor", "--interval", "0s", "--dry-run"})
		err := cmd.Execute()
		if err == nil {
			t.Fatal("expected error for --interval 0s, got nil")
		}
		if !strings.Contains(err.Error(), "interval") {
			t.Errorf("error = %q, want substring %q", err.Error(), "interval")
		}
	})

	t.Run("negative interval rejected", func(t *testing.T) {
		cmd := NewRootCmd("dev")
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"example.com", "--monitor", "--interval", "-1s", "--dry-run"})
		err := cmd.Execute()
		if err == nil {
			t.Fatal("expected error for --interval -1s, got nil")
		}
		if !strings.Contains(err.Error(), "interval") {
			t.Errorf("error = %q, want substring %q", err.Error(), "interval")
		}
	})
}

func TestDeprecatedFlags(t *testing.T) {
	tests := []struct {
		name string
		flag string
		args []string
	}{
		{"view", "view", []string{"example.com", "--view", "side", "--dry-run"}},
		{"verbose", "verbose", []string{"example.com", "--verbose", "--dry-run"}},
		{"download-db", "download-db", []string{"--download-db"}},
		{"db-status", "db-status", []string{"--db-status"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := NewRootCmd("dev")
			outBuf := new(bytes.Buffer)
			errBuf := new(bytes.Buffer)
			cmd.SetOut(outBuf)
			cmd.SetErr(errBuf)
			cmd.SetArgs(tc.args)

			if err := cmd.Execute(); err != nil {
				t.Fatalf("deprecated flag %q should remain runnable, got error: %v", tc.flag, err)
			}

			f := cmd.Flags().Lookup(tc.flag)
			if f == nil {
				t.Fatalf("flag %q missing", tc.flag)
			}
			if f.Deprecated == "" {
				t.Errorf("expected flag %q to be marked deprecated", tc.flag)
			}

			combined := outBuf.String() + errBuf.String()
			if !strings.Contains(combined, "has been deprecated") {
				t.Errorf("expected deprecation warning for --%s in output, got stdout=%q stderr=%q",
					tc.flag, outBuf.String(), errBuf.String())
			}
		})
	}
}

func TestRootCommand_OfflineEnricherUsesLocalIX(t *testing.T) {
	e := newEnricher(true)
	if e == nil {
		t.Fatal("newEnricher(true) returned nil, want offline enricher with local IX lookup")
	}
	got, err := e.EnrichIP(context.Background(), net.ParseIP("80.81.192.1"))
	if err != nil {
		t.Fatalf("EnrichIP failed: %v", err)
	}
	if got.IX != "DE-CIX" {
		t.Errorf("IX = %q, want %q", got.IX, "DE-CIX")
	}
}

func TestRootCommand_NoColorDisablesColors(t *testing.T) {
	orig := display.ColorsEnabled()
	t.Cleanup(func() { display.SetColorsEnabled(orig) })
	display.SetColorsEnabled(true)

	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"example.com", "--no-color", "--dry-run"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if display.ColorsEnabled() {
		t.Errorf("display.ColorsEnabled() = true, want false after --no-color")
	}
}

func TestSubcommands_HaveNoColorFlag(t *testing.T) {
	cmds := []struct {
		name string
		cmd  *cobra.Command
	}{
		{"info", NewInfoCmd()},
		{"ping", NewPingCmd()},
		{"dns", NewDNSCmd()},
		{"probes", NewProbesCmd()},
		{"mtu", NewMTUCmd()},
	}
	for _, tc := range cmds {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.cmd.Flags().Lookup("no-color")
			if f == nil {
				t.Fatalf("%s subcommand missing --no-color flag", tc.name)
			}
			if f.DefValue != "false" {
				t.Errorf("%s --no-color default = %q, want false", tc.name, f.DefValue)
			}
		})
	}
}

func TestRunGlobalPingMTR_UsesUnifiedGtraceHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "mtr-1", "probesCount": 1})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "mtr-1",
			"type":   "mtr",
			"status": "finished",
			"results": []map[string]any{
				{
					"probe": map[string]any{
						"city":    "Paris",
						"country": "FR",
						"network": "OVH SAS",
						"asn":     16276,
					},
					"result": map[string]any{
						"status":          "finished",
						"resolvedAddress": "8.8.8.8",
						"hops": []map[string]any{
							{
								"resolvedAddress":  "51.89.217.252",
								"resolvedHostname": "vl20.rbx-g1.ovh.net",
								"asn":              []uint32{16276},
								"stats":            map[string]any{"total": 3, "rcv": 3, "loss": 0, "min": 0.5, "avg": 0.6, "max": 0.8},
							},
							{
								"resolvedAddress":  "8.8.8.8",
								"resolvedHostname": "dns.google",
								"asn":              []uint32{15169},
								"stats":            map[string]any{"total": 3, "rcv": 3, "loss": 0, "min": 4.8, "avg": 5.1, "max": 5.4},
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	origClient := newGlobalPingClient
	newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
		c := globalping.NewClient(apiKey)
		c.SetBaseURL(srv.URL)
		return c
	}
	defer func() { newGlobalPingClient = origClient }()

	cmd := NewRootCmd("dev")
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cfg := &Config{
		Target:   "dns.google",
		From:     "Paris",
		Protocol: "icmp",
		NoColor:  true,
	}

	results, err := runGlobalPingMTR(context.Background(), cmd, cfg)
	if err != nil {
		t.Fatalf("runGlobalPingMTR failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	out := buf.String()
	if strings.Contains(out, "=== MTR from") {
		t.Errorf("remote MTR CLI still contains legacy '=== MTR from':\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("remote MTR CLI with --no-color emitted ANSI:\n%q", out)
	}
	for _, want := range []string{"gtrace", "dns.google", "8.8.8.8", "GlobalPing MTR", "Paris", "AS16276", "AS15169", "✓ 2 hops"} {
		if !strings.Contains(out, want) {
			t.Errorf("remote MTR CLI missing %q:\n%s", want, out)
		}
	}
}

func TestDisplayDNSResult_PreservesLongOwnerName(t *testing.T) {
	cmd := NewDNSCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)

	longOwner := "selector1._domainkey.example.com"
	displayDNSResult(cmd, &globalping.DNSProbeResult{
		Probe: globalping.ProbeInfo{City: "Paris", Country: "FR"},
		Result: globalping.DNSResult{
			Status:         "finished",
			StatusCode:     0,
			StatusCodeName: "NOERROR",
			Answers: []globalping.DNSAnswer{
				{Name: longOwner, TTL: 300, Class: "IN", Type: "TXT", Value: "v=DKIM1; k=rsa"},
			},
		},
	}, false)

	out := buf.String()
	if !strings.Contains(out, longOwner) {
		t.Errorf("long DNS owner name %q was truncated:\n%s", longOwner, out)
	}
}

func TestProbesCmd_80ColRule_DoesNotExceedWidth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]globalping.Probe{
			{
				Location: globalping.ProbeLocation{
					City:    "Paris",
					Country: "FR",
					ASN:     16276,
					Network: "OVH SAS",
				},
				Tags: []string{"datacenter-network"},
			},
		})
	}))
	defer srv.Close()

	orig := newGlobalPingClient
	newGlobalPingClient = func(w io.Writer, apiKey string) *globalping.Client {
		c := globalping.NewClient(apiKey)
		c.SetBaseURL(srv.URL)
		return c
	}
	defer func() { newGlobalPingClient = orig }()

	cmd := NewProbesCmd()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"--no-color"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("probes failed: %v", err)
	}

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected header + rule lines, got %q", buf.String())
	}
	if w := display.DisplayWidth(lines[1]); w > 80 {
		t.Errorf("probes header rule DisplayWidth = %d, want <= 80: %q", w, lines[1])
	}
}
