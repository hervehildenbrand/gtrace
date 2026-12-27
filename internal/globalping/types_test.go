package globalping

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMeasurementRequest_ValidateTarget(t *testing.T) {
	req := &MeasurementRequest{
		Type:   "traceroute",
		Target: "google.com",
		Locations: []Location{
			{Magic: "London"},
		},
	}

	if err := req.Validate(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestMeasurementRequest_ValidateRejectsEmptyTarget(t *testing.T) {
	req := &MeasurementRequest{
		Type:   "traceroute",
		Target: "",
		Locations: []Location{
			{Magic: "London"},
		},
	}

	if err := req.Validate(); err == nil {
		t.Error("expected error for empty target")
	}
}

func TestMeasurementRequest_ValidateRejectsNoLocations(t *testing.T) {
	req := &MeasurementRequest{
		Type:      "traceroute",
		Target:    "google.com",
		Locations: []Location{},
	}

	if err := req.Validate(); err == nil {
		t.Error("expected error for empty locations")
	}
}

func TestLocation_ParseMagic_City(t *testing.T) {
	loc, err := ParseLocationString("London")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if loc.Magic != "London" {
		t.Errorf("expected magic 'London', got %q", loc.Magic)
	}
}

func TestLocation_ParseMagic_Country(t *testing.T) {
	loc, err := ParseLocationString("DE")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if loc.Magic != "DE" {
		t.Errorf("expected magic 'DE', got %q", loc.Magic)
	}
}

func TestLocation_ParseMagic_ASN(t *testing.T) {
	loc, err := ParseLocationString("AS13335")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if loc.Magic != "AS13335" {
		t.Errorf("expected magic 'AS13335', got %q", loc.Magic)
	}
}

func TestLocation_ParseMagic_CloudRegion(t *testing.T) {
	loc, err := ParseLocationString("AWS+us-east-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if loc.Magic != "AWS+us-east-1" {
		t.Errorf("expected magic 'AWS+us-east-1', got %q", loc.Magic)
	}
}

func TestParseLocationStrings_ParsesMultiple(t *testing.T) {
	locs, err := ParseLocationStrings("London,Tokyo,NYC")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(locs) != 3 {
		t.Fatalf("expected 3 locations, got %d", len(locs))
	}
	if locs[0].Magic != "London" {
		t.Errorf("expected first location 'London', got %q", locs[0].Magic)
	}
	if locs[1].Magic != "Tokyo" {
		t.Errorf("expected second location 'Tokyo', got %q", locs[1].Magic)
	}
	if locs[2].Magic != "NYC" {
		t.Errorf("expected third location 'NYC', got %q", locs[2].Magic)
	}
}

func TestMeasurementStatus_IsComplete(t *testing.T) {
	tests := []struct {
		status   string
		expected bool
	}{
		{"finished", true},
		{"in-progress", false},
		{"failed", true},
	}

	for _, tt := range tests {
		t.Run(tt.status, func(t *testing.T) {
			ms := MeasurementStatus(tt.status)
			if ms.IsComplete() != tt.expected {
				t.Errorf("IsComplete() = %v, want %v", ms.IsComplete(), tt.expected)
			}
		})
	}
}

func TestTracerouteHop_ToHop_ConvertsCorrectly(t *testing.T) {
	th := &TracerouteHop{
		Resolvers: []HopResolver{
			{
				Address:  "192.168.1.1",
				Hostname: "router.local",
				ASN:      12345,
				Timings: []HopTiming{
					{RTT: 5.5},
					{RTT: 6.0},
				},
			},
		},
	}

	h := th.ToHop(1)

	if h.TTL != 1 {
		t.Errorf("expected TTL 1, got %d", h.TTL)
	}
	if len(h.Probes) != 2 {
		t.Fatalf("expected 2 probes, got %d", len(h.Probes))
	}
	if h.Enrichment.ASN != 12345 {
		t.Errorf("expected ASN 12345, got %d", h.Enrichment.ASN)
	}
}

func TestMTRHop_ToHop_ConvertsCorrectly(t *testing.T) {
	mh := &MTRHop{
		Resolvers: []MTRHopResolver{
			{
				Address:  "192.168.1.1",
				Hostname: "router.local",
				ASN:      12345,
				Network:  "Example Network",
				Stats: MTRStats{
					Total:  10,
					Loss:   10.0,
					Rcv:    9,
					Drop:   1,
					Min:    1.5,
					Avg:    2.5,
					Max:    5.0,
					StDev:  0.8,
				},
			},
		},
	}

	h := mh.ToHop(3)

	if h.TTL != 3 {
		t.Errorf("expected TTL 3, got %d", h.TTL)
	}
	if h.Enrichment.ASN != 12345 {
		t.Errorf("expected ASN 12345, got %d", h.Enrichment.ASN)
	}
	if h.Enrichment.ASOrg != "Example Network" {
		t.Errorf("expected ASOrg 'Example Network', got %q", h.Enrichment.ASOrg)
	}
}

func TestMTRHop_ToHop_HandlesTimeout(t *testing.T) {
	mh := &MTRHop{
		Resolvers: []MTRHopResolver{}, // No resolvers = timeout
	}

	h := mh.ToHop(2)

	if h.TTL != 2 {
		t.Errorf("expected TTL 2, got %d", h.TTL)
	}
	if len(h.Probes) != 1 {
		t.Fatalf("expected 1 probe (timeout), got %d", len(h.Probes))
	}
	if !h.Probes[0].Timeout {
		t.Error("expected timeout probe")
	}
}

func TestMTRProbeResult_ToTraceResult_ConvertsCorrectly(t *testing.T) {
	pr := &MTRProbeResult{
		Probe: ProbeInfo{
			City:    "London",
			Country: "GB",
			Network: "Test ISP",
		},
		Result: MTRResult{
			Status:          "finished",
			ResolvedAddress: "8.8.8.8",
			Hops: []MTRHop{
				{
					Resolvers: []MTRHopResolver{
						{
							Address: "192.168.1.1",
							Stats:   MTRStats{Avg: 1.0, Total: 10, Rcv: 10},
						},
					},
				},
				{
					Resolvers: []MTRHopResolver{
						{
							Address: "8.8.8.8",
							Stats:   MTRStats{Avg: 5.0, Total: 10, Rcv: 10},
						},
					},
				},
			},
		},
	}

	result := pr.ToTraceResult("google.com")

	if result.Target != "google.com" {
		t.Errorf("expected target 'google.com', got %q", result.Target)
	}
	if result.TargetIP != "8.8.8.8" {
		t.Errorf("expected targetIP '8.8.8.8', got %q", result.TargetIP)
	}
	if len(result.Hops) != 2 {
		t.Fatalf("expected 2 hops, got %d", len(result.Hops))
	}
	if !result.ReachedTarget {
		t.Error("expected ReachedTarget to be true")
	}
}

func TestMTRStats_LossPercent(t *testing.T) {
	stats := MTRStats{
		Total: 10,
		Rcv:   9,
		Drop:  1,
		Loss:  10.0,
	}

	// Loss is already provided as percentage by GlobalPing API
	if stats.Loss != 10.0 {
		t.Errorf("expected Loss 10.0%%, got %.1f%%", stats.Loss)
	}
}

func TestMeasurementRequest_ValidateRejectsTooManyLocations(t *testing.T) {
	locations := make([]Location, 6)
	for i := range locations {
		locations[i] = Location{Magic: "city" + string(rune('A'+i))}
	}

	req := &MeasurementRequest{
		Type:      "traceroute",
		Target:    "google.com",
		Locations: locations,
	}

	err := req.Validate()
	if err == nil {
		t.Fatal("expected error for 6 locations")
	}
	if !strings.Contains(err.Error(), "maximum") {
		t.Errorf("error should mention 'maximum', got: %v", err)
	}
}

func TestMeasurementRequest_ValidateAcceptsMaxLocations(t *testing.T) {
	locations := make([]Location, 5)
	for i := range locations {
		locations[i] = Location{Magic: "city" + string(rune('A'+i))}
	}

	req := &MeasurementRequest{
		Type:      "traceroute",
		Target:    "google.com",
		Locations: locations,
	}

	if err := req.Validate(); err != nil {
		t.Errorf("unexpected error for 5 locations: %v", err)
	}
}

// Structured location parsing tests

func TestParseLocationString_StructuredCountry(t *testing.T) {
	loc, err := ParseLocationString("country:DE")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.Country != "DE" {
		t.Errorf("expected Country 'DE', got %q", loc.Country)
	}
	if loc.Magic != "" {
		t.Errorf("expected empty Magic, got %q", loc.Magic)
	}
}

func TestParseLocationString_StructuredCity(t *testing.T) {
	loc, err := ParseLocationString("city:Tokyo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.City != "Tokyo" {
		t.Errorf("expected City 'Tokyo', got %q", loc.City)
	}
}

func TestParseLocationString_StructuredASN(t *testing.T) {
	loc, err := ParseLocationString("asn:2497")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.ASN != 2497 {
		t.Errorf("expected ASN 2497, got %d", loc.ASN)
	}
}

func TestParseLocationString_StructuredNetwork(t *testing.T) {
	loc, err := ParseLocationString("network:OVH")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.Network != "OVH" {
		t.Errorf("expected Network 'OVH', got %q", loc.Network)
	}
}

func TestParseLocationString_StructuredMultipleFields(t *testing.T) {
	loc, err := ParseLocationString("city:Tokyo,asn:2497")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.City != "Tokyo" {
		t.Errorf("expected City 'Tokyo', got %q", loc.City)
	}
	if loc.ASN != 2497 {
		t.Errorf("expected ASN 2497, got %d", loc.ASN)
	}
}

func TestParseLocationString_StructuredCountryAndCity(t *testing.T) {
	loc, err := ParseLocationString("country:GB,city:London")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.Country != "GB" {
		t.Errorf("expected Country 'GB', got %q", loc.Country)
	}
	if loc.City != "London" {
		t.Errorf("expected City 'London', got %q", loc.City)
	}
}

func TestParseLocationString_StructuredWithLimit(t *testing.T) {
	loc, err := ParseLocationString("country:US@3")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.Country != "US" {
		t.Errorf("expected Country 'US', got %q", loc.Country)
	}
	if loc.Limit != 3 {
		t.Errorf("expected Limit 3, got %d", loc.Limit)
	}
}

func TestParseLocationString_StructuredRegion(t *testing.T) {
	loc, err := ParseLocationString("region:Northern Europe")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.Region != "Northern Europe" {
		t.Errorf("expected Region 'Northern Europe', got %q", loc.Region)
	}
}

func TestParseLocationString_StructuredTag(t *testing.T) {
	loc, err := ParseLocationString("tag:datacenter")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(loc.Tags) != 1 || loc.Tags[0] != "datacenter" {
		t.Errorf("expected Tags ['datacenter'], got %v", loc.Tags)
	}
}

func TestParseLocationString_PlainStringWithColonNotStructured(t *testing.T) {
	// "AWS+us-east-1" should remain Magic (no known key prefix)
	loc, err := ParseLocationString("AWS+us-east-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.Magic != "AWS+us-east-1" {
		t.Errorf("expected Magic 'AWS+us-east-1', got %q", loc.Magic)
	}
}

func TestParseLocationString_StructuredInvalidASN(t *testing.T) {
	if _, err := ParseLocationString("asn:notanumber,city:Tokyo"); err == nil {
		t.Fatal("expected error for invalid ASN, got nil")
	}
}

func TestParseLocationStrings_MixedMagicAndStructured(t *testing.T) {
	// When using ParseLocationStrings with multiple locations separated
	// by semicolons (for structured locations that use commas internally)
	locs, err := ParseLocationStrings("Paris; city:Tokyo,asn:2497")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(locs) != 2 {
		t.Fatalf("expected 2 locations, got %d", len(locs))
	}
	if locs[0].Magic != "Paris" {
		t.Errorf("expected first location Magic 'Paris', got %q", locs[0].Magic)
	}
	if locs[1].City != "Tokyo" {
		t.Errorf("expected second location City 'Tokyo', got %q", locs[1].City)
	}
	if locs[1].ASN != 2497 {
		t.Errorf("expected second location ASN 2497, got %d", locs[1].ASN)
	}
}

func TestParseLocationString_StructuredCaseInsensitive(t *testing.T) {
	loc, err := ParseLocationString("Country:JP")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if loc.Country != "JP" {
		t.Errorf("expected Country 'JP', got %q", loc.Country)
	}
}

func TestParseLocationStrings(t *testing.T) {
	t.Run("AS prefix case-insensitive", func(t *testing.T) {
		for _, in := range []string{"city:Tokyo,asn:AS2497", "city:Tokyo,asn:as2497"} {
			locs, err := ParseLocationStrings(in)
			if err != nil {
				t.Fatalf("%q: unexpected error: %v", in, err)
			}
			if len(locs) != 1 || locs[0].City != "Tokyo" || locs[0].ASN != 2497 {
				t.Fatalf("%q: got %+v, want City=Tokyo ASN=2497", in, locs)
			}
		}
	})

	t.Run("preserves multiple tag filters", func(t *testing.T) {
		locs, err := ParseLocationStrings("country:DE,tag:datacenter-network,tag:eyeball-network")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(locs) != 1 {
			t.Fatalf("got %d locations, want 1", len(locs))
		}
		got := locs[0].Tags
		if len(got) != 2 || got[0] != "datacenter-network" || got[1] != "eyeball-network" {
			t.Errorf("Tags = %v, want [datacenter-network eyeball-network]", got)
		}
	})

	invalid := []struct {
		name    string
		input   string
		wantSub string
	}{
		{"invalid asn", "asn:abc", "ASN"},
		{"zero asn", "asn:0", "ASN"},
		{"negative asn", "asn:-5", "ASN"},
		{"duplicate non-tag key", "country:JP,country:US", "duplicate"},
		{"unknown key", "city:Tokyo,foo:bar", "unknown"},
		{"standalone unknown key", "contry:DE", "unknown"},
		{"empty value", "city:", "empty"},
		{"invalid limit", "country:US@abc", "limit"},
		{"zero limit", "country:US@0", "limit"},
		{"mixed magic then structured", "Paris,city:Tokyo", ";"},
		{"mixed structured then magic", "city:Tokyo,Paris", ";"},
		{"empty string", "", "empty"},
		{"whitespace and semicolon", " ; ", "empty"},
		{"semicolons only", ";;;", "empty"},
		{"commas only", ",,,", "empty"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseLocationStrings(tc.input)
			if err == nil {
				t.Fatalf("%q: expected error, got nil", tc.input)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("%q: error %q missing %q", tc.input, err.Error(), tc.wantSub)
			}
		})
	}
}

func TestBuildOptions(t *testing.T) {
	t.Run("tcp sets port when positive", func(t *testing.T) {
		opts, err := BuildOptions(MeasurementTypeTraceroute, "example.com", "tcp", 443, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.Protocol != "TCP" || opts.Port != 443 {
			t.Errorf("got %+v, want Protocol=TCP Port=443", opts)
		}
	})

	t.Run("udp omits port when zero", func(t *testing.T) {
		opts, err := BuildOptions(MeasurementTypeMTR, "example.com", "udp", 0, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.Protocol != "UDP" || opts.Port != 0 {
			t.Errorf("got %+v, want Protocol=UDP Port=0", opts)
		}
	})

	t.Run("icmp omits port", func(t *testing.T) {
		opts, err := BuildOptions(MeasurementTypePing, "example.com", "icmp", 443, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.Port != 0 {
			t.Errorf("Port = %d, want 0 for ICMP", opts.Port)
		}
	})

	t.Run("mtr and ping accept packets 1..16", func(t *testing.T) {
		for _, mt := range []MeasurementType{MeasurementTypeMTR, MeasurementTypePing} {
			opts, err := BuildOptions(mt, "example.com", "icmp", 0, 16, 0)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", mt, err)
			}
			if opts.Packets != 16 {
				t.Errorf("%s: Packets = %d, want 16", mt, opts.Packets)
			}
			if _, err := BuildOptions(mt, "example.com", "icmp", 0, 17, 0); err == nil {
				t.Errorf("%s: expected error for packets=17", mt)
			}
			if _, err := BuildOptions(mt, "example.com", "icmp", 0, -1, 0); err == nil {
				t.Errorf("%s: expected error for packets=-1", mt)
			}
		}
	})

	t.Run("traceroute rejects explicit packets", func(t *testing.T) {
		if _, err := BuildOptions(MeasurementTypeTraceroute, "example.com", "icmp", 0, 5, 0); err == nil {
			t.Fatal("expected error for explicit packets on traceroute")
		}
	})

	t.Run("ip version with literals and hostnames", func(t *testing.T) {
		opts, err := BuildOptions(MeasurementTypeMTR, "example.com", "icmp", 0, 0, 6)
		if err != nil || opts.IPVersion != 6 {
			t.Fatalf("hostname + v6: got opts=%+v err=%v", opts, err)
		}

		opts, err = BuildOptions(MeasurementTypeMTR, "8.8.8.8", "icmp", 0, 0, 4)
		if err != nil || opts.IPVersion != 0 {
			t.Fatalf("v4 literal + v4: expected omitted IPVersion (0), got opts=%+v err=%v", opts, err)
		}

		opts, err = BuildOptions(MeasurementTypeMTR, "2001:4860:4860::8888", "icmp", 0, 0, 6)
		if err != nil || opts.IPVersion != 0 {
			t.Fatalf("v6 literal + v6: expected omitted IPVersion (0), got opts=%+v err=%v", opts, err)
		}

		if _, err := BuildOptions(MeasurementTypeMTR, "8.8.8.8", "icmp", 0, 0, 6); err == nil {
			t.Fatal("expected error for IPv6 flag with IPv4 literal")
		}
		if _, err := BuildOptions(MeasurementTypeMTR, "2001:4860:4860::8888", "icmp", 0, 0, 4); err == nil {
			t.Fatal("expected error for IPv4 flag with IPv6 literal")
		}
		if _, err := BuildOptions(MeasurementTypeMTR, "example.com", "icmp", 0, 0, 5); err == nil {
			t.Fatal("expected error for invalid ipVersion 5")
		}
	})

	t.Run("dns resolver ip version", func(t *testing.T) {
		opts, err := BuildOptions(MeasurementTypeDNS, "example.com", "udp", 0, 0, 4)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := SetDNSResolver(&opts, "8.8.8.8", 4); err != nil {
			t.Fatalf("matching v4 resolver failed: %v", err)
		}
		if opts.IPVersion != 0 || opts.Resolver != "8.8.8.8" {
			t.Errorf("got %+v, want Resolver=8.8.8.8 IPVersion=0", opts)
		}

		opts, _ = BuildOptions(MeasurementTypeDNS, "example.com", "udp", 0, 0, 6)
		if err := SetDNSResolver(&opts, "8.8.8.8", 6); err == nil {
			t.Fatal("expected error for IPv6 with IPv4 resolver")
		}
	})

	t.Run("dns preserves port when protocol omitted", func(t *testing.T) {
		opts, err := BuildOptions(MeasurementTypeDNS, "example.com", "", 5353, 0, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.Port != 5353 {
			t.Errorf("Port = %d, want 5353", opts.Port)
		}
	})
}

func TestMTRHop_ToHop_KeepsLoss(t *testing.T) {
	t.Run("with timings", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 2, Drop: 8, Loss: 80.0, Avg: 5.0},
			Timings:         []HopTiming{{RTT: 4.0}, {RTT: 6.0}},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 80.0 {
			t.Errorf("LossPercent() = %.1f, want 80.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
	})

	t.Run("with timings and zero rcv/drop", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 0, Drop: 0},
			Timings:         []HopTiming{{RTT: 4.0}, {RTT: 6.0}},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 80.0 {
			t.Errorf("LossPercent() = %.1f, want 80.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
	})

	t.Run("partial timings on zero-loss hop", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 10, Drop: 0, Loss: 0},
			Timings:         []HopTiming{{RTT: 4.0}, {RTT: 6.0}},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 0.0 {
			t.Errorf("LossPercent() = %.1f, want 0.0", got)
		}
		if len(h.Probes) != 2 {
			t.Errorf("len(Probes) = %d, want 2", len(h.Probes))
		}
	})

	t.Run("without timings", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 2, Drop: 8, Loss: 80.0, Avg: 5.0},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 80.0 {
			t.Errorf("LossPercent() = %.1f, want 80.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
	})

	t.Run("without timings and zero avg preserves rcv and drop", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 2, Drop: 0, Avg: 0},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 80.0 {
			t.Errorf("LossPercent() = %.1f, want 80.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
		if h.Probes[0].Timeout || h.Probes[1].Timeout {
			t.Error("expected first 2 probes to be received (non-timeout)")
		}
		if h.Probes[0].RTT != 0 || h.Probes[1].RTT != 0 {
			t.Errorf("expected zero RTT on received probes, got %v, %v", h.Probes[0].RTT, h.Probes[1].RTT)
		}
	})

	t.Run("partial timings with explicit drop", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 8, Drop: 2, Loss: 20.0, Avg: 5.0},
			Timings:         []HopTiming{{RTT: 4.0}, {RTT: 6.0}},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 20.0 {
			t.Errorf("LossPercent() = %.1f, want 20.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
	})

	t.Run("partial timings with implicit drop", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 9, Drop: 0, Avg: 5.0},
			Timings:         []HopTiming{{RTT: 4.0}, {RTT: 6.0}},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 10.0 {
			t.Errorf("LossPercent() = %.1f, want 10.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
	})

	t.Run("avg only total 10", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Avg: 5.0},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 90.0 {
			t.Errorf("LossPercent() = %.1f, want 90.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
	})

	t.Run("avg only total 1", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 1, Avg: 5.0},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 0.0 {
			t.Errorf("LossPercent() = %.1f, want 0.0", got)
		}
		if len(h.Probes) != 1 {
			t.Errorf("len(Probes) = %d, want 1", len(h.Probes))
		}
	})

	t.Run("zero received of ten", func(t *testing.T) {
		mh := &MTRHop{
			ResolvedAddress: "203.0.113.1",
			Stats:           MTRStats{Total: 10, Rcv: 0, Drop: 10, Loss: 100.0},
		}
		h := mh.ToHop(1)
		if got := h.LossPercent(); got != 100.0 {
			t.Errorf("LossPercent() = %.1f, want 100.0", got)
		}
		if len(h.Probes) != 10 {
			t.Errorf("len(Probes) = %d, want 10", len(h.Probes))
		}
	})
}

func TestReachedTarget_ComparesIPs(t *testing.T) {
	t.Run("traceroute expanded ipv6", func(t *testing.T) {
		pr := &ProbeResult{
			Result: TracerouteResult{
				Status:          "finished",
				ResolvedAddress: "2001:4860:4860:0000:0000:0000:0000:8888",
				Hops: []TracerouteHop{
					{ResolvedAddress: "2001:4860:4860::8888", Timings: []HopTiming{{RTT: 5}}},
				},
			},
		}
		if !pr.ToTraceResult("dns.google").ReachedTarget {
			t.Error("expected ReachedTarget=true for equivalent expanded/compressed IPv6")
		}
	})

	t.Run("traceroute secondary resolver", func(t *testing.T) {
		pr := &ProbeResult{
			Result: TracerouteResult{
				Status:          "finished",
				ResolvedAddress: "203.0.113.10",
				Hops: []TracerouteHop{
					{
						Resolvers: []HopResolver{
							{Address: "203.0.113.1", Timings: []HopTiming{{RTT: 2}}},
							{Address: "203.0.113.10", Timings: []HopTiming{{RTT: 5}}},
						},
					},
				},
			},
		}
		if !pr.ToTraceResult("example.com").ReachedTarget {
			t.Error("expected ReachedTarget=true when secondary resolver matches target IP")
		}
	})

	t.Run("mtr expanded ipv6", func(t *testing.T) {
		pr := &MTRProbeResult{
			Result: MTRResult{
				Status:          "finished",
				ResolvedAddress: "2001:4860:4860:0000:0000:0000:0000:8888",
				Hops: []MTRHop{
					{ResolvedAddress: "2001:4860:4860::8888", Stats: MTRStats{Total: 1, Rcv: 1, Avg: 5}},
				},
			},
		}
		if !pr.ToTraceResult("dns.google").ReachedTarget {
			t.Error("expected ReachedTarget=true for MTR expanded/compressed IPv6")
		}
	})
}

func TestMeasurementOptions_IPVersion(t *testing.T) {
	tests := []struct {
		name     string
		options  MeasurementOptions
		expected int
	}{
		{
			name:     "default is 0 (not set)",
			options:  MeasurementOptions{},
			expected: 0,
		},
		{
			name:     "IPv4",
			options:  MeasurementOptions{IPVersion: 4},
			expected: 4,
		},
		{
			name:     "IPv6",
			options:  MeasurementOptions{IPVersion: 6},
			expected: 6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.options.IPVersion != tt.expected {
				t.Errorf("expected IPVersion %d, got %d", tt.expected, tt.options.IPVersion)
			}
		})
	}
}

func TestGlobalPingTypes_SanitizeControlChars(t *testing.T) {
	t.Run("probe and traceroute JSON", func(t *testing.T) {
		raw := `{
			"probe": {
				"city": "Paris\u001b[31m",
				"country": "FR\u0007",
				"network": "Net\u007f",
				"tags": ["dc\u001b"]
			},
			"result": {
				"status": "finished",
				"resolvedAddress": "203.0.113.1",
				"resolvedHostname": "target\u001b.example",
				"hops": [
					{
						"resolvedAddress": "203.0.113.2",
						"resolvedHostname": "hop\u001b.example",
						"timings": [{"rtt": 1.5}]
					},
					{
						"resolvers": [
							{
								"address": "203.0.113.3",
								"hostname": "res\u009b.example",
								"asn": 64496,
								"network": "ASN\u0000Net",
								"timings": [{"rtt": 2.5}]
							}
						]
					}
				]
			}
		}`
		var pr ProbeResult
		if err := json.Unmarshal([]byte(raw), &pr); err != nil {
			t.Fatalf("unmarshal ProbeResult: %v", err)
		}
		if pr.Probe.City != "Paris[31m" || pr.Probe.Country != "FR" || pr.Probe.Network != "Net" || pr.Probe.Tags[0] != "dc" {
			t.Errorf("unsanitized ProbeInfo: %+v", pr.Probe)
		}
		if pr.Result.ResolvedHostname != "target.example" {
			t.Errorf("ResolvedHostname = %q, want %q", pr.Result.ResolvedHostname, "target.example")
		}
		tr := pr.ToTraceResult("example.com")
		if tr.Source != "Paris[31m, FR, Net" {
			t.Errorf("Source = %q, want %q", tr.Source, "Paris[31m, FR, Net")
		}
		if tr.Hops[0].Enrichment.Hostname != "hop.example" {
			t.Errorf("hop 1 hostname = %q, want %q", tr.Hops[0].Enrichment.Hostname, "hop.example")
		}
		if tr.Hops[1].Enrichment.Hostname != "res.example" || tr.Hops[1].Enrichment.ASOrg != "ASNNet" {
			t.Errorf("hop 2 enrichment = %+v, want res.example / ASNNet", tr.Hops[1].Enrichment)
		}
	})

	t.Run("MTR and direct ToTraceResult", func(t *testing.T) {
		pr := MTRProbeResult{
			Probe: ProbeInfo{City: "São Paulo\x1b", Country: "BR\x07", Network: "ISP\r\n"},
			Result: MTRResult{
				Status:          "finished",
				ResolvedAddress: "203.0.113.10",
				Hops: []MTRHop{
					{ResolvedAddress: "203.0.113.10", ResolvedHostname: "東京\x1b.jp", ASN: []uint32{64496}},
				},
			},
		}
		tr := pr.ToTraceResult("example.jp")
		if tr.Source != "São Paulo, BR, ISP" {
			t.Errorf("Source = %q, want %q", tr.Source, "São Paulo, BR, ISP")
		}
		if tr.Hops[0].Enrichment.Hostname != "東京.jp" {
			t.Errorf("Hostname = %q, want %q", tr.Hops[0].Enrichment.Hostname, "東京.jp")
		}
	})

	t.Run("ping and DNS raw output", func(t *testing.T) {
		var pingRes PingResult
		if err := json.Unmarshal([]byte(`{"status":"failed","rawOutput":"bad\u001b\nerror\r"}`), &pingRes); err != nil {
			t.Fatalf("unmarshal PingResult: %v", err)
		}
		if pingRes.RawOutput != "baderror" {
			t.Errorf("PingResult.RawOutput = %q, want %q", pingRes.RawOutput, "baderror")
		}

		var dnsErrRes DNSResult
		if err := json.Unmarshal([]byte(`{"status":"failed","rawOutput":"refused\u001b\nline2"}`), &dnsErrRes); err != nil {
			t.Fatalf("unmarshal failed DNSResult: %v", err)
		}
		if dnsErrRes.RawOutput != "refusedline2" {
			t.Errorf("failed DNSResult.RawOutput = %q, want %q", dnsErrRes.RawOutput, "refusedline2")
		}

		var dnsTraceRes DNSResult
		if err := json.Unmarshal([]byte(`{"status":"finished","rawOutput":"line1\u001b\nline2\r\n"}`), &dnsTraceRes); err != nil {
			t.Fatalf("unmarshal finished DNSResult: %v", err)
		}
		if dnsTraceRes.RawOutput != "line1\nline2\n" {
			t.Errorf("finished DNSResult.RawOutput = %q, want %q", dnsTraceRes.RawOutput, "line1\nline2\n")
		}

		var traceRes DNSTraceResult
		if err := json.Unmarshal([]byte(`{"status":"finished","rawOutput":"hop1\u001b\nhop2\r\n"}`), &traceRes); err != nil {
			t.Fatalf("unmarshal DNSTraceResult: %v", err)
		}
		if traceRes.RawOutput != "hop1\nhop2\n" {
			t.Errorf("DNSTraceResult.RawOutput = %q, want %q", traceRes.RawOutput, "hop1\nhop2\n")
		}
	})
}
