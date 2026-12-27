package enrich

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

func TestNewEnricher_CreatesWithDefaults(t *testing.T) {
	e := NewEnricher()

	if e == nil {
		t.Fatal("expected non-nil enricher")
	}
	if e.cache == nil {
		t.Error("expected cache to be initialized")
	}
}

func TestEnricher_EnrichIP_ReturnsEnrichment(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	e := NewEnricher()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result, err := e.EnrichIP(ctx, net.ParseIP("8.8.8.8"))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ASN != 15169 {
		t.Errorf("expected ASN 15169, got %d", result.ASN)
	}
	if result.Hostname == "" {
		t.Error("expected hostname to be set")
	}
}

func TestEnricher_EnrichIP_CachesResults(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	e := NewEnricher()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ip := net.ParseIP("8.8.8.8")

	// First call
	result1, _ := e.EnrichIP(ctx, ip)

	// Second call should be cached
	result2, _ := e.EnrichIP(ctx, ip)

	if result1.ASN != result2.ASN {
		t.Error("expected same ASN from cache")
	}

	// Check cache hit
	stats := e.CacheStats()
	if stats.Hits == 0 {
		t.Error("expected cache hit")
	}
}

func TestEnricher_EnrichHop_EnrichesAllProbes(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	e := NewEnricher()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("8.8.8.8"), 5*time.Millisecond)

	e.EnrichHop(ctx, h)

	if h.Enrichment.ASN == 0 {
		t.Error("expected ASN to be set")
	}
	if h.Enrichment.Hostname == "" {
		t.Error("expected hostname to be set")
	}
}

func TestEnricher_EnrichHop_HandlesPrivateIPs(t *testing.T) {
	e := NewEnricher()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	h := hop.NewHop(1)
	h.AddProbe(net.ParseIP("192.168.1.1"), 5*time.Millisecond)

	// Should not error on private IPs
	e.EnrichHop(ctx, h)

	// Private IPs won't have ASN, but should still work
	// The enrichment may be empty, which is fine
}

func TestEnricher_EnrichHop_SkipsTimeouts(t *testing.T) {
	e := NewEnricher()
	ctx := context.Background()

	h := hop.NewHop(1)
	h.AddTimeout()
	h.AddTimeout()

	// Should not error when all probes are timeouts
	e.EnrichHop(ctx, h)

	if h.Enrichment.ASN != 0 {
		t.Error("expected no ASN for timeout hop")
	}
}

func TestCache_GetSet_StoresValue(t *testing.T) {
	c := NewCache(100)

	enrichment := &hop.Enrichment{
		ASN:      12345,
		Hostname: "test.example.com",
	}

	c.Set("192.168.1.1", enrichment)
	result, ok := c.Get("192.168.1.1")

	if !ok {
		t.Fatal("expected cache hit")
	}
	if result.ASN != 12345 {
		t.Errorf("expected ASN 12345, got %d", result.ASN)
	}
}

func TestCache_Get_ReturnsFalseForMiss(t *testing.T) {
	c := NewCache(100)

	_, ok := c.Get("192.168.1.1")

	if ok {
		t.Error("expected cache miss")
	}
}

func TestCache_Stats_TracksHitsMisses(t *testing.T) {
	c := NewCache(100)

	c.Set("key1", &hop.Enrichment{ASN: 1})
	c.Get("key1") // Hit
	c.Get("key2") // Miss

	stats := c.Stats()

	if stats.Hits != 1 {
		t.Errorf("expected 1 hit, got %d", stats.Hits)
	}
	if stats.Misses != 1 {
		t.Errorf("expected 1 miss, got %d", stats.Misses)
	}
}

func failingResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errors.New("dns disabled in unit test")
		},
	}
}

func nxdomainResolver(t *testing.T) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			// Response + recursion desired + recursion available + RCODE=3 (NXDOMAIN).
			binary.BigEndian.PutUint16(resp[2:4], 0x8183)
			binary.BigEndian.PutUint16(resp[6:8], 0)
			binary.BigEndian.PutUint16(resp[8:10], 0)
			binary.BigEndian.PutUint16(resp[10:12], 0)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
		},
	}
}

func TestEnrichIP_CountryPrefersGeo(t *testing.T) {
	ip := net.ParseIP("203.0.113.42")

	cases := []struct {
		name     string
		geoFirst bool
	}{
		{name: "geo arrives first", geoFirst: true},
		{name: "asn arrives first", geoFirst: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			firstDone := make(chan struct{})

			geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !tc.geoFirst {
					<-firstDone
					time.Sleep(15 * time.Millisecond)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"success","city":"Paris","country":"France","countryCode":"FR"}`))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				if tc.geoFirst {
					close(firstDone)
				}
			}))
			defer geoSrv.Close()

			asnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.geoFirst {
					<-firstDone
					time.Sleep(15 * time.Millisecond)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"success","as":"AS12345 Example Net","asname":"Example Net","countryCode":"US"}`))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				if !tc.geoFirst {
					close(firstDone)
				}
			}))
			defer asnSrv.Close()

			e := &Enricher{
				asn: &ASNLookup{
					resolver:     failingResolver(),
					ipAPIBaseURL: asnSrv.URL,
					ripeBaseURL:  asnSrv.URL,
				},
				geo: &GeoLookup{
					apiBaseURL: geoSrv.URL,
				},
				cache: NewCache(16),
			}

			got, err := e.EnrichIP(context.Background(), ip)
			if err != nil {
				t.Fatalf("EnrichIP failed: %v", err)
			}
			if got.Country != "FR" {
				t.Errorf("Country = %q, want %q (GeoIP must take precedence)", got.Country, "FR")
			}
			if got.City != "Paris" {
				t.Errorf("City = %q, want %q", got.City, "Paris")
			}
			if got.ASN != 12345 || got.ASOrg != "Example Net" {
				t.Errorf("ASN/ASOrg = (%d, %q), want (12345, %q)", got.ASN, got.ASOrg, "Example Net")
			}
		})
	}
}

func TestEnrichIP_FailureNotCached(t *testing.T) {
	ip := net.ParseIP("203.0.113.55")

	t.Run("transient lookup failure is not cached", func(t *testing.T) {
		var geoCalls atomic.Int32
		geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if geoCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","city":"Ashburn","country":"United States","countryCode":"US"}`))
		}))
		defer geoSrv.Close()

		asnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","as":"AS15169 GOOGLE","asname":"GOOGLE","countryCode":"GB"}`))
		}))
		defer asnSrv.Close()

		e := &Enricher{
			asn: &ASNLookup{
				resolver:     failingResolver(),
				ipAPIBaseURL: asnSrv.URL,
				ripeBaseURL:  asnSrv.URL,
			},
			geo:   &GeoLookup{apiBaseURL: geoSrv.URL},
			cache: NewCache(16),
		}

		first, err := e.EnrichIP(context.Background(), ip)
		if err != nil {
			t.Fatalf("first EnrichIP failed: %v", err)
		}
		if first.City != "" {
			t.Errorf("expected empty city on geo failure, got %q", first.City)
		}
		if got := e.CacheStats().Size; got != 0 {
			t.Fatalf("cache size after failure = %d, want 0", got)
		}

		second, err := e.EnrichIP(context.Background(), ip)
		if err != nil {
			t.Fatalf("second EnrichIP failed: %v", err)
		}
		if second.City != "Ashburn" || second.Country != "US" {
			t.Errorf("second EnrichIP = %+v, want Ashburn/US", second)
		}
		if got := e.CacheStats().Size; got != 1 {
			t.Fatalf("cache size after success = %d, want 1", got)
		}
	})

	t.Run("cancelled context is not cached", func(t *testing.T) {
		geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","city":"Tokyo","country":"Japan","countryCode":"JP"}`))
		}))
		defer geoSrv.Close()

		e := &Enricher{
			geo:   &GeoLookup{apiBaseURL: geoSrv.URL},
			cache: NewCache(16),
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := e.EnrichIP(ctx, ip); err != nil {
			t.Fatalf("cancelled EnrichIP failed: %v", err)
		}
		if got := e.CacheStats().Size; got != 0 {
			t.Fatalf("cache size after cancel = %d, want 0", got)
		}

		got, err := e.EnrichIP(context.Background(), ip)
		if err != nil {
			t.Fatalf("retry EnrichIP failed: %v", err)
		}
		if got.City != "Tokyo" || got.Country != "JP" {
			t.Errorf("retry EnrichIP = %+v, want Tokyo/JP", got)
		}
	})

	t.Run("NXDOMAIN is cached as negative lookup", func(t *testing.T) {
		nx := nxdomainResolver(t)
		geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","city":"Paris","country":"France","countryCode":"FR"}`))
		}))
		defer geoSrv.Close()

		e := &Enricher{
			geo:   &GeoLookup{apiBaseURL: geoSrv.URL},
			rdns:  &RDNSLookup{resolver: nx},
			cache: NewCache(16),
		}

		first, err := e.EnrichIP(context.Background(), ip)
		if err != nil {
			t.Fatalf("first EnrichIP failed: %v", err)
		}
		if first.Hostname != "" || first.City != "Paris" {
			t.Errorf("first EnrichIP = %+v, want empty hostname and Paris", first)
		}
		if got := e.CacheStats().Size; got != 1 {
			t.Fatalf("cache size after NXDOMAIN = %d, want 1", got)
		}

		if _, err := e.EnrichIP(context.Background(), ip); err != nil {
			t.Fatalf("second EnrichIP failed: %v", err)
		}
		if got := e.CacheStats().Hits; got != 1 {
			t.Errorf("cache hits = %d, want 1", got)
		}
	})
}

func TestEnrichIP_OnlyIXNilSafe(t *testing.T) {
	e := &Enricher{
		ix:    NewIXLookup(),
		cache: NewCache(16),
	}

	got, err := e.EnrichIP(context.Background(), net.ParseIP("80.81.192.1"))
	if err != nil {
		t.Fatalf("EnrichIP failed: %v", err)
	}
	if got.IX != "DE-CIX" {
		t.Errorf("IX = %q, want %q", got.IX, "DE-CIX")
	}
}

type countingRoundTripper struct {
	calls atomic.Int32
}

func (c *countingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("network disabled in offline test")
}

func TestOfflineEnricher_NoNetwork(t *testing.T) {
	rt := &countingRoundTripper{}
	origTransport := http.DefaultTransport
	http.DefaultTransport = rt
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	e := NewOfflineEnricher()
	if e == nil {
		t.Fatal("expected non-nil offline enricher")
	}
	if e.asn != nil || e.geo != nil || e.rdns != nil {
		t.Errorf("offline enricher must not enable network lookups: asn=%v geo=%v rdns=%v", e.asn, e.geo, e.rdns)
	}
	if e.ix == nil {
		t.Fatal("offline enricher must enable local IX lookup")
	}

	ixGot, err := e.EnrichIP(context.Background(), net.ParseIP("80.81.192.1"))
	if err != nil {
		t.Fatalf("EnrichIP(IX) failed: %v", err)
	}
	if ixGot.IX != "DE-CIX" {
		t.Errorf("IX = %q, want %q", ixGot.IX, "DE-CIX")
	}
	if ixGot.ASN != 0 || ixGot.ASOrg != "" || ixGot.City != "" || ixGot.Country != "" || ixGot.Hostname != "" {
		t.Errorf("unexpected non-IX fields on offline enrichment: %+v", ixGot)
	}

	pubGot, err := e.EnrichIP(context.Background(), net.ParseIP("203.0.113.1"))
	if err != nil {
		t.Fatalf("EnrichIP(public) failed: %v", err)
	}
	if *pubGot != (hop.Enrichment{}) {
		t.Errorf("non-IX public IP enrichment = %+v, want empty", pubGot)
	}

	if got := rt.calls.Load(); got != 0 {
		t.Errorf("offline enricher made %d HTTP request(s), want 0", got)
	}
}
