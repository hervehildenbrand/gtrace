package enrich

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// EnricherInterface defines the contract for IP enrichment.
// This interface allows for dependency injection and easier testing.
type EnricherInterface interface {
	// EnrichIP performs all enrichment lookups for a single IP.
	EnrichIP(ctx context.Context, ip net.IP) (*hop.Enrichment, error)

	// EnrichHop enriches a hop with ASN, hostname, etc.
	EnrichHop(ctx context.Context, h *hop.Hop)

	// EnrichTrace enriches all hops in a trace result.
	EnrichTrace(ctx context.Context, tr *hop.TraceResult)
}

// Enricher provides IP enrichment by combining ASN, GeoIP, IX, and rDNS lookups.
type Enricher struct {
	asn   *ASNLookup
	geo   *GeoLookup
	ix    *IXLookup
	rdns  *RDNSLookup
	cache *Cache
}

// NewEnricher creates a new enricher with default settings.
func NewEnricher() *Enricher {
	return &Enricher{
		asn:   NewASNLookup(),
		geo:   NewGeoLookup(),
		ix:    NewIXLookup(),
		rdns:  NewRDNSLookup(),
		cache: NewCache(10000), // Cache up to 10k IPs
	}
}

// NewOfflineEnricher creates an enricher that performs only local IX prefix lookups
// and makes no network requests.
func NewOfflineEnricher() *Enricher {
	return &Enricher{
		ix:    NewIXLookup(),
		cache: NewCache(10000),
	}
}

// EnrichIP performs all enrichment lookups for a single IP.
func (e *Enricher) EnrichIP(ctx context.Context, ip net.IP) (*hop.Enrichment, error) {
	if ip == nil {
		return &hop.Enrichment{}, nil
	}

	key := ip.String()

	// Check cache first
	if cached, ok := e.cache.Get(key); ok {
		return cached, nil
	}

	var (
		wg        sync.WaitGroup
		asnResult *ASNResult
		asnErr    error
		geoResult *GeoResult
		geoErr    error
		ixResult  *IXResult
		ixErr     error
		hostname  string
		rdnsErr   error
	)

	// Run enabled lookups concurrently and merge deterministically after Wait.
	if e.asn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			asnResult, asnErr = e.asn.Lookup(ctx, ip)
		}()
	}

	if e.geo != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			geoResult, geoErr = e.geo.Lookup(ctx, ip)
		}()
	}

	if e.ix != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ixResult, ixErr = e.ix.Lookup(ctx, ip)
		}()
	}

	if e.rdns != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hostname, rdnsErr = e.rdns.Lookup(ctx, ip)
		}()
	}

	wg.Wait()

	result := &hop.Enrichment{}
	if asnErr == nil && asnResult != nil {
		result.ASN = asnResult.ASN
		result.ASOrg = hop.CleanText(asnResult.Name)
		result.Country = hop.CleanText(asnResult.Country)
	}
	// GeoIP country takes precedence over ASN country.
	if geoErr == nil && geoResult != nil && !geoResult.IsEmpty() {
		if geoResult.City != "" {
			result.City = hop.CleanText(geoResult.City)
		}
		if geoResult.Country != "" {
			result.Country = hop.CleanText(geoResult.Country)
		}
	}
	if ixErr == nil && ixResult != nil && ixResult.IsIX() {
		result.IX = hop.CleanText(ixResult.Name)
	}
	if rdnsErr == nil && hostname != "" {
		result.Hostname = hop.CleanText(hostname)
	}

	// Cache only when context is still live and no lookup failed.
	// NXDOMAIN and private-IP skips are valid negative lookups, not failures.
	failed := ctx.Err() != nil ||
		isLookupFailure(asnErr, true) ||
		isLookupFailure(geoErr, false) ||
		isLookupFailure(ixErr, false) ||
		isLookupFailure(rdnsErr, false)
	if !failed {
		e.cache.Set(key, result)
	}

	return result, nil
}

func isLookupFailure(err error, allowPrivate bool) bool {
	if err == nil {
		return false
	}
	if allowPrivate && errors.Is(err, errPrivateIP) {
		return false
	}
	var dnsErr *net.DNSError
	return !(errors.As(err, &dnsErr) && dnsErr.IsNotFound)
}

// EnrichHop enriches a hop with ASN, hostname, etc.
func (e *Enricher) EnrichHop(ctx context.Context, h *hop.Hop) {
	ip := h.PrimaryIP()
	if ip == nil {
		return
	}

	enrichment, _ := e.EnrichIP(ctx, ip)
	if enrichment != nil {
		h.SetEnrichment(*enrichment)
	}
}

// EnrichTrace enriches all hops in a trace result.
func (e *Enricher) EnrichTrace(ctx context.Context, tr *hop.TraceResult) {
	var wg sync.WaitGroup

	for _, h := range tr.Hops {
		wg.Add(1)
		go func(h *hop.Hop) {
			defer wg.Done()
			e.EnrichHop(ctx, h)
		}(h)
	}

	wg.Wait()
}

// CacheStats returns cache statistics.
func (e *Enricher) CacheStats() CacheStats {
	return e.cache.Stats()
}
