// Package enrich provides IP enrichment functionality (ASN, GeoIP, rDNS).
package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// ASNResult contains the result of an ASN lookup.
type ASNResult struct {
	ASN      uint32 `json:"asn"`                // AS number
	Prefix   string `json:"prefix,omitempty"`   // IP prefix (CIDR)
	Country  string `json:"country,omitempty"`  // Country code
	Registry string `json:"registry,omitempty"` // RIR (arin, ripe, apnic, etc.)
	Date     string `json:"date,omitempty"`     // Allocation date
	Name     string `json:"name,omitempty"`     // AS organization name
}

// ASNLookup performs ASN lookups via Team Cymru DNS.
type ASNLookup struct {
	resolver     *net.Resolver
	ipAPIBaseURL string // Base URL for ip-api.com (overridable for testing)
	ripeBaseURL  string // Base URL for RIPE REST DB (overridable for testing)
}

const defaultRIPEBaseURL = "https://rest.db.ripe.net"

var errPrivateIP = errors.New("private IP address")

// NewASNLookup creates a new ASN lookup instance.
func NewASNLookup() *ASNLookup {
	return &ASNLookup{
		resolver:     net.DefaultResolver,
		ipAPIBaseURL: defaultGeoAPIBaseURL,
		ripeBaseURL:  defaultRIPEBaseURL,
	}
}

// Lookup performs an ASN lookup for the given IP.
// Uses Team Cymru DNS first, falls back to ip-api.com for better coverage.
// Supports both IPv4 and IPv6 addresses.
func (l *ASNLookup) Lookup(ctx context.Context, ip net.IP) (*ASNResult, error) {
	if ip == nil {
		return nil, errors.New("nil IP address")
	}

	// Skip private IPs
	if IsPrivateIP(ip) {
		return nil, errPrivateIP
	}

	// Try Team Cymru DNS first
	result, err := l.lookupCymru(ctx, ip)
	if err == nil && result.ASN > 0 {
		return result, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Fallback to ip-api.com for better coverage (supports IPv6)
	result, err = l.lookupIPAPI(ctx, ip)
	if err == nil && result.ASN > 0 {
		return result, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Second fallback: RIPE REST DB for IPs not in BGP tables
	return l.lookupRIPE(ctx, ip)
}

// lookupCymru performs ASN lookup via Team Cymru DNS.
// Supports both IPv4 and IPv6 addresses.
func (l *ASNLookup) lookupCymru(ctx context.Context, ip net.IP) (*ASNResult, error) {
	// Query origin ASN using appropriate format
	query := l.formatQueryForIP(ip)
	if query == "" {
		return nil, errors.New("failed to format query")
	}

	records, err := l.resolver.LookupTXT(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup failed: %w", err)
	}

	if len(records) == 0 {
		return nil, errors.New("no TXT records found")
	}

	result, err := l.parseResponse(records[0])
	if err != nil {
		return nil, err
	}

	// Optionally lookup ASN name
	if result.ASN > 0 {
		name, err := l.lookupASNName(ctx, result.ASN)
		if err == nil {
			result.Name = name
		}
	}

	return result, nil
}

// ipAPIResponse represents the response from ip-api.com
type ipAPIResponse struct {
	Status  string `json:"status"`
	AS      string `json:"as"`      // e.g., "AS3215 Orange S.A."
	ASName  string `json:"asname"`  // e.g., "Orange S.A."
	ISP     string `json:"isp"`
	Org     string `json:"org"`
	Country string `json:"countryCode"`
}

// lookupIPAPI performs ASN lookup via ip-api.com (fallback).
func (l *ASNLookup) lookupIPAPI(ctx context.Context, ip net.IP) (*ASNResult, error) {
	url := fmt.Sprintf("%s/json/%s?fields=status,as,asname,isp,org,countryCode", l.ipAPIBaseURL, ip.String())

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var apiResp ipAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return nil, err
	}

	if apiResp.Status != "success" {
		return nil, errors.New("ip-api lookup failed")
	}

	// Parse ASN from "AS3215 Orange S.A." format
	var asn uint32
	if apiResp.AS != "" {
		parts := strings.SplitN(apiResp.AS, " ", 2)
		if len(parts) > 0 && strings.HasPrefix(parts[0], "AS") {
			asnNum, err := strconv.ParseUint(strings.TrimPrefix(parts[0], "AS"), 10, 32)
			if err == nil {
				asn = uint32(asnNum)
			}
		}
	}

	// Get organization name: prefer ASName, then ISP, then Org
	name := apiResp.ASName
	if name == "" {
		name = apiResp.ISP
	}
	if name == "" {
		name = apiResp.Org
	}

	return &ASNResult{
		ASN:     asn,
		Name:    hop.CleanText(name),
		Country: hop.CleanText(apiResp.Country),
	}, nil
}

// formatQuery creates the DNS query for IPv4 to ASN lookup.
// Format: reversed octets + ".origin.asn.cymru.com"
func (l *ASNLookup) formatQuery(ip net.IP) string {
	ip4 := ip.To4()
	if ip4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com",
		ip4[3], ip4[2], ip4[1], ip4[0])
}

// formatQueryV6 creates the DNS query for IPv6 to ASN lookup.
// Format: nibble-reversed + ".origin6.asn.cymru.com"
// Example: 2001:4860:4860::8888 → 8.8.8.8.0.0.0.0...1.0.0.2.origin6.asn.cymru.com
func (l *ASNLookup) formatQueryV6(ip net.IP) string {
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	// If it's actually an IPv4-mapped address, format as IPv4
	if ip.To4() != nil {
		return l.formatQuery(ip)
	}

	var parts []string
	for i := len(ip16) - 1; i >= 0; i-- {
		// Each byte contributes 2 nibbles (4 bits each)
		// Low nibble first, then high nibble (reversed)
		parts = append(parts, fmt.Sprintf("%x", ip16[i]&0x0f))
		parts = append(parts, fmt.Sprintf("%x", ip16[i]>>4))
	}
	return strings.Join(parts, ".") + ".origin6.asn.cymru.com"
}

// formatQueryForIP creates the DNS query for the given IP address.
// Automatically selects IPv4 or IPv6 format based on address type.
func (l *ASNLookup) formatQueryForIP(ip net.IP) string {
	if ip.To4() != nil {
		return l.formatQuery(ip)
	}
	return l.formatQueryV6(ip)
}

// parseResponse parses the Team Cymru TXT response.
// Format: "AS_NUMBER | IP_PREFIX | COUNTRY | RIR | DATE"
func (l *ASNLookup) parseResponse(response string) (*ASNResult, error) {
	response = strings.TrimSpace(response)
	if response == "" {
		return nil, errors.New("empty response")
	}

	parts := strings.Split(response, "|")
	if len(parts) < 3 {
		return nil, fmt.Errorf("invalid response format: %q", response)
	}

	// Parse ASN (may have multiple space-separated ASNs)
	asnStr := strings.TrimSpace(parts[0])
	asnParts := strings.Fields(asnStr)
	if len(asnParts) == 0 {
		return nil, errors.New("no ASN in response")
	}

	asn, err := strconv.ParseUint(asnParts[0], 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid ASN: %w", err)
	}

	result := &ASNResult{
		ASN: uint32(asn),
	}

	if len(parts) > 1 {
		result.Prefix = hop.CleanText(strings.TrimSpace(parts[1]))
	}
	if len(parts) > 2 {
		result.Country = hop.CleanText(strings.TrimSpace(parts[2]))
	}
	if len(parts) > 3 {
		result.Registry = hop.CleanText(strings.TrimSpace(parts[3]))
	}
	if len(parts) > 4 {
		result.Date = hop.CleanText(strings.TrimSpace(parts[4]))
	}

	return result, nil
}

// lookupASNName looks up the organization name for an ASN.
func (l *ASNLookup) lookupASNName(ctx context.Context, asn uint32) (string, error) {
	query := l.formatASNNameQuery(asn)
	records, err := l.resolver.LookupTXT(ctx, query)
	if err != nil {
		return "", err
	}

	if len(records) == 0 {
		return "", errors.New("no TXT records")
	}

	return l.parseASNName(records[0])
}

// formatASNNameQuery creates the DNS query for ASN to name lookup.
func (l *ASNLookup) formatASNNameQuery(asn uint32) string {
	return fmt.Sprintf("AS%d.asn.cymru.com", asn)
}

// parseASNName parses the ASN name response.
// Format: "AS_NUMBER | COUNTRY | RIR | DATE | ORG_NAME"
func (l *ASNLookup) parseASNName(response string) (string, error) {
	response = strings.TrimSpace(response)
	if response == "" {
		return "", errors.New("empty response")
	}

	parts := strings.Split(response, "|")
	if len(parts) < 5 {
		return "", fmt.Errorf("invalid response format: %q", response)
	}

	return hop.CleanText(strings.TrimSpace(parts[4])), nil
}

// ripeDBResponse represents the RIPE REST Database JSON response.
type ripeDBResponse struct {
	Objects struct {
		Object []struct {
			Type       string `json:"type"`
			Attributes struct {
				Attribute []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"attribute"`
			} `json:"attributes"`
		} `json:"object"`
	} `json:"objects"`
}

// lookupRIPE performs ASN lookup via the RIPE REST Database.
// Searches for route objects that contain the origin ASN.
func (l *ASNLookup) lookupRIPE(ctx context.Context, ip net.IP) (*ASNResult, error) {
	routeType := "route"
	if ip.To4() == nil {
		routeType = "route6"
	}
	url := fmt.Sprintf("%s/search.json?query-string=%s&type-filter=%s&flags=no-referenced&flags=no-irt",
		l.ripeBaseURL, ip.String(), routeType)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return l.parseRIPEResponse(body)
}

// parseRIPEResponse parses the RIPE REST DB JSON response and extracts ASN from route objects.
func (l *ASNLookup) parseRIPEResponse(data []byte) (*ASNResult, error) {
	var resp ripeDBResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("failed to parse RIPE response: %w", err)
	}

	// Find the first route or route6 object with an origin attribute
	for _, obj := range resp.Objects.Object {
		if obj.Type != "route" && obj.Type != "route6" {
			continue
		}

		var asn uint32
		var prefix, descr string

		for _, attr := range obj.Attributes.Attribute {
			switch attr.Name {
			case "origin":
				asnStr := strings.TrimPrefix(attr.Value, "AS")
				asnNum, err := strconv.ParseUint(asnStr, 10, 32)
				if err == nil {
					asn = uint32(asnNum)
				}
			case "route", "route6":
				prefix = hop.CleanText(attr.Value)
			case "descr":
				if descr == "" {
					descr = hop.CleanText(attr.Value)
				}
			}
		}

		if asn > 0 {
			return &ASNResult{
				ASN:    asn,
				Prefix: prefix,
				Name:   descr,
			}, nil
		}
	}

	return nil, errors.New("no route object with origin ASN in RIPE response")
}
