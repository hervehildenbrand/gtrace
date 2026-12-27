package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestASNLookup_FormatQuery_ReversesIP(t *testing.T) {
	lookup := NewASNLookup()

	query := lookup.formatQuery(net.ParseIP("8.8.8.8"))

	expected := "8.8.8.8.origin.asn.cymru.com"
	if query != expected {
		t.Errorf("expected %q, got %q", expected, query)
	}
}

func TestASNLookup_FormatQuery_HandlesAllOctets(t *testing.T) {
	lookup := NewASNLookup()

	query := lookup.formatQuery(net.ParseIP("192.168.1.100"))

	expected := "100.1.168.192.origin.asn.cymru.com"
	if query != expected {
		t.Errorf("expected %q, got %q", expected, query)
	}
}

func TestASNLookup_ParseResponse_ExtractsASN(t *testing.T) {
	lookup := NewASNLookup()

	// Team Cymru response format: "AS_NUMBER | IP_PREFIX | COUNTRY | RIR | DATE"
	response := "15169 | 8.8.8.0/24 | US | arin | 2014-03-14"

	result, err := lookup.parseResponse(response)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ASN != 15169 {
		t.Errorf("expected ASN 15169, got %d", result.ASN)
	}
	if result.Prefix != "8.8.8.0/24" {
		t.Errorf("expected prefix '8.8.8.0/24', got %q", result.Prefix)
	}
	if result.Country != "US" {
		t.Errorf("expected country 'US', got %q", result.Country)
	}
	if result.Registry != "arin" {
		t.Errorf("expected registry 'arin', got %q", result.Registry)
	}
}

func TestASNLookup_ParseResponse_HandlesMultipleASNs(t *testing.T) {
	lookup := NewASNLookup()

	// Some IPs may have multiple origin ASNs
	response := "13335 15169 | 1.1.1.0/24 | US | arin | 2010-07-14"

	result, err := lookup.parseResponse(response)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should take the first ASN
	if result.ASN != 13335 {
		t.Errorf("expected ASN 13335, got %d", result.ASN)
	}
}

func TestASNLookup_ParseResponse_ReturnsErrorForInvalid(t *testing.T) {
	lookup := NewASNLookup()

	_, err := lookup.parseResponse("invalid response")

	if err == nil {
		t.Error("expected error for invalid response")
	}
}

func TestASNLookup_ParseResponse_HandlesEmptyResponse(t *testing.T) {
	lookup := NewASNLookup()

	_, err := lookup.parseResponse("")

	if err == nil {
		t.Error("expected error for empty response")
	}
}

func TestASNLookup_LookupASNName_FormatsQuery(t *testing.T) {
	lookup := NewASNLookup()

	query := lookup.formatASNNameQuery(15169)

	expected := "AS15169.asn.cymru.com"
	if query != expected {
		t.Errorf("expected %q, got %q", expected, query)
	}
}

func TestASNLookup_ParseASNName_ExtractsOrgName(t *testing.T) {
	lookup := NewASNLookup()

	// Format: "AS_NUMBER | COUNTRY | RIR | DATE | ORG_NAME"
	response := "15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"

	name, err := lookup.parseASNName(response)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "GOOGLE - Google LLC, US" {
		t.Errorf("expected 'GOOGLE - Google LLC, US', got %q", name)
	}
}

func TestASNLookup_ParseRIPEResponse_ExtractsASNFromRouteObject(t *testing.T) {
	lookup := NewASNLookup()

	// Simulated RIPE REST DB JSON response with a route object
	response := `{
		"objects": {
			"object": [
				{
					"type": "route",
					"attributes": {
						"attribute": [
							{"name": "route", "value": "80.10.248.0/21"},
							{"name": "descr", "value": "France Telecom"},
							{"name": "origin", "value": "AS3215"},
							{"name": "mnt-by", "value": "FT-BRX"},
							{"name": "source", "value": "RIPE"}
						]
					}
				}
			]
		}
	}`

	result, err := lookup.parseRIPEResponse([]byte(response))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ASN != 3215 {
		t.Errorf("expected ASN 3215, got %d", result.ASN)
	}
	if result.Prefix != "80.10.248.0/21" {
		t.Errorf("expected prefix '80.10.248.0/21', got %q", result.Prefix)
	}
	if result.Name != "France Telecom" {
		t.Errorf("expected name 'France Telecom', got %q", result.Name)
	}
}

func TestParseRIPE_Route6(t *testing.T) {
	lookup := NewASNLookup()

	response := `{
		"objects": {
			"object": [
				{
					"type": "route6",
					"attributes": {
						"attribute": [
							{"name": "route6", "value": "2001:db8::/32"},
							{"name": "descr", "value": "Example\u001b[31m IPv6"},
							{"name": "origin", "value": "AS64496"},
							{"name": "source", "value": "RIPE"}
						]
					}
				}
			]
		}
	}`

	result, err := lookup.parseRIPEResponse([]byte(response))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ASN != 64496 {
		t.Errorf("ASN = %d, want 64496", result.ASN)
	}
	if result.Prefix != "2001:db8::/32" {
		t.Errorf("Prefix = %q, want %q", result.Prefix, "2001:db8::/32")
	}
	if result.Name != "Example[31m IPv6" {
		t.Errorf("Name = %q, want %q", result.Name, "Example[31m IPv6")
	}
}

func TestASNLookup_LookupRIPE_IPv6UsesRoute6Filter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("type-filter"); got != "route6" {
			t.Errorf("type-filter = %q, want %q", got, "route6")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"objects": {
				"object": [
					{
						"type": "route6",
						"attributes": {
							"attribute": [
								{"name": "route6", "value": "2001:db8::/32"},
								{"name": "descr", "value": "Example IPv6"},
								{"name": "origin", "value": "AS64496"}
							]
						}
					}
				]
			}
		}`)
	}))
	defer server.Close()

	lookup := NewASNLookup()
	lookup.ripeBaseURL = server.URL

	result, err := lookup.lookupRIPE(context.Background(), net.ParseIP("2001:db8::1"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ASN != 64496 {
		t.Errorf("ASN = %d, want 64496", result.ASN)
	}
}

func TestASNLookup_SanitizesText(t *testing.T) {
	lookup := NewASNLookup()

	res, err := lookup.parseResponse("64496 | 203.0.113.0/24\x07 | US\x1b | arin\x7f | 2020-01-01\n")
	if err != nil {
		t.Fatalf("parseResponse error: %v", err)
	}
	if res.Prefix != "203.0.113.0/24" || res.Country != "US" || res.Registry != "arin" || res.Date != "2020-01-01" {
		t.Errorf("unexpected sanitized ASNResult: %+v", res)
	}

	name, err := lookup.parseASNName("64496 | US | arin | 2020-01-01 | Acme\x1b[31m Corp")
	if err != nil {
		t.Fatalf("parseASNName error: %v", err)
	}
	if name != "Acme[31m Corp" {
		t.Errorf("parseASNName = %q, want %q", name, "Acme[31m Corp")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"status":      "success",
			"as":          "AS64496 Acme",
			"asname":      "Acme\x1b[31m",
			"countryCode": "FR\x07",
		})
	}))
	defer server.Close()
	lookup.ipAPIBaseURL = server.URL

	apiRes, err := lookup.lookupIPAPI(context.Background(), net.ParseIP("203.0.113.1"))
	if err != nil {
		t.Fatalf("lookupIPAPI error: %v", err)
	}
	if apiRes.Name != "Acme[31m" || apiRes.Country != "FR" {
		t.Errorf("unexpected sanitized ip-api result: %+v", apiRes)
	}
}

func TestASNLookup_ParseRIPEResponse_NoRouteObject(t *testing.T) {
	lookup := NewASNLookup()

	// Response with only inetnum, no route object
	response := `{
		"objects": {
			"object": [
				{
					"type": "inetnum",
					"attributes": {
						"attribute": [
							{"name": "inetnum", "value": "193.253.80.0 - 193.253.95.255"},
							{"name": "netname", "value": "RBCI"},
							{"name": "descr", "value": "France Telecom IP backbone"}
						]
					}
				}
			]
		}
	}`

	_, err := lookup.parseRIPEResponse([]byte(response))

	if err == nil {
		t.Error("expected error when no route object present")
	}
}

func TestASNLookup_ParseRIPEResponse_MultipleObjectsPicksRoute(t *testing.T) {
	lookup := NewASNLookup()

	// Response with both inetnum and route objects
	response := `{
		"objects": {
			"object": [
				{
					"type": "inetnum",
					"attributes": {
						"attribute": [
							{"name": "inetnum", "value": "80.10.252.0 - 80.10.255.255"},
							{"name": "netname", "value": "IP2000-ADSL-BAS"}
						]
					}
				},
				{
					"type": "route",
					"attributes": {
						"attribute": [
							{"name": "route", "value": "80.10.248.0/21"},
							{"name": "descr", "value": "France Telecom"},
							{"name": "origin", "value": "AS3215"}
						]
					}
				}
			]
		}
	}`

	result, err := lookup.parseRIPEResponse([]byte(response))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ASN != 3215 {
		t.Errorf("expected ASN 3215, got %d", result.ASN)
	}
}

func TestASNLookup_ParseRIPEResponse_EmptyObjects(t *testing.T) {
	lookup := NewASNLookup()

	response := `{"objects": {"object": []}}`

	_, err := lookup.parseRIPEResponse([]byte(response))

	if err == nil {
		t.Error("expected error for empty objects")
	}
}

func TestASNLookup_LookupRIPE_UsesHTTPServer(t *testing.T) {
	// Start a test HTTP server that returns RIPE-like JSON
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify correct query parameters
		query := r.URL.Query().Get("query-string")
		if query != "80.10.255.25" {
			t.Errorf("expected query-string '80.10.255.25', got %q", query)
		}
		typeFilter := r.URL.Query().Get("type-filter")
		if typeFilter != "route" {
			t.Errorf("expected type-filter 'route', got %q", typeFilter)
		}

		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"objects": {
				"object": [
					{
						"type": "route",
						"attributes": {
							"attribute": [
								{"name": "route", "value": "80.10.248.0/21"},
								{"name": "descr", "value": "France Telecom"},
								{"name": "origin", "value": "AS3215"}
							]
						}
					}
				]
			}
		}`)
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	lookup := NewASNLookup()
	lookup.ripeBaseURL = server.URL

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := lookup.lookupRIPE(ctx, net.ParseIP("80.10.255.25"))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ASN != 3215 {
		t.Errorf("expected ASN 3215, got %d", result.ASN)
	}
	if result.Name != "France Telecom" {
		t.Errorf("expected name 'France Telecom', got %q", result.Name)
	}
}

func TestASNLookup_LookupRIPE_ReturnsErrorOnNoRoute(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"objects": {
				"object": [
					{
						"type": "inetnum",
						"attributes": {
							"attribute": [
								{"name": "inetnum", "value": "193.253.80.0 - 193.253.95.255"},
								{"name": "netname", "value": "RBCI"}
							]
						}
					}
				]
			}
		}`)
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	lookup := NewASNLookup()
	lookup.ripeBaseURL = server.URL

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := lookup.lookupRIPE(ctx, net.ParseIP("193.253.83.98"))

	if err == nil {
		t.Error("expected error when RIPE returns no route object")
	}
}

// Integration test - skip if no network
func TestASNLookup_Lookup_ReturnsRealData(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	lookup := NewASNLookup()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Google DNS - well-known ASN
	result, err := lookup.Lookup(ctx, net.ParseIP("8.8.8.8"))

	if err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	if result.ASN != 15169 {
		t.Errorf("expected ASN 15169 (Google), got %d", result.ASN)
	}
}

func TestASNLookup_FormatQueryV6_NibbleReverses(t *testing.T) {
	lookup := NewASNLookup()

	// Google Public DNS IPv6: 2001:4860:4860::8888
	query := lookup.formatQueryV6(net.ParseIP("2001:4860:4860::8888"))

	expected := "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.origin6.asn.cymru.com"
	if query != expected {
		t.Errorf("expected %q, got %q", expected, query)
	}
}

func TestASNLookup_FormatQueryV6_FullAddress(t *testing.T) {
	lookup := NewASNLookup()

	// Full IPv6 address
	query := lookup.formatQueryV6(net.ParseIP("2606:4700:4700::1111"))

	// 2606:4700:4700::1111 expands to 2606:4700:4700:0000:0000:0000:0000:1111
	expected := "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.origin6.asn.cymru.com"
	if query != expected {
		t.Errorf("expected %q, got %q", expected, query)
	}
}

func TestASNLookup_DetectsIPv6(t *testing.T) {
	lookup := NewASNLookup()

	// IPv4 should use formatQuery (ends with origin.asn.cymru.com)
	v4Query := lookup.formatQueryForIP(net.ParseIP("8.8.8.8"))
	if v4Query != "8.8.8.8.origin.asn.cymru.com" {
		t.Errorf("expected IPv4 query, got %q", v4Query)
	}

	// IPv6 should use formatQueryV6 (ends with origin6.asn.cymru.com)
	v6Query := lookup.formatQueryForIP(net.ParseIP("2001:4860:4860::8888"))
	if v6Query == "" {
		t.Error("expected non-empty IPv6 query")
	}
	if v6Query[len(v6Query)-len("origin6.asn.cymru.com"):] != "origin6.asn.cymru.com" {
		t.Errorf("expected IPv6 query to end with origin6.asn.cymru.com, got %q", v6Query)
	}
}

// Integration test for IPv6 - skip if no network
func TestASNLookup_Lookup_IPv6(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	lookup := NewASNLookup()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Google DNS IPv6 - well-known ASN
	result, err := lookup.Lookup(ctx, net.ParseIP("2001:4860:4860::8888"))

	if err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	// Google's ASN should be returned
	if result.ASN == 0 {
		t.Error("expected non-zero ASN for Google IPv6 DNS")
	}
}

func TestASNResult_MarshalJSON_LowercaseCamelKeys(t *testing.T) {
	data, err := json.Marshal(&ASNResult{
		ASN:      15169,
		Prefix:   "8.8.8.0/24",
		Country:  "US",
		Registry: "arin",
		Date:     "2014-03-14",
		Name:     "GOOGLE",
	})
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	for _, key := range []string{`"asn":15169`, `"prefix":"8.8.8.0/24"`, `"country":"US"`, `"registry":"arin"`, `"date":"2014-03-14"`, `"name":"GOOGLE"`} {
		if !strings.Contains(string(data), key) {
			t.Errorf("JSON missing %s:\n%s", key, data)
		}
	}
}
