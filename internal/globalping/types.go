// Package globalping provides a client for the GlobalPing API.
package globalping

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

func cleanSlice(ss []string) []string {
	for i, s := range ss {
		ss[i] = hop.CleanText(s)
	}
	return ss
}

func cleanMultilineText(s string) string {
	parts := strings.Split(s, "\n")
	for i, part := range parts {
		parts[i] = hop.CleanText(part)
	}
	return strings.Join(parts, "\n")
}

// structuredKeys are recognized keys for structured location syntax.
var structuredKeys = map[string]bool{
	"country": true,
	"city":    true,
	"asn":     true,
	"network": true,
	"region":  true,
	"tag":     true,
}

// MaxLocations is the maximum number of GlobalPing probe locations per request.
const MaxLocations = 5

// Probe represents a GlobalPing probe.
// Note: The /v1/probes API only returns online probes, so there is no status field.
type Probe struct {
	Version   string        `json:"version"`
	Location  ProbeLocation `json:"location"`
	Tags      []string      `json:"tags,omitempty"`
	Resolvers []string      `json:"resolvers,omitempty"`
}

// ProbeLocation contains the geographic details of a probe.
type ProbeLocation struct {
	Continent string  `json:"continent"`
	Region    string  `json:"region"`
	Country   string  `json:"country"`
	State     string  `json:"state,omitempty"`
	City      string  `json:"city"`
	ASN       int     `json:"asn"`
	Network   string  `json:"network"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

// ProbeFilter specifies criteria for filtering probes.
type ProbeFilter struct {
	Country string
	City    string
	ASN     int
	Network string
	Tag     string
}

// MeasurementType represents the type of measurement.
type MeasurementType string

const (
	MeasurementTypeTraceroute MeasurementType = "traceroute"
	MeasurementTypePing       MeasurementType = "ping"
	MeasurementTypeDNS        MeasurementType = "dns"
	MeasurementTypeMTR        MeasurementType = "mtr"
	MeasurementTypeHTTP       MeasurementType = "http"
)

// MeasurementStatus represents the status of a measurement.
type MeasurementStatus string

const (
	StatusInProgress MeasurementStatus = "in-progress"
	StatusFinished   MeasurementStatus = "finished"
	StatusFailed     MeasurementStatus = "failed"
)

// IsComplete returns true if the measurement has finished.
func (s MeasurementStatus) IsComplete() bool {
	return s == StatusFinished || s == StatusFailed
}

// Location specifies where to run the measurement.
type Location struct {
	Magic     string `json:"magic,omitempty"`     // Flexible location string
	Country   string `json:"country,omitempty"`   // ISO country code
	Region    string `json:"region,omitempty"`    // Geographic region
	City      string `json:"city,omitempty"`      // City name
	ASN       int    `json:"asn,omitempty"`       // AS number
	Network   string `json:"network,omitempty"`   // Network/provider name
	Tags      []string `json:"tags,omitempty"`    // Provider tags
	Limit     int    `json:"limit,omitempty"`     // Max probes from this location
}

// ParseLocationString parses a location string into a Location.
// Supports formats:
//   - Plain: "Paris", "DE", "AS13335", "AWS+us-east-1" → Location{Magic: s}
//   - Structured: "country:DE", "city:Tokyo,asn:AS2497" → Location{Country: "DE"}, etc.
//   - Limit suffix: "country:US@3" → Location{Country: "US", Limit: 3}
func ParseLocationString(s string) (Location, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Location{}, errors.New("empty location")
	}
	if !strings.Contains(s, ":") {
		return Location{Magic: s}, nil
	}
	return parseStructuredLocation(s)
}

// parseStructuredLocation parses "key:value,key:value[@limit]" syntax.
func parseStructuredLocation(s string) (Location, error) {
	var loc Location
	raw := s

	// Check for @limit suffix
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		limitStr := strings.TrimSpace(s[idx+1:])
		n, err := strconv.Atoi(limitStr)
		if idx == 0 || err != nil || n <= 0 {
			return Location{}, fmt.Errorf("invalid limit %q in %q: expected positive integer", s[idx+1:], raw)
		}
		loc.Limit = n
		s = s[:idx]
	}

	// Split on comma for multiple key:value pairs
	pairs := strings.Split(s, ",")
	hasStructured := false
	hasPlain := false
	for _, pair := range pairs {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		idx := strings.Index(pair, ":")
		if idx < 0 {
			hasPlain = true
			continue
		}
		key := strings.ToLower(strings.TrimSpace(pair[:idx]))
		if structuredKeys[key] {
			hasStructured = true
		}
	}
	if hasPlain && hasStructured {
		return Location{}, fmt.Errorf("cannot mix magic and structured filters in %q; separate locations with ';'", raw)
	}

	seen := make(map[string]bool)
	for _, pair := range pairs {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			return Location{}, fmt.Errorf("empty filter segment in %q", raw)
		}
		idx := strings.Index(pair, ":")
		if idx < 0 {
			return Location{}, fmt.Errorf("cannot mix magic and structured filters in %q; separate locations with ';'", raw)
		}
		key := strings.ToLower(strings.TrimSpace(pair[:idx]))
		value := strings.TrimSpace(pair[idx+1:])
		if !structuredKeys[key] {
			return Location{}, fmt.Errorf("unknown location filter key %q in %q", key, raw)
		}
		if value == "" {
			return Location{}, fmt.Errorf("empty value for location filter key %q in %q", key, raw)
		}
		if key != "tag" && seen[key] {
			return Location{}, fmt.Errorf("duplicate location filter key %q in %q", key, raw)
		}
		seen[key] = true

		switch key {
		case "country":
			loc.Country = value
		case "city":
			loc.City = value
		case "asn":
			asnStr := value
			if len(asnStr) >= 2 && strings.EqualFold(asnStr[:2], "AS") {
				asnStr = asnStr[2:]
			}
			n, err := strconv.Atoi(asnStr)
			if err != nil || n <= 0 {
				return Location{}, fmt.Errorf("invalid ASN %q in %q: expected positive number", value, raw)
			}
			loc.ASN = n
		case "network":
			loc.Network = value
		case "region":
			loc.Region = value
		case "tag":
			loc.Tags = append(loc.Tags, value)
		}
	}

	return loc, nil
}

// ParseLocationStrings parses a list of locations separated by semicolons or commas.
// Semicolons are used as the primary separator to avoid ambiguity with structured
// syntax that uses commas internally (e.g. "city:Tokyo,asn:2497").
// Plain comma-separated locations still work when no structured syntax is detected.
func ParseLocationStrings(s string) ([]Location, error) {
	// If semicolons are present, use them as separators
	if strings.Contains(s, ";") {
		return parseLocationsByDelimiter(s, ";")
	}

	// If ':' is present, parse as a single structured location (rejecting mixed magic/structured).
	if strings.Contains(s, ":") {
		loc, err := ParseLocationString(s)
		if err != nil {
			return nil, err
		}
		return []Location{loc}, nil
	}

	// Default: comma-separated plain locations
	return parseLocationsByDelimiter(s, ",")
}

func parseLocationsByDelimiter(s, delim string) ([]Location, error) {
	parts := strings.Split(s, delim)
	locs := make([]Location, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			loc, err := ParseLocationString(p)
			if err != nil {
				return nil, err
			}
			locs = append(locs, loc)
		}
	}
	if len(locs) == 0 {
		return nil, errors.New("empty location")
	}
	return locs, nil
}

func validateIPVersionForAddr(addr string, ipVersion int) (omit bool, err error) {
	if ipVersion == 0 {
		return true, nil
	}
	if ipVersion != 4 && ipVersion != 6 {
		return false, fmt.Errorf("invalid IP version %d: must be 4 or 6", ipVersion)
	}
	if ip := net.ParseIP(addr); ip != nil {
		actual := 6
		if ip.To4() != nil {
			actual = 4
		}
		if actual != ipVersion {
			return false, fmt.Errorf("IP version %d conflicts with IPv%d address %q", ipVersion, actual, addr)
		}
		return true, nil
	}
	return false, nil
}

// BuildOptions constructs GlobalPing MeasurementOptions, validating port,
// packets, and IP version compatibility with target.
func BuildOptions(t MeasurementType, target, protocol string, port, packets, ipVersion int) (MeasurementOptions, error) {
	opts := MeasurementOptions{}
	proto := strings.ToUpper(strings.TrimSpace(protocol))
	if proto != "" {
		opts.Protocol = proto
	}

	if port < 0 || port > 65535 {
		return MeasurementOptions{}, fmt.Errorf("invalid port %d: must be between 1 and 65535", port)
	}
	if port > 0 && (proto == "TCP" || proto == "UDP" || (proto == "" && t == MeasurementTypeDNS)) {
		opts.Port = port
	}

	if packets < 0 {
		return MeasurementOptions{}, fmt.Errorf("packets must be between 1 and 16 (got %d)", packets)
	}
	if packets > 0 {
		switch t {
		case MeasurementTypeMTR, MeasurementTypePing:
			if packets > 16 {
				return MeasurementOptions{}, fmt.Errorf("packets must be between 1 and 16 (got %d)", packets)
			}
			opts.Packets = packets
		case MeasurementTypeTraceroute:
			return MeasurementOptions{}, errors.New("packets is not supported for traceroute measurements")
		default:
			return MeasurementOptions{}, fmt.Errorf("packets is not supported for %s measurements", t)
		}
	}

	omit, err := validateIPVersionForAddr(target, ipVersion)
	if err != nil {
		return MeasurementOptions{}, err
	}
	if !omit {
		opts.IPVersion = ipVersion
	}

	return opts, nil
}

// SetDNSResolver sets opts.Resolver and omits IPVersion when resolver is a matching IP literal.
func SetDNSResolver(opts *MeasurementOptions, resolver string, ipVersion int) error {
	if resolver == "" {
		return nil
	}
	omit, err := validateIPVersionForAddr(resolver, ipVersion)
	if err != nil {
		return err
	}
	opts.Resolver = resolver
	if omit {
		opts.IPVersion = 0
	}
	return nil
}

// MeasurementOptions contains options for the measurement.
type MeasurementOptions struct {
	Protocol  string `json:"protocol,omitempty"`  // icmp, tcp, udp
	Port      int    `json:"port,omitempty"`      // Destination port
	Packets   int    `json:"packets,omitempty"`   // Number of packets
	IPVersion int    `json:"ipVersion,omitempty"` // IP version: 4 or 6 (default: auto)
	// DNS-specific options
	Query    *DNSQuery `json:"query,omitempty"`
	Resolver string    `json:"resolver,omitempty"`
	Trace    bool      `json:"trace,omitempty"`
}

// DNSQuery specifies the DNS query type.
type DNSQuery struct {
	Type string `json:"type,omitempty"` // A, AAAA, MX, NS, TXT, CNAME, SOA, PTR, SRV, etc.
}

// MeasurementRequest represents a request to create a measurement.
type MeasurementRequest struct {
	Type        MeasurementType    `json:"type"`
	Target      string             `json:"target"`
	Locations   []Location         `json:"locations"`
	Options     MeasurementOptions `json:"measurementOptions,omitempty"`
	Limit       int                `json:"limit,omitempty"`       // Total probe limit
	InProgressUpdates bool         `json:"inProgressUpdates,omitempty"`
}

// Validate checks if the request is valid.
func (r *MeasurementRequest) Validate() error {
	if r.Target == "" {
		return errors.New("target is required")
	}
	if len(r.Locations) == 0 {
		return errors.New("at least one location is required")
	}
	if len(r.Locations) > MaxLocations {
		return fmt.Errorf("too many locations: %d (maximum %d)", len(r.Locations), MaxLocations)
	}
	return nil
}

// MeasurementResponse is the response from creating a measurement.
type MeasurementResponse struct {
	ID          string   `json:"id"`
	ProbesCount int      `json:"probesCount"`
}

// MeasurementResult contains the results of a measurement.
type MeasurementResult struct {
	ID        string              `json:"id"`
	Type      MeasurementType     `json:"type"`
	Status    MeasurementStatus   `json:"status"`
	CreatedAt time.Time           `json:"createdAt"`
	UpdatedAt time.Time           `json:"updatedAt"`
	Results   []ProbeResult       `json:"results"`
}

// ProbeResult contains results from a single probe.
type ProbeResult struct {
	Probe     ProbeInfo        `json:"probe"`
	Result    TracerouteResult `json:"result"`
}

// ProbeInfo contains information about the probe.
type ProbeInfo struct {
	Continent string   `json:"continent"`
	Region    string   `json:"region"`
	Country   string   `json:"country"`
	State     string   `json:"state,omitempty"`
	City      string   `json:"city"`
	ASN       int      `json:"asn"`
	Network   string   `json:"network"`
	Tags      []string `json:"tags,omitempty"`
}

// TracerouteResult contains the traceroute data.
type TracerouteResult struct {
	Status      string          `json:"status"`
	ResolvedAddress string      `json:"resolvedAddress"`
	ResolvedHostname string     `json:"resolvedHostname"`
	Hops        []TracerouteHop `json:"hops"`
}

// TracerouteHop represents a single hop in the traceroute.
// Supports both the simple format (resolvedAddress/resolvedHostname/timings)
// and the detailed format with resolvers array.
type TracerouteHop struct {
	// Simple format fields
	ResolvedAddress  string      `json:"resolvedAddress,omitempty"`
	ResolvedHostname string      `json:"resolvedHostname,omitempty"`
	Timings          []HopTiming `json:"timings,omitempty"`

	// Detailed format fields
	Resolvers []HopResolver `json:"resolvers,omitempty"`
}

// HopResolver contains information about a router at this hop.
type HopResolver struct {
	Address  string      `json:"address"`
	Hostname string      `json:"hostname"`
	ASN      uint32      `json:"asn"`
	Network  string      `json:"network"`
	Timings  []HopTiming `json:"timings"`
}

// HopTiming contains RTT information.
type HopTiming struct {
	RTT float64 `json:"rtt"` // Round-trip time in milliseconds
}

// ToHop converts a TracerouteHop to our internal Hop type.
func (th *TracerouteHop) ToHop(ttl int) *hop.Hop {
	h := hop.NewHop(ttl)

	// Handle simple format (resolvedAddress + timings)
	if th.ResolvedAddress != "" {
		ip := net.ParseIP(th.ResolvedAddress)
		if len(th.Timings) == 0 {
			h.AddTimeout()
		} else {
			for _, t := range th.Timings {
				rtt := time.Duration(t.RTT * float64(time.Millisecond))
				h.AddProbe(ip, rtt)
			}
		}
		if th.ResolvedHostname != "" {
			h.SetEnrichment(hop.Enrichment{
				Hostname: hop.CleanText(th.ResolvedHostname),
			})
		}
		return h
	}

	// Handle detailed format with resolvers array
	if len(th.Resolvers) == 0 {
		// Timeout - no responses
		h.AddTimeout()
		return h
	}

	// Process each resolver (may have multiple due to ECMP)
	for _, r := range th.Resolvers {
		ip := net.ParseIP(r.Address)

		// Add probes for each timing
		if len(r.Timings) == 0 {
			h.AddTimeout()
		} else {
			for _, t := range r.Timings {
				rtt := time.Duration(t.RTT * float64(time.Millisecond))
				h.AddProbe(ip, rtt)
			}
		}

		// Set enrichment from first resolver
		if h.Enrichment.ASN == 0 && r.ASN > 0 {
			h.SetEnrichment(hop.Enrichment{
				ASN:      r.ASN,
				ASOrg:    hop.CleanText(r.Network),
				Hostname: hop.CleanText(r.Hostname),
			})
		}
	}

	return h
}

func hopMatchesIP(h *hop.Hop, targetIP net.IP) bool {
	if targetIP == nil {
		return false
	}
	for _, p := range h.Probes {
		if p.IP != nil && p.IP.Equal(targetIP) {
			return true
		}
	}
	return false
}

// ToTraceResult converts a ProbeResult to our internal TraceResult type.
func (pr *ProbeResult) ToTraceResult(target string) *hop.TraceResult {
	result := hop.NewTraceResult(target, pr.Result.ResolvedAddress)
	result.Source = formatProbeLocation(&pr.Probe)
	targetIP := net.ParseIP(pr.Result.ResolvedAddress)

	for i, th := range pr.Result.Hops {
		h := th.ToHop(i + 1)
		result.AddHop(h)

		if hopMatchesIP(h, targetIP) {
			result.ReachedTarget = true
		}
	}

	return result
}

// formatProbeLocation creates a human-readable location string.
func formatProbeLocation(p *ProbeInfo) string {
	parts := []string{}
	if city := hop.CleanText(p.City); city != "" {
		parts = append(parts, city)
	}
	if country := hop.CleanText(p.Country); country != "" {
		parts = append(parts, country)
	}
	if network := hop.CleanText(p.Network); network != "" {
		parts = append(parts, network)
	}
	return strings.Join(parts, ", ")
}

// MTR result types for GlobalPing MTR measurement

// MTRStats contains statistics for an MTR hop.
type MTRStats struct {
	Total int     `json:"total"` // Total packets sent
	Rcv   int     `json:"rcv"`   // Packets received
	Drop  int     `json:"drop"`  // Packets dropped
	Loss  float64 `json:"loss"`  // Loss percentage (0-100)
	Min   float64 `json:"min"`   // Minimum RTT in ms
	Avg   float64 `json:"avg"`   // Average RTT in ms
	Max   float64 `json:"max"`   // Maximum RTT in ms
	StDev float64 `json:"stDev"` // Standard deviation in ms
}

// MTRHopResolver contains information about a router at an MTR hop (legacy format).
type MTRHopResolver struct {
	Address  string   `json:"address"`
	Hostname string   `json:"hostname"`
	ASN      uint32   `json:"asn"`
	Network  string   `json:"network"`
	Stats    MTRStats `json:"stats"`
}

// MTRHop represents a single hop in an MTR result.
// GlobalPing returns hops directly with stats, not nested in resolvers.
type MTRHop struct {
	// Direct format (actual GlobalPing API response)
	ResolvedAddress  string      `json:"resolvedAddress,omitempty"`
	ResolvedHostname string      `json:"resolvedHostname,omitempty"`
	Stats            MTRStats    `json:"stats,omitempty"`
	ASN              []uint32    `json:"asn,omitempty"`
	Timings          []HopTiming `json:"timings,omitempty"`

	// Legacy format (for backwards compatibility with tests)
	Resolvers []MTRHopResolver `json:"resolvers,omitempty"`
}

func addMTRStatsProbes(h *hop.Hop, ip net.IP, timings []HopTiming, stats MTRStats) {
	drops := stats.Drop
	if drops <= 0 {
		received := max(len(timings), stats.Rcv)
		if stats.Total > received {
			drops = stats.Total - received
		}
	}

	if len(timings) > 0 {
		for _, t := range timings {
			rtt := time.Duration(t.RTT * float64(time.Millisecond))
			h.AddProbe(ip, rtt)
		}
		if drops > 0 && stats.Rcv > len(timings) {
			avgRTT := time.Duration(stats.Avg * float64(time.Millisecond))
			for range stats.Rcv - len(timings) {
				h.AddProbe(ip, avgRTT)
			}
		}
		for range drops {
			h.AddTimeout()
		}
		return
	}

	if stats.Rcv > 0 {
		rtt := time.Duration(stats.Avg * float64(time.Millisecond))
		for range stats.Rcv {
			h.AddProbe(ip, rtt)
		}
		for range drops {
			h.AddTimeout()
		}
		return
	}

	if stats.Avg > 0 {
		rtt := time.Duration(stats.Avg * float64(time.Millisecond))
		h.AddProbe(ip, rtt)
		if stats.Drop == 0 && drops == stats.Total && drops > 0 {
			drops--
		}
		for range drops {
			h.AddTimeout()
		}
		return
	}

	if stats.Total > 0 {
		for range stats.Total {
			h.AddTimeout()
		}
		return
	}

	h.AddTimeout()
}

// ToHop converts an MTRHop to our internal Hop type.
func (mh *MTRHop) ToHop(ttl int) *hop.Hop {
	h := hop.NewHop(ttl)

	// Handle direct format (actual GlobalPing API response)
	if mh.ResolvedAddress != "" {
		ip := net.ParseIP(mh.ResolvedAddress)
		addMTRStatsProbes(h, ip, mh.Timings, mh.Stats)

		// Set enrichment
		var asn uint32
		if len(mh.ASN) > 0 {
			asn = mh.ASN[0]
		}
		if asn > 0 || mh.ResolvedHostname != "" {
			h.SetEnrichment(hop.Enrichment{
				ASN:      asn,
				Hostname: hop.CleanText(mh.ResolvedHostname),
			})
		}
		return h
	}

	// Handle legacy format with resolvers array (for tests)
	if len(mh.Resolvers) == 0 {
		h.AddTimeout()
		return h
	}

	for _, r := range mh.Resolvers {
		ip := net.ParseIP(r.Address)
		addMTRStatsProbes(h, ip, nil, r.Stats)

		if h.Enrichment.ASN == 0 && r.ASN > 0 {
			h.SetEnrichment(hop.Enrichment{
				ASN:      r.ASN,
				ASOrg:    hop.CleanText(r.Network),
				Hostname: hop.CleanText(r.Hostname),
			})
		}
	}

	return h
}

// MTRResult contains the MTR measurement data.
type MTRResult struct {
	Status          string   `json:"status"`
	ResolvedAddress string   `json:"resolvedAddress"`
	ResolvedHostname string  `json:"resolvedHostname"`
	Hops            []MTRHop `json:"hops"`
}

// MTRProbeResult contains MTR results from a single probe.
type MTRProbeResult struct {
	Probe  ProbeInfo `json:"probe"`
	Result MTRResult `json:"result"`
}

// ToTraceResult converts an MTRProbeResult to our internal TraceResult type.
func (pr *MTRProbeResult) ToTraceResult(target string) *hop.TraceResult {
	result := hop.NewTraceResult(target, pr.Result.ResolvedAddress)
	result.Source = formatProbeLocation(&pr.Probe)
	targetIP := net.ParseIP(pr.Result.ResolvedAddress)

	for i, mh := range pr.Result.Hops {
		h := mh.ToHop(i + 1)
		result.AddHop(h)

		if hopMatchesIP(h, targetIP) {
			result.ReachedTarget = true
		}
	}

	return result
}

// MTRMeasurementResult contains the full MTR measurement results.
type MTRMeasurementResult struct {
	ID        string           `json:"id"`
	Type      MeasurementType  `json:"type"`
	Status    MeasurementStatus `json:"status"`
	CreatedAt time.Time        `json:"createdAt"`
	UpdatedAt time.Time        `json:"updatedAt"`
	Results   []MTRProbeResult `json:"results"`
}

// Ping measurement types

// PingStats contains statistics for a ping measurement.
type PingStats struct {
	Min   *float64 `json:"min"`   // nullable — null when all packets lost
	Avg   *float64 `json:"avg"`   // nullable
	Max   *float64 `json:"max"`   // nullable
	Total int      `json:"total"`
	Rcv   int      `json:"rcv"`
	Drop  int      `json:"drop"`
	Loss  float64  `json:"loss"` // 0-100
}

// PingTiming contains timing information for a single ping.
type PingTiming struct {
	RTT float64 `json:"rtt"`           // Round-trip time in ms
	TTL int     `json:"ttl,omitempty"` // ICMP only
}

// PingResult contains the ping measurement data from a single probe.
type PingResult struct {
	Status           string       `json:"status"`
	RawOutput        string       `json:"rawOutput"`
	ResolvedAddress  string       `json:"resolvedAddress"`
	ResolvedHostname string       `json:"resolvedHostname"`
	Stats            PingStats    `json:"stats"`
	Timings          []PingTiming `json:"timings"`
}

// PingProbeResult contains ping results from a single probe.
type PingProbeResult struct {
	Probe  ProbeInfo  `json:"probe"`
	Result PingResult `json:"result"`
}

// PingMeasurementResult contains the full ping measurement results.
type PingMeasurementResult struct {
	ID        string            `json:"id"`
	Type      MeasurementType   `json:"type"`
	Status    MeasurementStatus `json:"status"`
	CreatedAt time.Time         `json:"createdAt"`
	UpdatedAt time.Time         `json:"updatedAt"`
	Results   []PingProbeResult `json:"results"`
}

// DNS measurement types

// DNSAnswer represents a single DNS answer record.
type DNSAnswer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   int    `json:"ttl"`
	Class string `json:"class"`
	Value string `json:"value"`
}

// DNSTiming contains timing information for a DNS query.
type DNSTiming struct {
	Total float64 `json:"total"` // Total query time in ms
}

// DNSResult contains the DNS measurement data from a single probe.
type DNSResult struct {
	Status         string      `json:"status"`
	RawOutput      string      `json:"rawOutput"`
	StatusCode     int         `json:"statusCode"`
	StatusCodeName string      `json:"statusCodeName"`
	Resolver       string      `json:"resolver"`
	Answers        []DNSAnswer `json:"answers"`
	Timings        DNSTiming   `json:"timings"`
}

// DNSStatusCodeName returns a human-readable name for a DNS RCODE.
func DNSStatusCodeName(code int) string {
	switch code {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", code)
	}
}

// DNSTraceHop represents a single hop in a DNS delegation trace.
type DNSTraceHop struct {
	Resolver string      `json:"resolver"`
	Answers  []DNSAnswer `json:"answers"`
	Timings  DNSTiming   `json:"timings"`
}

// DNSTraceResult contains the DNS trace measurement data.
type DNSTraceResult struct {
	Status    string        `json:"status"`
	RawOutput string        `json:"rawOutput"`
	Hops      []DNSTraceHop `json:"hops"`
}

// DNSProbeResult contains DNS results from a single probe.
type DNSProbeResult struct {
	Probe  ProbeInfo `json:"probe"`
	Result DNSResult `json:"result"`
}

// DNSMeasurementResult contains the full DNS measurement results.
type DNSMeasurementResult struct {
	ID        string           `json:"id"`
	Type      MeasurementType  `json:"type"`
	Status    MeasurementStatus `json:"status"`
	CreatedAt time.Time        `json:"createdAt"`
	UpdatedAt time.Time        `json:"updatedAt"`
	Results   []DNSProbeResult `json:"results"`
}

func (p *Probe) UnmarshalJSON(data []byte) error {
	type alias Probe
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Version = hop.CleanText(a.Version)
	a.Tags = cleanSlice(a.Tags)
	a.Resolvers = cleanSlice(a.Resolvers)
	*p = Probe(a)
	return nil
}

func (l *ProbeLocation) UnmarshalJSON(data []byte) error {
	type alias ProbeLocation
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Continent = hop.CleanText(a.Continent)
	a.Region = hop.CleanText(a.Region)
	a.Country = hop.CleanText(a.Country)
	a.State = hop.CleanText(a.State)
	a.City = hop.CleanText(a.City)
	a.Network = hop.CleanText(a.Network)
	*l = ProbeLocation(a)
	return nil
}

func (p *ProbeInfo) UnmarshalJSON(data []byte) error {
	type alias ProbeInfo
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Continent = hop.CleanText(a.Continent)
	a.Region = hop.CleanText(a.Region)
	a.Country = hop.CleanText(a.Country)
	a.State = hop.CleanText(a.State)
	a.City = hop.CleanText(a.City)
	a.Network = hop.CleanText(a.Network)
	a.Tags = cleanSlice(a.Tags)
	*p = ProbeInfo(a)
	return nil
}

func (r *TracerouteResult) UnmarshalJSON(data []byte) error {
	type alias TracerouteResult
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Status = hop.CleanText(a.Status)
	a.ResolvedAddress = hop.CleanText(a.ResolvedAddress)
	a.ResolvedHostname = hop.CleanText(a.ResolvedHostname)
	*r = TracerouteResult(a)
	return nil
}

func (h *TracerouteHop) UnmarshalJSON(data []byte) error {
	type alias TracerouteHop
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.ResolvedAddress = hop.CleanText(a.ResolvedAddress)
	a.ResolvedHostname = hop.CleanText(a.ResolvedHostname)
	*h = TracerouteHop(a)
	return nil
}

func (r *HopResolver) UnmarshalJSON(data []byte) error {
	type alias HopResolver
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Address = hop.CleanText(a.Address)
	a.Hostname = hop.CleanText(a.Hostname)
	a.Network = hop.CleanText(a.Network)
	*r = HopResolver(a)
	return nil
}

func (r *MTRResult) UnmarshalJSON(data []byte) error {
	type alias MTRResult
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Status = hop.CleanText(a.Status)
	a.ResolvedAddress = hop.CleanText(a.ResolvedAddress)
	a.ResolvedHostname = hop.CleanText(a.ResolvedHostname)
	*r = MTRResult(a)
	return nil
}

func (h *MTRHop) UnmarshalJSON(data []byte) error {
	type alias MTRHop
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.ResolvedAddress = hop.CleanText(a.ResolvedAddress)
	a.ResolvedHostname = hop.CleanText(a.ResolvedHostname)
	*h = MTRHop(a)
	return nil
}

func (r *MTRHopResolver) UnmarshalJSON(data []byte) error {
	type alias MTRHopResolver
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Address = hop.CleanText(a.Address)
	a.Hostname = hop.CleanText(a.Hostname)
	a.Network = hop.CleanText(a.Network)
	*r = MTRHopResolver(a)
	return nil
}

func (r *PingResult) UnmarshalJSON(data []byte) error {
	type alias PingResult
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Status = hop.CleanText(a.Status)
	a.RawOutput = hop.CleanText(a.RawOutput)
	a.ResolvedAddress = hop.CleanText(a.ResolvedAddress)
	a.ResolvedHostname = hop.CleanText(a.ResolvedHostname)
	*r = PingResult(a)
	return nil
}

func (a *DNSAnswer) UnmarshalJSON(data []byte) error {
	type alias DNSAnswer
	var v alias
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	v.Name = hop.CleanText(v.Name)
	v.Type = hop.CleanText(v.Type)
	v.Class = hop.CleanText(v.Class)
	v.Value = hop.CleanText(v.Value)
	*a = DNSAnswer(v)
	return nil
}

func (h *DNSTraceHop) UnmarshalJSON(data []byte) error {
	type alias DNSTraceHop
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Resolver = hop.CleanText(a.Resolver)
	*h = DNSTraceHop(a)
	return nil
}

func (r *DNSResult) UnmarshalJSON(data []byte) error {
	type alias DNSResult
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Status = hop.CleanText(a.Status)
	a.StatusCodeName = hop.CleanText(a.StatusCodeName)
	a.Resolver = hop.CleanText(a.Resolver)
	if a.Status != "" && a.Status != string(StatusFinished) {
		a.RawOutput = hop.CleanText(a.RawOutput)
	} else {
		a.RawOutput = cleanMultilineText(a.RawOutput)
	}
	*r = DNSResult(a)
	return nil
}

func (r *DNSTraceResult) UnmarshalJSON(data []byte) error {
	type alias DNSTraceResult
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	a.Status = hop.CleanText(a.Status)
	a.RawOutput = cleanMultilineText(a.RawOutput)
	*r = DNSTraceResult(a)
	return nil
}
