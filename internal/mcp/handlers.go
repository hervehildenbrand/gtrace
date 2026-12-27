package mcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/display"
	"github.com/hervehildenbrand/gtrace/internal/enrich"
	"github.com/hervehildenbrand/gtrace/internal/globalping"
	"github.com/hervehildenbrand/gtrace/internal/trace"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"github.com/mark3labs/mcp-go/mcp"
)

const (
	mtrBudget        = 45 * time.Second
	mtrEnrichTimeout = 5 * time.Second
)

// handlers holds shared state for MCP tool handlers.
type handlers struct {
	apiKey              string
	enricher            enrich.EnricherInterface
	enricherOnce        sync.Once
	mtrBudget           time.Duration
	enrichTimeout       time.Duration
	checkPrivileges     func() error
	newLocalTracer      func(*trace.Config) (trace.Tracer, error)
	geoLookup           func(context.Context, net.IP) (*enrich.GeoResult, error)
	newGlobalPingClient func(string) *globalping.Client
}

func (h *handlers) getEnricher() enrich.EnricherInterface {
	h.enricherOnce.Do(func() {
		if h.enricher == nil {
			h.enricher = enrich.NewEnricher()
		}
	})
	return h.enricher
}

func (h *handlers) getMTRBudget() time.Duration {
	if h.mtrBudget > 0 {
		return h.mtrBudget
	}
	return mtrBudget
}

func (h *handlers) getEnrichTimeout() time.Duration {
	if h.enrichTimeout > 0 {
		return h.enrichTimeout
	}
	return mtrEnrichTimeout
}

func (h *handlers) privilegeCheck() error {
	if h.checkPrivileges != nil {
		return h.checkPrivileges()
	}
	return trace.CheckPrivileges()
}

func (h *handlers) createLocalTracer(cfg *trace.Config) (trace.Tracer, error) {
	if h.newLocalTracer != nil {
		return h.newLocalTracer(cfg)
	}
	return trace.NewLocalTracer(cfg)
}

func (h *handlers) lookupGeo(ctx context.Context, ip net.IP) (*enrich.GeoResult, error) {
	if h.geoLookup != nil {
		return h.geoLookup(ctx, ip)
	}
	return enrich.NewGeoLookup().Lookup(ctx, ip)
}

func (h *handlers) globalPingClient() *globalping.Client {
	if h.newGlobalPingClient != nil {
		return h.newGlobalPingClient(h.apiKey)
	}
	return globalping.NewClient(h.apiKey)
}

func validateIPVersion(req mcp.CallToolRequest) error {
	if req.GetBool("ipv4", false) && req.GetBool("ipv6", false) {
		return errors.New("ipv4 and ipv6 are mutually exclusive")
	}
	return nil
}

func applyPortArg(req mcp.CallToolRequest, cfg *trace.Config) {
	if raw, ok := req.GetArguments()["port"]; ok && raw != nil {
		cfg.Port = req.GetInt("port", 0)
		return
	}
	cfg.Port = trace.DefaultPort(cfg.Protocol)
}

// tracerouteConfig builds and validates a trace.Config from MCP traceroute arguments.
func tracerouteConfig(req mcp.CallToolRequest) (*trace.Config, error) {
	cfg := trace.DefaultConfig()
	cfg.PacketsPerHop = 3
	cfg.ProbeSize = 64

	if v := req.GetString("protocol", ""); v != "" {
		cfg.Protocol = trace.Protocol(strings.ToLower(v))
	}
	applyPortArg(req, cfg)
	if v := req.GetInt("max_hops", 0); v > 0 {
		cfg.MaxHops = v
	}
	if v := req.GetString("timeout", ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("invalid timeout: %v", err)
		}
		cfg.Timeout = d
	}
	if v := req.GetInt("packets", 0); v > 0 {
		cfg.PacketsPerHop = v
	}
	cfg.DetectNAT = req.GetBool("detect_nat", false)
	if v := req.GetInt("ecmp_flows", 0); v > 0 {
		cfg.ECMPFlows = v
	}
	cfg.DiscoverMTU = req.GetBool("discover_mtu", false)
	if v := req.GetInt("probe_size", 0); v > 0 {
		cfg.ProbeSize = v
	}
	cfg.Decode = req.GetBool("decode", false)

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %v", err)
	}
	return cfg, nil
}

func (h *handlers) handleListProbes(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	filter := &globalping.ProbeFilter{}

	if v := req.GetString("country", ""); v != "" {
		filter.Country = v
	}
	if v := req.GetString("city", ""); v != "" {
		filter.City = v
	}
	if v := req.GetInt("asn", 0); v > 0 {
		filter.ASN = v
	}
	if v := req.GetString("network", ""); v != "" {
		filter.Network = v
	}
	if v := req.GetString("tag", ""); v != "" {
		filter.Tag = v
	}

	limit := req.GetInt("limit", 20)
	if limit < 1 {
		limit = 20
	}

	client := h.globalPingClient()
	probes, err := client.ListProbes(ctx, filter)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to list probes: %v", err)), nil
	}

	if limit > 0 && len(probes) > limit {
		probes = probes[:limit]
	}

	return probeListResult(probes, req.GetString("format", "text")), nil
}

func (h *handlers) handleTraceroute(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target, err := req.RequireString("target")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	if err := validateIPVersion(req); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	cfg, err := tracerouteConfig(req)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	if err := h.privilegeCheck(); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("traceroute requires root privileges: %v", err)), nil
	}

	af := getAddressFamily(req)
	targetIP, err := trace.ResolveTarget(target, af)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to resolve target: %v", err)), nil
	}

	tracer, err := h.createLocalTracer(cfg)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to create tracer: %v", err)), nil
	}

	result, err := tracer.Trace(ctx, targetIP, nil)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("traceroute failed: %v", err)), nil
	}

	result.Target = target
	result.TargetIP = targetIP.String()
	result.Protocol = string(cfg.Protocol)

	h.getEnricher().EnrichTrace(ctx, result)

	return tracerouteResult(result, req.GetString("format", "text"), req.GetString("view", "table")), nil
}

func (h *handlers) handleMTR(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target, err := req.RequireString("target")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	if err := h.privilegeCheck(); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("MTR requires root privileges: %v", err)), nil
	}

	cfg := trace.DefaultConfig()
	cfg.PacketsPerHop = 1 // MTR-style single probe per cycle

	if v := req.GetString("protocol", ""); v != "" {
		cfg.Protocol = trace.Protocol(strings.ToLower(v))
	}
	applyPortArg(req, cfg)
	if v := req.GetInt("max_hops", 0); v > 0 {
		cfg.MaxHops = v
	}
	if v := req.GetString("timeout", ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("invalid timeout: %v", err)), nil
		}
		cfg.Timeout = d
	}
	if v := req.GetInt("ecmp_flows", 0); v > 0 {
		cfg.ECMPFlows = v
	}
	cfg.Decode = req.GetBool("decode", false)

	cycles := req.GetInt("cycles", 10)
	if cycles < 1 {
		cycles = 10
	}

	interval := 1 * time.Second
	if v := req.GetString("interval", ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("invalid interval: %v", err)), nil
		}
		interval = d
	}

	if err := cfg.Validate(); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid configuration: %v", err)), nil
	}

	targetIP, err := trace.ResolveTarget(target, trace.AddressFamilyAuto)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to resolve target: %v", err)), nil
	}

	tracer, err := h.createLocalTracer(cfg)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("failed to create tracer: %v", err)), nil
	}

	ct := trace.NewContinuousTracer(cfg, tracer, interval)
	ct.Cycles = cycles
	stats := make(map[int]*display.HopStats)
	completedCycles := 0
	reached := false

	probeCallback := func(pr trace.ProbeResult) {
		s, ok := stats[pr.TTL]
		if !ok {
			s = display.NewHopStats(pr.TTL)
			stats[pr.TTL] = s
		}
		if pr.Timeout {
			s.AddTimeout()
		} else {
			s.AddProbe(pr.IP, pr.RTT)
			// Track ICMP type/code for code reporting
			if pr.ICMPType != 0 {
				s.LastICMPType = pr.ICMPType
				s.LastICMPCode = pr.ICMPCode
			}
			// Track TTL manipulation
			if pr.OriginalTTL >= 0 && pr.OriginalTTL != 0 && pr.OriginalTTL != 1 {
				s.TTLManipulated = true
			}
			// Track ECMP flow paths
			if pr.FlowID > 0 && pr.IP != nil {
				ipStr := pr.IP.String()
				if s.FlowPaths[pr.FlowID] == nil {
					s.FlowPaths[pr.FlowID] = make(map[string]int)
				}
				s.FlowPaths[pr.FlowID][ipStr]++
			}
		}
		if len(pr.MPLS) > 0 {
			s.SetMPLS(pr.MPLS)
		}
		// Track TransportInfo for decode mode
		if pr.TransportInfo != nil {
			s.LastTransportInfo = pr.TransportInfo
		}
	}

	cycleCallback := func(cycle int, cycleReached bool) {
		completedCycles = cycle
		reached = cycleReached
	}

	budget := h.getMTRBudget()
	runCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	truncated := false
	err = ct.Run(runCtx, targetIP, probeCallback, cycleCallback)
	if err != nil {
		if ctx.Err() != nil {
			return mcp.NewToolResultError(fmt.Sprintf("MTR cancelled: %v", ctx.Err())), nil
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			truncated = true
		} else {
			return mcp.NewToolResultError(fmt.Sprintf("MTR failed: %v", err)), nil
		}
	}

	// Post-process: rate-limit detection and ECMP classification
	updateMCPRateLimitFlags(stats)
	updateMCPECMPClassification(stats)

	// Enrich unique hop IPs concurrently using the shared enricher with a bounded timeout.
	enrichCtx, enrichCancel := context.WithTimeout(ctx, h.getEnrichTimeout())
	defer enrichCancel()
	enrichMTRStats(enrichCtx, h.getEnricher(), stats)

	meta := mtrMeta{
		target:          target,
		targetIP:        targetIP,
		completedCycles: completedCycles,
		requestedCycles: cycles,
		reached:         reached,
		truncated:       truncated,
		budget:          budget,
	}
	return mtrResult(stats, meta, req.GetString("format", "text")), nil
}

// enrichMTRStats enriches unique primary and ECMP IPs concurrently, respecting ctx.
func enrichMTRStats(ctx context.Context, enricher enrich.EnricherInterface, stats map[int]*display.HopStats) {
	unique := make(map[string]net.IP)
	for _, s := range stats {
		if ip := s.PrimaryIP(); ip != nil {
			unique[ip.String()] = ip
		}
		if s.HasECMP() {
			for _, ipInfo := range s.SortedIPs() {
				if ipInfo.IP != nil {
					unique[ipInfo.IP.String()] = ipInfo.IP
				}
			}
		}
	}
	if len(unique) == 0 {
		return
	}

	results := make(map[string]hop.Enrichment, len(unique))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)

	for key, ip := range unique {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(key string, ip net.IP) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			e, err := enricher.EnrichIP(ctx, ip)
			if err == nil && e != nil {
				mu.Lock()
				results[key] = *e
				mu.Unlock()
			}
		}(key, ip)
	}
	wg.Wait()

	for _, s := range stats {
		if ip := s.PrimaryIP(); ip != nil {
			if e, ok := results[ip.String()]; ok {
				s.SetEnrichment(e)
			}
		}
		if s.HasECMP() {
			for _, ipInfo := range s.SortedIPs() {
				if ipInfo.IP == nil {
					continue
				}
				if ie, ok := results[ipInfo.IP.String()]; ok {
					s.SetIPEnrichment(ipInfo.IP, ie)
				}
			}
		}
	}
}

func (h *handlers) handleGlobalPing(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target, err := req.RequireString("target")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	from, err := req.RequireString("from")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	locations, err := globalping.ParseLocationStrings(from)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid from location: %v", err)), nil
	}
	if len(locations) == 0 {
		return mcp.NewToolResultError("no valid locations provided"), nil
	}

	if err := validateIPVersion(req); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	ipVersion := 0
	if req.GetBool("ipv4", false) {
		ipVersion = 4
	} else if req.GetBool("ipv6", false) {
		ipVersion = 6
	}
	opts, err := globalping.BuildOptions(
		globalping.MeasurementTypeMTR,
		target,
		req.GetString("protocol", ""),
		req.GetInt("port", 0),
		0,
		ipVersion,
	)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	measReq := &globalping.MeasurementRequest{
		Type:      globalping.MeasurementTypeMTR,
		Target:    target,
		Locations: locations,
		Options:   opts,
	}

	if err := measReq.Validate(); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid request: %v", err)), nil
	}

	client := h.globalPingClient()
	result, err := client.RunMTRMeasurement(ctx, measReq)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("GlobalPing measurement failed: %v", err)), nil
	}

	protocol := opts.Protocol
	if protocol == "" {
		protocol = "ICMP"
	}

	var probeResults []*globalPingProbeResult
	for _, pr := range result.Results {
		tr := pr.ToTraceResult(target)
		tr.Protocol = protocol
		probeResults = append(probeResults, &globalPingProbeResult{
			probe: probeInfo{
				City:    pr.Probe.City,
				Country: pr.Probe.Country,
				ASN:     pr.Probe.ASN,
				Network: pr.Probe.Network,
			},
			trace: tr,
		})
	}

	return globalPingResult(probeResults, req.GetString("format", "text"), req.GetString("view", "table")), nil
}

func (h *handlers) handlePing(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target, err := req.RequireString("target")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	from, err := req.RequireString("from")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	locations, err := globalping.ParseLocationStrings(from)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid from location: %v", err)), nil
	}
	if len(locations) == 0 {
		return mcp.NewToolResultError("no valid locations provided"), nil
	}

	if err := validateIPVersion(req); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	ipVersion := 0
	if req.GetBool("ipv4", false) {
		ipVersion = 4
	} else if req.GetBool("ipv6", false) {
		ipVersion = 6
	}
	opts, err := globalping.BuildOptions(
		globalping.MeasurementTypePing,
		target,
		req.GetString("protocol", ""),
		req.GetInt("port", 0),
		req.GetInt("packets", 0),
		ipVersion,
	)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	measReq := &globalping.MeasurementRequest{
		Type:      globalping.MeasurementTypePing,
		Target:    target,
		Locations: locations,
		Options:   opts,
	}

	if err := measReq.Validate(); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid request: %v", err)), nil
	}

	client := h.globalPingClient()
	result, err := client.RunPingMeasurement(ctx, measReq)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("ping measurement failed: %v", err)), nil
	}

	return pingResult(result.Results, target, req.GetString("format", "text")), nil
}

func (h *handlers) handleDNS(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target, err := req.RequireString("target")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	from, err := req.RequireString("from")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	locations, err := globalping.ParseLocationStrings(from)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid from location: %v", err)), nil
	}
	if len(locations) == 0 {
		return mcp.NewToolResultError("no valid locations provided"), nil
	}

	if err := validateIPVersion(req); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	ipVersion := 0
	if req.GetBool("ipv4", false) {
		ipVersion = 4
	} else if req.GetBool("ipv6", false) {
		ipVersion = 6
	}
	protocol := req.GetString("protocol", "")
	if strings.TrimSpace(protocol) == "" {
		protocol = "udp"
	}
	opts, err := globalping.BuildOptions(
		globalping.MeasurementTypeDNS,
		target,
		protocol,
		req.GetInt("port", 0),
		0,
		ipVersion,
	)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if v := req.GetString("query_type", ""); v != "" {
		opts.Query = &globalping.DNSQuery{Type: strings.ToUpper(v)}
	}
	if err := globalping.SetDNSResolver(&opts, req.GetString("resolver", ""), ipVersion); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	opts.Trace = req.GetBool("trace", false)

	measReq := &globalping.MeasurementRequest{
		Type:      globalping.MeasurementTypeDNS,
		Target:    target,
		Locations: locations,
		Options:   opts,
	}

	if err := measReq.Validate(); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid request: %v", err)), nil
	}

	client := h.globalPingClient()
	result, err := client.RunDNSMeasurement(ctx, measReq)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("DNS measurement failed: %v", err)), nil
	}

	return dnsResult(result.Results, target, opts.Trace, req.GetString("format", "text")), nil
}

func (h *handlers) handleASNLookup(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ipStr, err := req.RequireString("ip")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid IP address: %s", ipStr)), nil
	}

	lookup := enrich.NewASNLookup()
	result, err := lookup.Lookup(ctx, ip)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("ASN lookup failed: %v", err)), nil
	}

	return asnResult(result, req.GetString("format", "text")), nil
}

func (h *handlers) handleGeoLookup(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ipStr, err := req.RequireString("ip")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid IP address: %s", ipStr)), nil
	}

	if enrich.IsPrivateIP(ip) {
		return mcp.NewToolResultError("no geolocation data for private IP"), nil
	}

	result, err := h.lookupGeo(ctx, ip)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("geo lookup failed: %v", err)), nil
	}
	if result == nil || result.IsEmpty() {
		return mcp.NewToolResultError(fmt.Sprintf("no geolocation data found for %s", ipStr)), nil
	}

	return geoResult(result, req.GetString("format", "text")), nil
}

func (h *handlers) handleReverseDNS(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ipStr, err := req.RequireString("ip")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid IP address: %s", ipStr)), nil
	}

	lookup := enrich.NewRDNSLookup()
	hostname, err := lookup.Lookup(ctx, ip)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("reverse DNS lookup failed: %v", err)), nil
	}

	return rdnsResult(ipStr, hostname, req.GetString("format", "text")), nil
}

// getAddressFamily determines the address family from ipv4/ipv6 flags.
func getAddressFamily(req mcp.CallToolRequest) trace.AddressFamily {
	if req.GetBool("ipv4", false) {
		return trace.AddressFamilyIPv4
	}
	if req.GetBool("ipv6", false) {
		return trace.AddressFamilyIPv6
	}
	return trace.AddressFamilyAuto
}

// updateMCPRateLimitFlags detects ICMP rate-limiting in MTR stats.
// A hop is rate-limited if its loss is >10% but downstream hops have
// significantly lower loss (difference >15%).
func updateMCPRateLimitFlags(stats map[int]*display.HopStats) {
	maxTTL := 0
	for ttl, s := range stats {
		if s.Recv > 0 && ttl > maxTTL {
			maxTTL = ttl
		}
	}

	for ttl, s := range stats {
		loss := s.LossPercent()
		if loss <= 10 {
			s.RateLimited = false
			continue
		}

		var downstreamLoss float64
		var count int
		for t := ttl + 1; t <= maxTTL; t++ {
			ds, ok := stats[t]
			if !ok || ds.Recv == 0 {
				continue
			}
			downstreamLoss += ds.LossPercent()
			count++
		}

		if count == 0 {
			s.RateLimited = false
			continue
		}

		avgDownstream := downstreamLoss / float64(count)
		s.RateLimited = (loss - avgDownstream) > 15
	}
}

// updateMCPECMPClassification classifies ECMP type for all hops.
func updateMCPECMPClassification(stats map[int]*display.HopStats) {
	for _, s := range stats {
		if s.HasECMP() && len(s.FlowPaths) > 0 {
			s.ECMPClassified = classifyMCPECMP(s.FlowPaths)
		}
	}
}

// classifyMCPECMP determines if ECMP is per-flow or per-packet.
func classifyMCPECMP(flowPaths map[int]map[string]int) string {
	if len(flowPaths) == 0 {
		return ""
	}

	// If any single flow hits multiple IPs, it's per-packet
	for _, ipCounts := range flowPaths {
		if len(ipCounts) > 1 {
			return "per_packet"
		}
	}

	// If different flows hit different IPs, it's per-flow
	allIPs := make(map[string]bool)
	for _, ipCounts := range flowPaths {
		for ip := range ipCounts {
			allIPs[ip] = true
		}
	}

	if len(allIPs) > 1 && len(flowPaths) > 1 {
		return "per_flow"
	}

	return ""
}
