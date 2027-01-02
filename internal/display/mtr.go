package display

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/enrich"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// MTROptions configures display and metadata for live MTR views.
type MTROptions struct {
	Protocol    string
	Port        int
	DiscoverMTU bool
	DetectNAT   bool
	ECMPFlows   int
	Width       int
	Height      int
	NoColor     bool
}

// ProbeResultMsg is sent when a probe result is received.
type ProbeResultMsg struct {
	TTL           int
	IP            net.IP
	RTT           time.Duration
	Timeout       bool
	MPLS          []hop.MPLSLabel
	Enrichment    hop.Enrichment
	ICMPType      int
	ICMPCode      int
	OriginalTTL   int                // -1 = not set
	FlowID        int                // ECMP flow identifier (0 = not tracked)
	TransportInfo *hop.TransportInfo // Decoded transport header info (nil if --decode not used)
	MTU           int                // Discovered MTU at this hop
	MTUBlackhole  bool               // Hop silently drops oversized packets (no ICMP error)
	NAT           bool               // NAT detected at this hop
}

// EnrichmentMsg delivers asynchronous enrichment data for a single IP.
type EnrichmentMsg struct {
	IP         string
	Enrichment hop.Enrichment
}

// CycleCompleteMsg is sent when a trace cycle completes.
type CycleCompleteMsg struct {
	Cycle   int
	Reached bool
}

// TickMsg is sent periodically to refresh the display.
type TickMsg struct{}

// RunDoneMsg is sent when a tracer goroutine finishes.
type RunDoneMsg struct {
	TargetIndex int
	Err         error
}

// DisplayMode controls how hosts are shown in the display.
type DisplayMode int

const (
	// DisplayModeHostname shows hostname when available, else IP (default).
	DisplayModeHostname DisplayMode = iota
	// DisplayModeIP shows IP address only.
	DisplayModeIP
	// DisplayModeBoth shows IP with hostname in parentheses.
	DisplayModeBoth
)

const defaultMTRWidth = 108

// MTRModel holds state and responsive rendering for single-target live MTR.
type MTRModel struct {
	mu              sync.RWMutex
	target          string
	targetIP        string
	opts            MTROptions
	stats           map[int]*HopStats         // Keyed by TTL
	enrichments     map[string]hop.Enrichment // Cached enrichment per IP across resets
	maxTTL          int                       // Highest TTL seen
	cycles          int
	cycleOffset     int
	lastTracerCycle int
	running         bool
	paused          bool
	pausedAtomic    *atomic.Bool
	completed       bool
	err             error
	interval        time.Duration
	startTime       time.Time
	width           int
	height          int
	displayMode     DisplayMode // Toggle between hostname/IP/both display
	showECMP        bool        // Toggle ECMP sub-row expansion
	showHelp        bool        // Toggle inline keyboard/legend help overlay
	isIPv6          bool        // Track if target is IPv6
}

// NewMTRModel creates a new MTR model with default options.
func NewMTRModel(target, targetIP string) *MTRModel {
	return NewMTRModelWithOptions(target, targetIP, MTROptions{})
}

// NewMTRModelWithOptions creates a new MTR model configured by opts.
func NewMTRModelWithOptions(target, targetIP string, opts MTROptions) *MTRModel {
	return &MTRModel{
		target:      target,
		targetIP:    targetIP,
		opts:        opts,
		stats:       make(map[int]*HopStats),
		enrichments: make(map[string]hop.Enrichment),
		running:     true,
		paused:      false,
		interval:    time.Second,
		startTime:   time.Now(),
		width:       opts.Width,
		height:      opts.Height,
		displayMode: DisplayModeHostname,
		isIPv6:      strings.Contains(targetIP, ":"),
	}
}

// HandleEvent processes a single UI, resize, probe, or lifecycle event.
// It returns true when the live loop should exit.
func (m *MTRModel) HandleEvent(ev Event) (quit bool) {
	switch msg := ev.(type) {
	case KeyEvent:
		switch msg.Key {
		case "q", "ctrl+c":
			m.mu.Lock()
			m.running = false
			m.showHelp = false
			m.mu.Unlock()
			return true
		case "?", "h":
			m.mu.Lock()
			m.showHelp = !m.showHelp
			m.mu.Unlock()
		case "esc":
			m.mu.Lock()
			if m.showHelp {
				m.showHelp = false
			}
			m.mu.Unlock()
		case "p":
			m.mu.Lock()
			if !m.showHelp {
				m.paused = !m.paused
				if m.pausedAtomic != nil {
					m.pausedAtomic.Store(m.paused)
				}
			}
			m.mu.Unlock()
		case "r":
			m.mu.Lock()
			if !m.showHelp {
				m.resetLocked()
			}
			m.mu.Unlock()
		case "n":
			m.mu.Lock()
			if !m.showHelp {
				m.displayMode = (m.displayMode + 1) % 3
			}
			m.mu.Unlock()
		case "e":
			m.mu.Lock()
			if !m.showHelp {
				m.showECMP = !m.showECMP
			}
			m.mu.Unlock()
		}

	case ResizeEvent:
		m.mu.Lock()
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		m.mu.Unlock()

	case ProbeResultMsg:
		m.handleProbeResult(msg)

	case EnrichmentMsg:
		m.handleEnrichment(msg)

	case CycleCompleteMsg:
		m.mu.Lock()
		m.applyCycleCompleteLocked(msg.Cycle)
		m.updateRateLimitFlags()
		m.updateECMPClassification()
		m.mu.Unlock()

	case RunDoneMsg:
		m.mu.Lock()
		wasRunning := m.running
		m.running = false
		m.showHelp = false
		m.err = msg.Err
		m.completed = wasRunning && msg.Err == nil
		m.mu.Unlock()
		return true

	case TickMsg:
		// Refresh view on next render tick.
	}

	return false
}

// Completed reports whether the trace finished cleanly without user quit or error.
func (m *MTRModel) Completed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.completed
}

// Err returns the terminal error delivered by RunDoneMsg, if any.
func (m *MTRModel) Err() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.err
}

// handleProbeResult processes a probe result message.
func (m *MTRModel) handleProbeResult(msg ProbeResultMsg) {
	m.mu.Lock()
	defer m.mu.Unlock()

	stats, ok := m.stats[msg.TTL]
	if !ok {
		stats = NewHopStats(msg.TTL)
		m.stats[msg.TTL] = stats
	}

	if msg.TTL > m.maxTTL {
		m.maxTTL = msg.TTL
	}

	// Update MTU and NAT even on timeout hops (EMSGSIZE can produce all-timeout hops with MTU set).
	if msg.MTU > 0 {
		stats.MTU = msg.MTU
		stats.MTUBlackhole = msg.MTUBlackhole
	}
	if msg.NAT {
		stats.NAT = true
	}

	if msg.Timeout {
		stats.AddTimeout()
	} else {
		stats.AddProbe(msg.IP, msg.RTT)

		if msg.ICMPType != 0 {
			stats.LastICMPType = msg.ICMPType
			stats.LastICMPCode = msg.ICMPCode
		}

		if msg.OriginalTTL >= 0 && msg.OriginalTTL != 0 && msg.OriginalTTL != 1 {
			stats.TTLManipulated = true
		}

		if msg.FlowID > 0 && msg.IP != nil {
			ipStr := msg.IP.String()
			if stats.FlowPaths[msg.FlowID] == nil {
				stats.FlowPaths[msg.FlowID] = make(map[string]int)
			}
			stats.FlowPaths[msg.FlowID][ipStr]++
		}

		if msg.IP != nil {
			ipStr := msg.IP.String()
			if msg.Enrichment != (hop.Enrichment{}) {
				m.enrichments[ipStr] = msg.Enrichment
				setHopIPEnrichment(stats, msg.IP, ipStr, msg.Enrichment)
			} else if cached, ok := m.enrichments[ipStr]; ok {
				setHopIPEnrichment(stats, msg.IP, ipStr, cached)
			}
		}

		if len(msg.MPLS) > 0 {
			stats.SetMPLS(msg.MPLS)
		}

		if msg.TransportInfo != nil {
			stats.LastTransportInfo = msg.TransportInfo
		}
	}
}

// setHopIPEnrichment records per-IP enrichment and only updates legacy Enrichment
// for the hop's current primary IP so secondary IPs cannot clobber the primary row.
func setHopIPEnrichment(s *HopStats, ip net.IP, ipStr string, e hop.Enrichment) {
	if s == nil || ip == nil {
		return
	}
	s.IPEnrichments[ipStr] = e
	if primary := s.PrimaryIP(); primary != nil && primary.Equal(ip) {
		s.Enrichment = e
	}
}

// handleEnrichment caches enrichment for an IP and applies it to matching hop stats.
func (m *MTRModel) handleEnrichment(msg EnrichmentMsg) {
	if msg.IP == "" || msg.Enrichment == (hop.Enrichment{}) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.enrichments[msg.IP] = msg.Enrichment
	ip := net.ParseIP(msg.IP)
	for _, s := range m.stats {
		if _, seen := s.IPCounts[msg.IP]; seen {
			setHopIPEnrichment(s, ip, msg.IP, msg.Enrichment)
		}
	}
}

func (m *MTRModel) paletteLocked() Palette {
	if m.opts.NoColor {
		return NewPalette(false)
	}
	return DefaultPalette()
}

func (m *MTRModel) colorsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.paletteLocked().Enabled
}

func (m *MTRModel) effectiveWidthLocked() int {
	w := m.width
	if w <= 0 {
		w = defaultMTRWidth
	}
	if w < minTermWidth {
		w = minTermWidth
	}
	return w
}

func (m *MTRModel) metaSummaryLocked() string {
	proto := strings.ToUpper(m.opts.Protocol)
	if proto == "" {
		proto = "ICMP"
	}
	if (proto == "TCP" || proto == "UDP") && m.opts.Port > 0 {
		proto = fmt.Sprintf("%s:%d", proto, m.opts.Port)
	}
	family := "IPv4"
	if m.isIPv6 {
		family = "IPv6"
	}
	parts := []string{proto, family}
	if m.opts.DiscoverMTU {
		parts = append(parts, "MTU")
	}
	if m.opts.DetectNAT {
		parts = append(parts, "NAT")
	}
	if m.opts.ECMPFlows > 0 {
		parts = append(parts, fmt.Sprintf("ECMP:%d", m.opts.ECMPFlows))
	}
	return strings.Join(parts, " · ")
}

func (m *MTRModel) statusBadgeLocked(p Palette) (plain, styled string) {
	if m.running {
		if m.paused {
			return "⏸ paused", p.Yellow("⏸ paused")
		}
		return "● live", p.Green("● live")
	}
	if m.err != nil {
		return "✕ error", p.Red("✕ error")
	}
	if m.completed {
		return "✓ done", p.Green("✓ done")
	}
	return "■ stopped", p.Dim("■ stopped")
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func (m *MTRModel) renderHeaderLocked(p Palette, w int, hopCount int) string {
	targetPlain := m.target
	targetStyled := p.Cyan(m.target)
	if m.targetIP != "" && m.target != m.targetIP {
		targetPlain = fmt.Sprintf("%s (%s)", m.target, m.targetIP)
		targetStyled = m.target + " " + p.Cyan("("+m.targetIP+")")
	}

	meta := m.metaSummaryLocked()
	leftPlain := fmt.Sprintf("gtrace  %s  %s", targetPlain, meta)
	leftStyled := p.Bold("gtrace") + "  " + targetStyled + "  " + p.Dim(meta)

	elapsed := int(time.Since(m.startTime).Seconds())
	if elapsed < 0 {
		elapsed = 0
	}
	statusPlain, statusStyled := m.statusBadgeLocked(p)
	statsPlain := fmt.Sprintf("%s · %s · %ds", pluralize(m.cycles, "cycle", "cycles"), pluralize(hopCount, "hop", "hops"), elapsed)
	rightPlain := statusPlain + "  " + statsPlain
	rightStyled := statusStyled + "  " + p.Dim(statsPlain)

	if DisplayWidth(leftPlain)+2+DisplayWidth(rightPlain) <= w {
		return RenderHeader(p, leftPlain, leftStyled, rightPlain, rightStyled, w)
	}

	// Compact header for narrow terminals.
	compactLeftPlain := fmt.Sprintf("gtrace  %s", targetPlain)
	compactLeftStyled := p.Bold("gtrace") + "  " + targetStyled
	compactStats := fmt.Sprintf("%dc · %dh · %ds", m.cycles, hopCount, elapsed)
	compactRightPlain := statusPlain + " · " + compactStats
	compactRightStyled := statusStyled + p.Dim(" · "+compactStats)
	return RenderHeader(p, compactLeftPlain, compactLeftStyled, compactRightPlain, compactRightStyled, w)
}

// View renders the responsive single-target MTR table.
func (m *MTRModel) View() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p := m.paletteLocked()
	w := m.effectiveWidthLocked()
	orderedStats := m.getOrderedStatsLocked()
	targetIP := net.ParseIP(m.targetIP)

	var lines []string
	lines = append(lines, m.renderHeaderLocked(p, w, len(orderedStats)))
	lines = append(lines, p.Rule(w))

	if m.showHelp && m.running {
		lines = append(lines, renderMTRHelpLines(p, w, false)...)
		lines = append(lines, p.Rule(w))
		lines = append(lines, renderHelpFooter(p, w))
		return strings.Join(lines, "\n")
	}

	tier := m.layoutForWidth(w)
	lines = append(lines, m.renderColumnHeader(p, tier))

	for _, stats := range orderedStats {
		lines = append(lines, m.renderHopRowLocked(p, stats, targetIP, tier))
		if m.showECMP && stats.HasECMP() {
			lines = append(lines, m.renderECMPSubRowsLocked(p, stats, w)...)
		}
	}

	lines = append(lines, p.Rule(w))
	if m.running {
		lines = append(lines, m.renderFooterLocked(p, w))
	}

	return strings.Join(lines, "\n")
}

type mtrTier int

const (
	mtrTierNarrow mtrTier = iota
	mtrTierStandard
	mtrTierWide
)

type mtrLayout struct {
	tier      mtrTier
	width     int
	hostW     int
	asnW      int
	netW      int
	locW      int
	notesW    int
	showTrend bool
}

func (m *MTRModel) layoutForWidth(w int) mtrLayout {
	switch {
	case w < 96:
		// #(2)+2+Host+1+Loss%(6)+1+Snt(4)+1+Avg(6)+1+Last(6)+1+Trend(10) = 41 fixed
		if w >= 53 {
			return mtrLayout{
				tier:      mtrTierNarrow,
				width:     w,
				hostW:     w - 41,
				showTrend: true,
			}
		}
		hostW := w - 30
		if hostW < 8 {
			hostW = 8
		}
		return mtrLayout{
			tier:      mtrTierNarrow,
			width:     w,
			hostW:     hostW,
			showTrend: false,
		}

	case w >= 136:
		// #(2)+2+Host+1+Network(19)+1+Location(14)+1+Loss%(6)+1+Snt(4)+1+Best(6)+1+Avg(6)+1+Wrst(6)+1+Last(6)+1+StDv(5)+1+Trend(10)+1+Notes = 97 fixed
		const netW, locW = 19, 14
		avail := w - 97
		notesW := avail * 32 / 100
		if notesW < 13 {
			notesW = 13
		}
		if notesW > 28 {
			notesW = 28
		}
		hostW := avail - notesW
		return mtrLayout{
			tier:      mtrTierWide,
			width:     w,
			hostW:     hostW,
			netW:      netW,
			locW:      locW,
			notesW:    notesW,
			showTrend: true,
		}

	default:
		// Standard 96-135: #(2)+2+Host+1+ASN(8)+1+Loss%(6)+1+Snt(4)+1+Best(6)+1+Avg(6)+1+Wrst(6)+1+Last(6)+1+StDv(5)+1+Trend(10)+1+Notes = 71 fixed
		const asnW = 8
		avail := w - 71
		notesW := avail * 38 / 100
		if notesW < 11 {
			notesW = 11
		}
		if notesW > 22 {
			notesW = 22
		}
		hostW := avail - notesW
		return mtrLayout{
			tier:      mtrTierStandard,
			width:     w,
			hostW:     hostW,
			asnW:      asnW,
			notesW:    notesW,
			showTrend: true,
		}
	}
}

func (m *MTRModel) renderColumnHeader(p Palette, l mtrLayout) string {
	var hdr string
	switch l.tier {
	case mtrTierNarrow:
		if l.showTrend {
			hdr = fmt.Sprintf("%2s  %s %6s %4s %6s %6s %s",
				"#", FitTextEllipsis("Host", l.hostW), "Loss%", "Snt", "Avg", "Last", FitTextEllipsis("Trend", 10))
		} else {
			hdr = fmt.Sprintf("%2s  %s %6s %4s %6s %6s",
				"#", FitTextEllipsis("Host", l.hostW), "Loss%", "Snt", "Avg", "Last")
		}
	case mtrTierWide:
		hdr = fmt.Sprintf("%2s  %s %s %s %6s %4s %6s %6s %6s %6s %5s %s %s",
			"#",
			FitTextEllipsis("Host", l.hostW),
			FitTextEllipsis("Network", l.netW),
			FitTextEllipsis("Location", l.locW),
			"Loss%", "Snt", "Best", "Avg", "Wrst", "Last", "StDv",
			FitTextEllipsis("Trend", 10), "Notes")
	default:
		hdr = fmt.Sprintf("%2s  %s %s %6s %4s %6s %6s %6s %6s %5s %s %s",
			"#",
			FitTextEllipsis("Host", l.hostW),
			FitTextEllipsis("ASN", l.asnW),
			"Loss%", "Snt", "Best", "Avg", "Wrst", "Last", "StDv",
			FitTextEllipsis("Trend", 10), "Notes")
	}
	return p.Dim(clipANSILine(hdr, l.width))
}

func formatMTRRTT(p Palette, d time.Duration, colWidth int) string {
	if d <= 0 {
		return p.Dim(fmt.Sprintf("%*s", colWidth, "—"))
	}
	ms := float64(d) / float64(time.Millisecond)
	var txt string
	if ms >= 1000 {
		txt = fmt.Sprintf("%*.0f", colWidth, ms)
	} else {
		txt = fmt.Sprintf("%*.1f", colWidth, ms)
	}
	return p.StyleRTT(d, txt)
}

func formatMTRStdDev(p Palette, d time.Duration, colWidth int) string {
	if d <= 0 {
		return p.Dim(fmt.Sprintf("%*s", colWidth, "—"))
	}
	ms := float64(d) / float64(time.Millisecond)
	if ms >= 1000 {
		return p.Dim(fmt.Sprintf("%*.0f", colWidth, ms))
	}
	return p.Dim(fmt.Sprintf("%*.1f", colWidth, ms))
}

func formatHostForMode(ip net.IP, e hop.Enrichment, mode DisplayMode) (text string, isIPOnly bool) {
	if ip == nil {
		return "no response", false
	}
	ipStr := ip.String()
	switch mode {
	case DisplayModeIP:
		return ipStr, true
	case DisplayModeBoth:
		if e.Hostname != "" && e.Hostname != ipStr {
			return ipStr + " (" + e.Hostname + ")", false
		}
		return ipStr, true
	default:
		if e.Hostname != "" {
			return e.Hostname, false
		}
		return ipStr, true
	}
}

func formatASNCell(p Palette, ip net.IP, e hop.Enrichment, width int) string {
	if ip == nil {
		return strings.Repeat(" ", width)
	}
	if e.ASN > 0 {
		return p.Dim(FitTextEllipsis(fmt.Sprintf("AS%d", e.ASN), width))
	}
	if enrich.IsPrivateIP(ip) {
		return p.Dim(FitTextEllipsis("priv", width))
	}
	return strings.Repeat(" ", width)
}

func formatNetworkCell(p Palette, ip net.IP, e hop.Enrichment, width int) string {
	if ip == nil {
		return strings.Repeat(" ", width)
	}
	if e.ASN > 0 {
		asnTag := fmt.Sprintf("AS%d", e.ASN)
		if e.ASOrg == "" {
			return p.Cyan(FitTextEllipsis(asnTag, width))
		}
		asnCol := 8
		if len(asnTag) >= asnCol {
			asnCol = len(asnTag) + 1
		}
		if asnCol >= width {
			return p.Cyan(FitTextEllipsis(asnTag, width))
		}
		return p.Cyan(FitTextEllipsis(asnTag, asnCol)) + p.Dim(FitTextEllipsis(e.ASOrg, width-asnCol))
	}
	if enrich.IsPrivateIP(ip) {
		return p.Dim(FitTextEllipsis("Private", width))
	}
	return strings.Repeat(" ", width)
}

func formatLocationCell(p Palette, ip net.IP, e hop.Enrichment, width int) string {
	if ip == nil {
		return strings.Repeat(" ", width)
	}
	switch {
	case e.IX != "":
		return p.Dim(FitTextEllipsis(e.IX, width))
	case e.City != "" && e.Country != "":
		return p.Dim(FitTextEllipsis(e.City+", "+e.Country, width))
	case e.Country != "":
		return p.Dim(FitTextEllipsis(e.Country, width))
	case enrich.IsPrivateIP(ip):
		return p.Dim(FitTextEllipsis("Local", width))
	default:
		return strings.Repeat(" ", width)
	}
}

func buildHopNotes(stats *HopStats) []string {
	var tags []string
	if stats.TTLManipulated {
		tags = append(tags, "^TTL")
	}
	if stats.LastICMPType == 3 {
		ind := strings.Trim(hop.DecodeUnreach(stats.LastIP, stats.LastICMPCode).Indicator, "[]")
		if ind != "" {
			tags = append(tags, ind)
		}
	}
	if stats.HasRouteFlap() {
		tags = append(tags, "FLAP")
	}
	if stats.RateLimited {
		tags = append(tags, "RL?")
	}
	if len(stats.MPLS) > 0 {
		tags = append(tags, "MPLS")
	}
	if stats.NAT {
		tags = append(tags, "NAT")
	}
	if stats.MTU > 0 {
		if stats.MTUBlackhole {
			tags = append(tags, fmt.Sprintf("MTU %d!", stats.MTU))
		} else {
			tags = append(tags, fmt.Sprintf("MTU %d", stats.MTU))
		}
	}
	if stats.HasECMP() {
		switch stats.ECMPClassified {
		case "per_flow":
			tags = append(tags, fmt.Sprintf("ECMP×%d/F", stats.UniqueIPCount()))
		case "per_packet":
			tags = append(tags, fmt.Sprintf("ECMP×%d/P", stats.UniqueIPCount()))
		default:
			tags = append(tags, fmt.Sprintf("ECMP×%d", stats.UniqueIPCount()))
		}
	}
	if stats.LastTransportInfo != nil {
		ti := stats.LastTransportInfo
		if ti.DSCP != 0 {
			tags = append(tags, fmt.Sprintf("DSCP %d", ti.DSCP))
		}
		if ti.DF {
			tags = append(tags, "DF")
		}
		if ti.TCPFlagsStr != "" {
			tags = append(tags, "TCP:"+ti.TCPFlagsStr)
		}
	}
	return tags
}

func renderNotes(p Palette, tags []string, maxWidth int) string {
	if len(tags) == 0 || maxWidth <= 0 {
		return ""
	}
	styled := make([]string, len(tags))
	for i, tag := range tags {
		styled[i] = p.StyleTag(tag)
	}
	return clipANSILine(strings.Join(styled, " "), maxWidth)
}

func renderSparklineString(rtts []time.Duration) string {
	if len(rtts) == 0 {
		return ""
	}
	minRTT, maxRTT := rtts[0], rtts[0]
	for _, rtt := range rtts {
		if rtt < minRTT {
			minRTT = rtt
		}
		if rtt > maxRTT {
			maxRTT = rtt
		}
	}
	if minRTT == maxRTT {
		return strings.Repeat(string(sparkChars[3]), len(rtts))
	}
	var b strings.Builder
	rng := float64(maxRTT - minRTT)
	for _, rtt := range rtts {
		idx := int(float64(rtt-minRTT) / rng * float64(len(sparkChars)-1))
		if idx >= len(sparkChars) {
			idx = len(sparkChars) - 1
		}
		b.WriteRune(sparkChars[idx])
	}
	return b.String()
}

func (m *MTRModel) renderHopRowLocked(p Palette, stats *HopStats, targetIP net.IP, l mtrLayout) string {
	displayIP := stats.PrimaryIP()
	enrichment := stats.PrimaryEnrichment()
	isTarget := displayIP != nil && targetIP != nil && displayIP.Equal(targetIP)

	ttlTxt := fmt.Sprintf("%2d", stats.TTL)
	ttlCell := p.Dim(ttlTxt)
	if isTarget {
		ttlCell = p.Cyan(ttlTxt)
	}

	rawHost, isIPOnly := formatHostForMode(displayIP, enrichment, m.displayMode)
	fittedHost := FitTextEllipsis(rawHost, l.hostW)
	var hostCell string
	switch {
	case displayIP == nil:
		hostCell = p.Dim(fittedHost)
	case isIPOnly:
		hostCell = p.Cyan(fittedHost)
	case isTarget:
		hostCell = p.Bold(fittedHost)
	default:
		hostCell = fittedHost
	}

	loss := stats.LossPercent()
	allTimeout := stats.Recv == 0 && stats.Sent > 0
	lossCell := p.StyleLoss(loss, stats.RateLimited, allTimeout, fmt.Sprintf("%5.1f%%", loss))
	sntCell := p.Dim(fmt.Sprintf("%4d", stats.Sent))

	avg := stats.AvgRTT()
	avgCell := formatMTRRTT(p, avg, 6)
	lastCell := formatMTRRTT(p, stats.LastRTT, 6)

	sparkPlain := FitTextEllipsis(renderSparklineString(stats.RTTHistory), 10)
	sparkCell := sparkPlain
	if len(stats.RTTHistory) > 0 {
		sparkCell = p.StyleRTT(avg, sparkPlain)
	}

	var row string
	switch l.tier {
	case mtrTierNarrow:
		if l.showTrend {
			row = fmt.Sprintf("%s  %s %s %s %s %s %s", ttlCell, hostCell, lossCell, sntCell, avgCell, lastCell, sparkCell)
		} else {
			row = fmt.Sprintf("%s  %s %s %s %s %s", ttlCell, hostCell, lossCell, sntCell, avgCell, lastCell)
		}

	case mtrTierWide:
		netCell := formatNetworkCell(p, displayIP, enrichment, l.netW)
		locCell := formatLocationCell(p, displayIP, enrichment, l.locW)
		bestCell := formatMTRRTT(p, stats.BestRTT, 6)
		wrstCell := formatMTRRTT(p, stats.WorstRTT, 6)
		sdCell := formatMTRStdDev(p, stats.StdDev(), 5)
		row = fmt.Sprintf("%s  %s %s %s %s %s %s %s %s %s %s %s",
			ttlCell, hostCell, netCell, locCell, lossCell, sntCell, bestCell, avgCell, wrstCell, lastCell, sdCell, sparkCell)
		if notes := renderNotes(p, buildHopNotes(stats), l.notesW); notes != "" {
			row += " " + notes
		}

	default:
		asnCell := formatASNCell(p, displayIP, enrichment, l.asnW)
		bestCell := formatMTRRTT(p, stats.BestRTT, 6)
		wrstCell := formatMTRRTT(p, stats.WorstRTT, 6)
		sdCell := formatMTRStdDev(p, stats.StdDev(), 5)
		row = fmt.Sprintf("%s  %s %s %s %s %s %s %s %s %s %s",
			ttlCell, hostCell, asnCell, lossCell, sntCell, bestCell, avgCell, wrstCell, lastCell, sdCell, sparkCell)
		if notes := renderNotes(p, buildHopNotes(stats), l.notesW); notes != "" {
			row += " " + notes
		}
	}

	return clipANSILine(row, l.width)
}

func (m *MTRModel) renderECMPSubRowsLocked(p Palette, stats *HopStats, w int) []string {
	sorted := stats.SortedIPs()
	if len(sorted) < 2 {
		return nil
	}
	secondary := sorted[1:]
	rows := make([]string, 0, len(secondary))
	for i, info := range secondary {
		conn := "├─ "
		if i == len(secondary)-1 {
			conn = "└─ "
		}
		label := info.IP.String()
		if m.displayMode != DisplayModeIP && info.Enrichment.Hostname != "" {
			label = fmt.Sprintf("%s (%s)", info.Enrichment.Hostname, info.IP.String())
		}
		var meta []string
		if info.Enrichment.ASN > 0 {
			meta = append(meta, fmt.Sprintf("AS%d", info.Enrichment.ASN))
		}
		meta = append(meta, fmt.Sprintf("×%d", info.Count))
		line := "    " + p.Dim(conn) + p.Dim(label+"  "+strings.Join(meta, " · "))
		rows = append(rows, clipANSILine(line, w))
	}
	return rows
}

func (m *MTRModel) renderFooterLocked(p Palette, w int) string {
	pauseLbl := "pause"
	if m.paused {
		pauseLbl = "resume"
	}
	modeLbl := "host:dns"
	switch m.displayMode {
	case DisplayModeIP:
		modeLbl = "host:ip"
	case DisplayModeBoth:
		modeLbl = "host:both"
	}
	ecmpLbl := "ecmp"
	if m.showECMP {
		ecmpLbl = "ecmp:open"
	}

	items := []string{
		p.Bold("p") + " " + p.Dim(pauseLbl),
		p.Bold("r") + " " + p.Dim("reset"),
		p.Bold("n") + " " + p.Dim(modeLbl),
		p.Bold("e") + " " + p.Dim(ecmpLbl),
		p.Bold("?") + " " + p.Dim("help"),
		p.Bold("q") + " " + p.Dim("quit"),
	}
	return clipANSILine(" "+strings.Join(items, "  "), w)
}

func renderMTRHelpLines(p Palette, w int, splitMode bool) []string {
	pauseDesc := "Pause / resume probing"
	resetDesc := "Reset statistics"
	if splitMode {
		pauseDesc = "Pause / resume all targets"
		resetDesc = "Reset statistics for all targets"
	}

	keyRows := []struct {
		key  string
		desc string
	}{
		{"p", pauseDesc},
		{"r", resetDesc},
		{"n", "Cycle host display (hostname / IP / both)"},
		{"e", "Toggle ECMP sub-rows"},
		{"? / h", "Toggle this help (Esc closes)"},
		{"q", "Quit (Ctrl+C also quits)"},
	}

	lines := make([]string, 0, len(keyRows)+8)
	lines = append(lines, clipANSILine(p.Bold("Keys"), w))
	for _, kr := range keyRows {
		pad := strings.Repeat(" ", 5-DisplayWidth(kr.key))
		descLines := wrapPlain(kr.desc, w-9)
		lines = append(lines, clipANSILine("  "+p.Cyan(kr.key)+pad+"  "+descLines[0], w))
		for _, cont := range descLines[1:] {
			lines = append(lines, clipANSILine("         "+cont, w))
		}
	}

	lines = append(lines, "")
	lines = append(lines, clipANSILine(p.Bold("Legend"), w))

	rttLine := "  " + p.Dim("RTT ") + "  " +
		p.Green("<50ms") + "  " +
		p.Yellow("50-150ms") + "  " +
		p.Red(">=150ms")
	lossLine := "  " + p.Dim("Loss") + "  " +
		p.Dim("0%") + "  " +
		p.Yellow("1-10% / RL?") + "  " +
		p.RedBold(">10%") + "  " +
		p.Red("100%")
	tagNames := []string{"MPLS", "ECMP", "RL?", "FLAP", "NAT", "MTU!", "^TTL"}
	styledTags := make([]string, len(tagNames))
	for i, tag := range tagNames {
		styledTags[i] = p.StyleTag(tag)
	}
	tagsLine := "  " + p.Dim("Tags") + "  " + strings.Join(styledTags, " ")

	lines = append(lines,
		clipANSILine(rttLine, w),
		clipANSILine(lossLine, w),
		clipANSILine(tagsLine, w),
	)
	return lines
}

func renderHelpFooter(p Palette, w int) string {
	items := []string{
		p.Bold("?") + " " + p.Dim("close help"),
		p.Bold("esc") + " " + p.Dim("close"),
		p.Bold("q") + " " + p.Dim("quit"),
	}
	return clipANSILine(" "+strings.Join(items, "  "), w)
}

// updateRateLimitFlags recalculates rate-limit detection for visible hops. Must be called with lock held.
func (m *MTRModel) updateRateLimitFlags() {
	UpdateRateLimitFlags(m.stats, TargetTTL(m.stats, net.ParseIP(m.targetIP)))
}

// updateECMPClassification reclassifies ECMP type for all hops. Must be called with lock held.
func (m *MTRModel) updateECMPClassification() {
	UpdateECMPClassification(m.stats)
}

// TargetTTL returns the smallest TTL whose LastIP equals target, or 0 if none match.
func TargetTTL(stats map[int]*HopStats, target net.IP) int {
	if target == nil {
		return 0
	}
	minTTL := 0
	for ttl, s := range stats {
		if s == nil || s.LastIP == nil || !s.LastIP.Equal(target) {
			continue
		}
		if minTTL == 0 || ttl < minTTL {
			minTTL = ttl
		}
	}
	return minTTL
}

// getOrderedStatsLocked returns visible stats ordered by TTL. Must be called with lock held.
func (m *MTRModel) getOrderedStatsLocked() []*HopStats {
	limit := TargetTTL(m.stats, net.ParseIP(m.targetIP))
	result := make([]*HopStats, 0, len(m.stats))
	for _, stats := range m.stats {
		if limit > 0 && stats.TTL > limit {
			continue
		}
		result = append(result, stats)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].TTL < result[j].TTL
	})
	return result
}

// GetOrderedStats returns stats ordered by TTL (public, thread-safe).
func (m *MTRModel) GetOrderedStats() []*HopStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.getOrderedStatsLocked()
}

// IsRunning returns whether the model is still running.
func (m *MTRModel) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// IsPaused returns whether the model is paused.
func (m *MTRModel) IsPaused() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.paused
}

// resetLocked clears hop stats and resets the displayed cycle count. Must be called with lock held.
func (m *MTRModel) resetLocked() {
	m.stats = make(map[int]*HopStats)
	m.maxTTL = 0
	m.cycleOffset = m.lastTracerCycle
	m.cycles = 0
	m.startTime = time.Now()
}

// applyCycleCompleteLocked updates the displayed cycle count relative to any reset offset. Must be called with lock held.
func (m *MTRModel) applyCycleCompleteLocked(cycle int) {
	if cycle <= 0 {
		m.cycles++
		return
	}
	if cycle <= m.cycleOffset {
		m.cycleOffset = 0
	}
	m.lastTracerCycle = cycle
	m.cycles = cycle - m.cycleOffset
}

// RunMTR runs the single-target live MTR view inline on out.
func RunMTR(out io.Writer, in *os.File, target, targetIP string, opts MTROptions, events <-chan Event, paused *atomic.Bool) error {
	if !ShouldColor(out, opts.NoColor) {
		opts.NoColor = true
	}
	model := NewMTRModelWithOptions(target, targetIP, opts)
	model.pausedAtomic = paused
	if paused != nil {
		model.paused = paused.Load()
	}
	return RunLive(out, in, model, events)
}

const defaultEnrichWorkers = 8

// EnrichmentPool performs deduplicated, bounded async IP lookups and emits EnrichmentMsg values.
type EnrichmentPool struct {
	ctx     context.Context
	events  chan<- Event
	lookup  func(context.Context, net.IP) hop.Enrichment
	workers int

	mu     sync.Mutex
	seen   map[string]bool
	queue  []net.IP
	active int
	closed bool
	wg     sync.WaitGroup
}

// NewEnrichmentPool creates a bounded async enrichment worker pool.
// If maxWorkers <= 0, it defaults to 8 concurrent workers.
func NewEnrichmentPool(ctx context.Context, events chan<- Event, maxWorkers int, lookup func(context.Context, net.IP) hop.Enrichment) *EnrichmentPool {
	if maxWorkers <= 0 {
		maxWorkers = defaultEnrichWorkers
	}
	return &EnrichmentPool{
		ctx:     ctx,
		events:  events,
		lookup:  lookup,
		workers: maxWorkers,
		seen:    make(map[string]bool),
	}
}

// Enqueue schedules an asynchronous lookup for ip without blocking.
// Each unique IP is looked up at most once.
func (p *EnrichmentPool) Enqueue(ip net.IP) {
	if p == nil || ip == nil || p.events == nil || p.lookup == nil || p.ctx.Err() != nil {
		return
	}
	ipStr := ip.String()
	ipCopy := append(net.IP(nil), ip...)

	p.mu.Lock()
	if p.closed || p.seen[ipStr] {
		p.mu.Unlock()
		return
	}
	p.seen[ipStr] = true
	if p.active < p.workers {
		p.active++
		p.wg.Add(1)
		p.mu.Unlock()
		go p.worker(ipCopy)
		return
	}
	p.queue = append(p.queue, ipCopy)
	p.mu.Unlock()
}

// Wait stops accepting new IPs and blocks until all in-flight lookups complete.
func (p *EnrichmentPool) Wait() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *EnrichmentPool) worker(ip net.IP) {
	defer p.wg.Done()
	for {
		if p.ctx.Err() == nil {
			e := p.lookup(p.ctx, ip)
			if e != (hop.Enrichment{}) && p.ctx.Err() == nil {
				select {
				case p.events <- EnrichmentMsg{IP: ip.String(), Enrichment: e}:
				case <-p.ctx.Done():
				}
			}
		}

		p.mu.Lock()
		if len(p.queue) == 0 || p.ctx.Err() != nil {
			if p.ctx.Err() != nil {
				p.queue = nil
			}
			p.active--
			p.mu.Unlock()
			return
		}
		ip = p.queue[0]
		p.queue[0] = nil
		p.queue = p.queue[1:]
		if len(p.queue) == 0 {
			p.queue = nil
		}
		p.mu.Unlock()
	}
}
