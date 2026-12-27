package display

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"github.com/muesli/termenv"
)

// DisableColors disables ANSI color output across lipgloss-styled renderers.
func DisableColors() {
	lipgloss.SetColorProfile(termenv.Ascii)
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
	// DisplayModeHostname shows hostname with IP in parentheses (default)
	DisplayModeHostname DisplayMode = iota
	// DisplayModeIP shows IP address with hostname in parentheses
	DisplayModeIP
	// DisplayModeBoth shows both (current behavior)
	DisplayModeBoth
)

// MTRModel is the Bubbletea model for the MTR-style continuous TUI.
type MTRModel struct {
	mu              sync.RWMutex
	target          string
	targetIP        string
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
	spinner         spinner.Model
	width           int
	height          int
	displayMode     DisplayMode // Toggle between hostname/IP display
	showECMP        bool        // Toggle ECMP sub-row expansion
	isIPv6          bool        // Track if target is IPv6 for column sizing
}

// NewMTRModel creates a new MTR model.
func NewMTRModel(target, targetIP string) *MTRModel {
	s := spinner.New()
	s.Spinner = spinner.Dot
	s.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("205"))

	// Check if target is IPv6 (contains colon)
	isIPv6 := strings.Contains(targetIP, ":")

	return &MTRModel{
		target:      target,
		targetIP:    targetIP,
		stats:       make(map[int]*HopStats),
		enrichments: make(map[string]hop.Enrichment),
		running:     true,
		paused:      false,
		interval:    time.Second,
		startTime:   time.Now(),
		spinner:     s,
		displayMode: DisplayModeHostname, // Default: show hostname first
		isIPv6:      isIPv6,
	}
}

// Init implements tea.Model.
func (m *MTRModel) Init() tea.Cmd {
	return m.spinner.Tick
}

// Update implements tea.Model.
func (m *MTRModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			m.mu.Lock()
			m.running = false
			m.mu.Unlock()
			return m, tea.Quit
		case "p":
			m.mu.Lock()
			m.paused = !m.paused
			if m.pausedAtomic != nil {
				m.pausedAtomic.Store(m.paused)
			}
			m.mu.Unlock()
		case "r":
			m.mu.Lock()
			m.resetLocked()
			m.mu.Unlock()
		case "n":
			// Toggle display mode (like real mtr)
			m.mu.Lock()
			m.displayMode = (m.displayMode + 1) % 3
			m.mu.Unlock()
		case "e":
			m.mu.Lock()
			m.showECMP = !m.showECMP
			m.mu.Unlock()
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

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
		m.err = msg.Err
		m.completed = wasRunning && msg.Err == nil
		m.mu.Unlock()
		return m, tea.Quit

	case TickMsg:
		// Just refresh display

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	}

	return m, nil
}

// handleProbeResult processes a probe result message.
func (m *MTRModel) handleProbeResult(msg ProbeResultMsg) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Get or create stats for this TTL
	stats, ok := m.stats[msg.TTL]
	if !ok {
		stats = NewHopStats(msg.TTL)
		m.stats[msg.TTL] = stats
	}

	// Update max TTL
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

	// Record the probe result
	if msg.Timeout {
		stats.AddTimeout()
	} else {
		stats.AddProbe(msg.IP, msg.RTT)

		// Track ICMP type/code for code reporting
		if msg.ICMPType != 0 {
			stats.LastICMPType = msg.ICMPType
			stats.LastICMPCode = msg.ICMPCode
		}

		// Check for TTL manipulation
		if msg.OriginalTTL >= 0 && msg.OriginalTTL != 0 && msg.OriginalTTL != 1 {
			stats.TTLManipulated = true
		}

		// Track flow paths for ECMP classification
		if msg.FlowID > 0 && msg.IP != nil {
			ipStr := msg.IP.String()
			if stats.FlowPaths[msg.FlowID] == nil {
				stats.FlowPaths[msg.FlowID] = make(map[string]int)
			}
			stats.FlowPaths[msg.FlowID][ipStr]++
		}

		// Update enrichment if provided, or reuse cached enrichment (e.g. after reset).
		if msg.IP != nil {
			ipStr := msg.IP.String()
			if msg.Enrichment != (hop.Enrichment{}) {
				m.enrichments[ipStr] = msg.Enrichment
				setHopIPEnrichment(stats, msg.IP, ipStr, msg.Enrichment)
			} else if cached, ok := m.enrichments[ipStr]; ok {
				setHopIPEnrichment(stats, msg.IP, ipStr, cached)
			}
		}

		// Update MPLS labels
		if len(msg.MPLS) > 0 {
			stats.SetMPLS(msg.MPLS)
		}

		// Track transport info for decode display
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

// Column widths for consistent alignment
const (
	colHop      = 4
	colHostIPv4 = 40 // Width for IPv4 hosts
	colHostIPv6 = 52 // Width for IPv6 hosts (IPv6 addresses are up to 39 chars)
	colLoss     = 7
	colSnt      = 6
	colRecv     = 6
	colBest     = 8
	colAvg      = 8
	colWrst     = 8
	colLast     = 8
	colStdDev   = 8
)

// getHostColumnWidth returns the appropriate host column width.
func (m *MTRModel) getHostColumnWidth() int {
	if m.isIPv6 {
		return colHostIPv6
	}
	return colHostIPv4
}

// View implements tea.Model.
func (m *MTRModel) View() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var b strings.Builder

	// Title
	title := fmt.Sprintf("gtr → %s (%s)", m.target, m.targetIP)
	b.WriteString(titleStyle.Render(title))
	b.WriteString("\n\n")

	// Header (mtr-style columns)
	colHost := m.getHostColumnWidth()
	header := fmt.Sprintf("%-*s %-*s %*s %*s %*s %*s %*s %*s %*s %*s %s",
		colHop, "Hop",
		colHost, "Host",
		colLoss, "Loss%",
		colSnt, "Snt",
		colRecv, "Recv",
		colBest, "Best",
		colAvg, "Avg",
		colWrst, "Wrst",
		colLast, "Last",
		colStdDev, "StDev",
		"Graph")
	b.WriteString(headerStyle.Render(header))
	b.WriteString("\n")
	lineWidth := colHop + 1 + colHost + 1 + colLoss + 1 + colSnt + 1 + colRecv + 1 + colBest + 1 + colAvg + 1 + colWrst + 1 + colLast + 1 + colStdDev + 10
	b.WriteString(strings.Repeat("─", lineWidth))
	b.WriteString("\n")

	// Hops (ordered by TTL)
	orderedStats := m.getOrderedStatsLocked()
	for _, stats := range orderedStats {
		b.WriteString(m.formatStatsRow(stats))
		b.WriteString("\n")
		if m.showECMP && stats.HasECMP() {
			b.WriteString(m.formatECMPSubRows(stats))
		}
	}

	// Status bar
	b.WriteString("\n")
	b.WriteString(strings.Repeat("─", lineWidth))
	b.WriteString("\n")
	b.WriteString(m.renderStatusBar(orderedStats))

	if m.running {
		// Help
		b.WriteString("\n")
		if m.paused {
			b.WriteString(timeoutStyle.Render("PAUSED"))
			b.WriteString(" | ")
		} else {
			b.WriteString(m.spinner.View())
			b.WriteString(" ")
		}

		// Show display mode indicator
		modeStr := ""
		switch m.displayMode {
		case DisplayModeHostname:
			modeStr = "[DNS]"
		case DisplayModeIP:
			modeStr = "[IP]"
		case DisplayModeBoth:
			modeStr = "[Both]"
		}
		b.WriteString(fmt.Sprintf("%s Press 'e' expand ECMP, 'n' DNS/IP, 'p' pause, 'r' reset, 'q' quit", modeStr))
	}

	return b.String()
}

// formatStatsRow formats a single stats row.
func (m *MTRModel) formatStatsRow(stats *HopStats) string {
	var b strings.Builder

	// TTL - pad then style
	ttlStr := fmt.Sprintf("%-*d", colHop, stats.TTL)
	b.WriteString(hopStyle.Render(ttlStr))
	b.WriteString(" ")

	// Host info - build styled string with proper padding
	b.WriteString(m.formatHostColumn(stats))
	b.WriteString(" ")

	// Loss% - pad then style
	loss := stats.LossPercent()
	lossStr := fmt.Sprintf("%*.1f%%", colLoss-1, loss)
	if loss > 0 {
		b.WriteString(timeoutStyle.Render(lossStr))
	} else {
		b.WriteString(hopStyle.Render(lossStr))
	}
	b.WriteString(" ")

	// Sent - no styling needed
	b.WriteString(fmt.Sprintf("%*d", colSnt, stats.Sent))
	b.WriteString(" ")

	// Recv - no styling needed
	b.WriteString(fmt.Sprintf("%*d", colRecv, stats.Recv))
	b.WriteString(" ")

	// Best RTT - pad then style
	if stats.BestRTT > 0 {
		bestStr := fmt.Sprintf("%*.1f", colBest, float64(stats.BestRTT)/float64(time.Millisecond))
		b.WriteString(rttStyle.Render(bestStr))
	} else {
		b.WriteString(timeoutStyle.Render(fmt.Sprintf("%*s", colBest, "-")))
	}
	b.WriteString(" ")

	// Avg RTT - pad then style
	avg := stats.AvgRTT()
	if avg > 0 {
		avgStr := fmt.Sprintf("%*.1f", colAvg, float64(avg)/float64(time.Millisecond))
		b.WriteString(rttStyle.Render(avgStr))
	} else {
		b.WriteString(timeoutStyle.Render(fmt.Sprintf("%*s", colAvg, "-")))
	}
	b.WriteString(" ")

	// Worst RTT - pad then style
	if stats.WorstRTT > 0 {
		wrstStr := fmt.Sprintf("%*.1f", colWrst, float64(stats.WorstRTT)/float64(time.Millisecond))
		b.WriteString(rttStyle.Render(wrstStr))
	} else {
		b.WriteString(timeoutStyle.Render(fmt.Sprintf("%*s", colWrst, "-")))
	}
	b.WriteString(" ")

	// Last RTT - pad then style
	if stats.LastRTT > 0 {
		lastStr := fmt.Sprintf("%*.1f", colLast, float64(stats.LastRTT)/float64(time.Millisecond))
		b.WriteString(rttStyle.Render(lastStr))
	} else {
		b.WriteString(timeoutStyle.Render(fmt.Sprintf("%*s", colLast, "-")))
	}
	b.WriteString(" ")

	// StdDev - pad then style
	stdDev := stats.StdDev()
	if stdDev > 0 {
		b.WriteString(rttStyle.Render(fmt.Sprintf("%*.1f", colStdDev, float64(stdDev)/float64(time.Millisecond))))
	} else {
		b.WriteString(timeoutStyle.Render(fmt.Sprintf("%*s", colStdDev, "-")))
	}
	b.WriteString(" ")

	// Sparkline
	if len(stats.RTTHistory) > 0 {
		b.WriteString(m.renderSparkline(stats.RTTHistory))
	}

	// TTL manipulation indicator
	if stats.TTLManipulated {
		b.WriteString(" ")
		b.WriteString(timeoutStyle.Render("[^TTL]"))
	}

	// ICMP code indicator (for Dest Unreachable codes)
	if stats.LastICMPType == 3 {
		indicator := hop.DecodeUnreach(stats.LastIP, stats.LastICMPCode).Indicator
		if indicator != "" {
			b.WriteString(" ")
			b.WriteString(timeoutStyle.Render(indicator))
		}
	}

	// Route flap indicator
	if stats.HasRouteFlap() {
		b.WriteString(" ")
		b.WriteString(timeoutStyle.Render("[!]"))
	}

	// Rate-limit indicator
	if stats.RateLimited {
		b.WriteString(" ")
		b.WriteString(timeoutStyle.Render("[RL?]"))
	}

	// MPLS indicator
	if len(stats.MPLS) > 0 {
		b.WriteString(" ")
		b.WriteString(mplsStyle.Render("[MPLS]"))
	}

	// NAT indicator
	if stats.NAT {
		b.WriteString(" ")
		b.WriteString(timeoutStyle.Render("[NAT]"))
	}

	// MTU indicator ("!" marks a PMTUD black hole)
	if stats.MTU > 0 {
		marker := fmt.Sprintf("[MTU:%d]", stats.MTU)
		if stats.MTUBlackhole {
			marker = fmt.Sprintf("[MTU:%d!]", stats.MTU)
		}
		b.WriteString(" ")
		b.WriteString(mtuStyle.Render(marker))
	}

	// Decode indicators (transport header info)
	if stats.LastTransportInfo != nil {
		ti := stats.LastTransportInfo
		if ti.DSCP != 0 {
			b.WriteString(" ")
			b.WriteString(asnStyle.Render(fmt.Sprintf("[DSCP:%d]", ti.DSCP)))
		}
		if ti.DF {
			b.WriteString(" ")
			b.WriteString(asnStyle.Render("[DF]"))
		}
		if ti.TCPFlagsStr != "" {
			b.WriteString(" ")
			b.WriteString(asnStyle.Render(fmt.Sprintf("[TCP:%s]", ti.TCPFlagsStr)))
		}
	}

	return b.String()
}

// formatHostColumn formats the host column with proper padding and styling.
// This handles ANSI codes correctly by padding plain text first.
// Display modes:
//   - DisplayModeHostname: hostname [ASN] (IP) - like real mtr default
//   - DisplayModeIP: IP [ASN] (hostname)
//   - DisplayModeBoth: IP [ASN] (hostname) - legacy behavior
func (m *MTRModel) formatHostColumn(stats *HopStats) string {
	colWidth := m.getHostColumnWidth()

	displayIP := stats.PrimaryIP()
	if displayIP == nil {
		// Timeout - pad asterisk to full width
		padded := fmt.Sprintf("%-*s", colWidth, "*")
		return timeoutStyle.Render(padded)
	}

	// Build plain text first to calculate length
	var plainParts []string
	var styledParts []string

	enrichment := stats.PrimaryEnrichment()
	ipStr := displayIP.String()
	hostname := enrichment.Hostname

	// Determine max hostname length based on display mode and available space
	maxHostnameLen := 30
	if m.isIPv6 {
		maxHostnameLen = 35
	}

	switch m.displayMode {
	case DisplayModeHostname:
		// Hostname first (or IP if no hostname)
		if hostname != "" {
			displayHost := hostname
			if lipgloss.Width(displayHost) > maxHostnameLen {
				displayHost = FitText(displayHost, maxHostnameLen)
			}
			plainParts = append(plainParts, displayHost)
			styledParts = append(styledParts, hostnameStyle.Render(displayHost))
		} else {
			plainParts = append(plainParts, ipStr)
			styledParts = append(styledParts, ipStyle.Render(ipStr))
		}

		// ASN
		if enrichment.ASN > 0 {
			asnStr := fmt.Sprintf("[AS%d]", enrichment.ASN)
			plainParts = append(plainParts, asnStr)
			styledParts = append(styledParts, asnStyle.Render(asnStr))
		}

	case DisplayModeIP:
		// IP address first
		plainParts = append(plainParts, ipStr)
		styledParts = append(styledParts, ipStyle.Render(ipStr))

		// ASN
		if enrichment.ASN > 0 {
			asnStr := fmt.Sprintf("[AS%d]", enrichment.ASN)
			plainParts = append(plainParts, asnStr)
			styledParts = append(styledParts, asnStyle.Render(asnStr))
		}

	case DisplayModeBoth:
		// IP address
		plainParts = append(plainParts, ipStr)
		styledParts = append(styledParts, ipStyle.Render(ipStr))

		// ASN
		if enrichment.ASN > 0 {
			asnStr := fmt.Sprintf("[AS%d]", enrichment.ASN)
			plainParts = append(plainParts, asnStr)
			styledParts = append(styledParts, asnStyle.Render(asnStr))
		}

		// Hostname in parentheses (truncated)
		if hostname != "" {
			displayHost := hostname
			if lipgloss.Width(displayHost) > 20 {
				displayHost = FitText(displayHost, 20)
			}
			hostStr := "(" + displayHost + ")"
			plainParts = append(plainParts, hostStr)
			styledParts = append(styledParts, hostnameStyle.Render(hostStr))
		}
	}

	// ECMP indicator with classification
	if stats.HasECMP() {
		var ecmpStr string
		switch stats.ECMPClassified {
		case "per_flow":
			ecmpStr = fmt.Sprintf("[ECMP:%d/F]", stats.UniqueIPCount())
		case "per_packet":
			ecmpStr = fmt.Sprintf("[ECMP:%d/P]", stats.UniqueIPCount())
		default:
			ecmpStr = fmt.Sprintf("[ECMP:%d]", stats.UniqueIPCount())
		}
		plainParts = append(plainParts, ecmpStr)
		styledParts = append(styledParts, asnStyle.Render(ecmpStr))
	}

	// Calculate plain text display width (with spaces between parts)
	plainText := strings.Join(plainParts, " ")
	plainLen := lipgloss.Width(plainText)

	// Truncate if too long
	if plainLen > colWidth {
		return hopStyle.Render(FitText(plainText, colWidth))
	}

	// Build styled output with padding
	styled := strings.Join(styledParts, " ")
	padding := colWidth - plainLen
	if padding > 0 {
		styled += strings.Repeat(" ", padding)
	}

	return styled
}

// formatECMPSubRows renders sub-rows for non-primary IPs at an ECMP hop.
func (m *MTRModel) formatECMPSubRows(stats *HopStats) string {
	sorted := stats.SortedIPs()
	if len(sorted) < 2 {
		return ""
	}

	// Skip the first entry (primary IP already shown on the main row)
	secondary := sorted[1:]

	var b strings.Builder
	indent := strings.Repeat(" ", colHop+1)

	for i, info := range secondary {
		b.WriteString(indent)

		// Tree connector
		connector := "├─ "
		if i == len(secondary)-1 {
			connector = "└─ "
		}
		b.WriteString(hopStyle.Render(connector))

		// IP
		b.WriteString(ipStyle.Render(info.IP.String()))

		// ASN
		if info.Enrichment.ASN > 0 {
			b.WriteString(" ")
			b.WriteString(asnStyle.Render(fmt.Sprintf("[AS%d]", info.Enrichment.ASN)))
		}

		// Hostname
		if info.Enrichment.Hostname != "" {
			b.WriteString(" ")
			b.WriteString(hostnameStyle.Render("(" + info.Enrichment.Hostname + ")"))
		}

		// Probe count
		b.WriteString(" ")
		b.WriteString(hopStyle.Render(fmt.Sprintf("×%d", info.Count)))

		b.WriteString("\n")
	}

	return b.String()
}

// renderSparkline renders a sparkline graph from RTT history.
func (m *MTRModel) renderSparkline(rtts []time.Duration) string {
	if len(rtts) == 0 {
		return ""
	}

	// Find min/max
	minRTT, maxRTT := rtts[0], rtts[0]
	for _, rtt := range rtts {
		if rtt < minRTT {
			minRTT = rtt
		}
		if rtt > maxRTT {
			maxRTT = rtt
		}
	}

	// If all same, use middle char
	if minRTT == maxRTT {
		return rttStyle.Render(strings.Repeat(string(sparkChars[3]), len(rtts)))
	}

	// Scale to sparkline characters
	var b strings.Builder
	rng := float64(maxRTT - minRTT)
	for _, rtt := range rtts {
		idx := int(float64(rtt-minRTT) / rng * float64(len(sparkChars)-1))
		if idx >= len(sparkChars) {
			idx = len(sparkChars) - 1
		}
		b.WriteRune(sparkChars[idx])
	}

	return rttStyle.Render(b.String())
}

// renderStatusBar renders the status bar for visible hops.
func (m *MTRModel) renderStatusBar(orderedStats []*HopStats) string {
	parts := []string{
		fmt.Sprintf("Cycles: %d", m.cycles),
		fmt.Sprintf("Hops: %d", len(orderedStats)),
	}

	// Check for MPLS and ECMP on visible hops only
	hasMPLS := false
	hasECMP := false
	for _, stats := range orderedStats {
		if len(stats.MPLS) > 0 {
			hasMPLS = true
		}
		if stats.HasECMP() {
			hasECMP = true
		}
		if hasMPLS && hasECMP {
			break
		}
	}
	if hasMPLS {
		parts = append(parts, mplsStyle.Render("MPLS"))
	}
	if hasECMP {
		parts = append(parts, asnStyle.Render("ECMP"))
	}

	elapsed := time.Since(m.startTime).Round(time.Millisecond)
	parts = append(parts, fmt.Sprintf("Time: %v", elapsed))

	return statusStyle.Render(strings.Join(parts, " │ "))
}

// updateRateLimitFlags recalculates rate-limit detection for visible hops. Must be called with lock held.
func (m *MTRModel) updateRateLimitFlags() {
	limit := TargetTTL(m.stats, net.ParseIP(m.targetIP))

	// Find the max visible TTL with responses
	maxTTL := 0
	for ttl, s := range m.stats {
		if limit > 0 && ttl > limit {
			s.RateLimited = false
			continue
		}
		if s.Recv > 0 && ttl > maxTTL {
			maxTTL = ttl
		}
	}

	for ttl, s := range m.stats {
		if limit > 0 && ttl > limit {
			s.RateLimited = false
			continue
		}
		loss := s.LossPercent()
		if loss <= 10 {
			s.RateLimited = false
			continue
		}

		// Calculate average downstream loss across visible hops only
		var downstreamLoss float64
		var count int
		for t := ttl + 1; t <= maxTTL; t++ {
			ds, ok := m.stats[t]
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

// updateECMPClassification reclassifies ECMP type for all hops. Must be called with lock held.
func (m *MTRModel) updateECMPClassification() {
	for _, s := range m.stats {
		if s.HasECMP() && len(s.FlowPaths) > 0 {
			s.ECMPClassified = classifyECMP(s.FlowPaths)
		}
	}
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

// forwardEvents delivers messages from events to p until events closes or the returned stop function is called.
func forwardEvents(p *tea.Program, events <-chan tea.Msg) func() {
	done := make(chan struct{})
	if events != nil {
		go func() {
			for {
				select {
				case msg, ok := <-events:
					if !ok {
						return
					}
					p.Send(msg)
				case <-done:
					return
				}
			}
		}()
	}
	return func() { close(done) }
}

// RunMTR runs the MTR TUI program using a single ordered event channel and shared pause flag.
func RunMTR(target, targetIP string, events <-chan tea.Msg, paused *atomic.Bool) (finalView string, err error) {
	model := NewMTRModel(target, targetIP)
	model.pausedAtomic = paused
	if paused != nil {
		model.paused = paused.Load()
	}

	p := tea.NewProgram(model, tea.WithAltScreen())
	stopForward := forwardEvents(p, events)

	finalModel, err := p.Run()
	stopForward()

	var runErr error
	if fm, ok := finalModel.(*MTRModel); ok {
		fm.mu.RLock()
		completed := fm.completed
		runErr = fm.err
		fm.mu.RUnlock()
		if completed {
			finalView = fm.View()
		}
	}
	if err != nil {
		return finalView, err
	}
	return finalView, runErr
}

// classifyECMP determines whether ECMP load balancing is per-flow or per-packet.
// Returns "per_flow", "per_packet", or "" (unknown/no data).
func classifyECMP(flowPaths map[int]map[string]int) string {
	if len(flowPaths) == 0 {
		return ""
	}

	for _, ipCounts := range flowPaths {
		if len(ipCounts) > 1 {
			return "per_packet"
		}
	}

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

const defaultEnrichWorkers = 8

// EnrichmentPool performs deduplicated, bounded async IP lookups and emits EnrichmentMsg values.
type EnrichmentPool struct {
	ctx     context.Context
	events  chan<- tea.Msg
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
func NewEnrichmentPool(ctx context.Context, events chan<- tea.Msg, maxWorkers int, lookup func(context.Context, net.IP) hop.Enrichment) *EnrichmentPool {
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
