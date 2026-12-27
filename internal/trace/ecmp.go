// Package trace implements traceroute functionality using various protocols.
package trace

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// ECMPInfo contains information about ECMP (Equal-Cost Multi-Path) routing detected at a hop.
type ECMPInfo struct {
	Detected  bool     // Whether ECMP was detected
	PathCount int      // Number of distinct paths/IPs observed
	IPs       []net.IP // List of unique IPs seen at this hop
}

// String returns a formatted string for ECMP indication.
func (e ECMPInfo) String() string {
	if !e.Detected {
		return ""
	}
	return fmt.Sprintf("[ECMP:%d]", e.PathCount)
}

// DetectECMP analyzes a hop's probes to detect ECMP routing.
// ECMP is detected when multiple distinct IP addresses respond at the same TTL.
func DetectECMP(h *hop.Hop) ECMPInfo {
	if h == nil {
		return ECMPInfo{}
	}

	// Collect unique IPs from probes
	seen := make(map[string]bool)
	var uniqueIPs []net.IP

	for _, p := range h.Probes {
		if p.IP != nil {
			ipStr := p.IP.String()
			if !seen[ipStr] {
				seen[ipStr] = true
				uniqueIPs = append(uniqueIPs, p.IP)
			}
		}
	}

	pathCount := len(uniqueIPs)

	return ECMPInfo{
		Detected:  pathCount > 1,
		PathCount: pathCount,
		IPs:       uniqueIPs,
	}
}

// GenerateFlowID generates a unique flow identifier for Paris traceroute style probing.
// Different flow IDs will take different paths through ECMP load balancers.
// For ICMP: this affects the checksum calculation
// For UDP: this is used as the destination port offset
func GenerateFlowID(probeNum int) uint16 {
	// Use probe number with some variation to create distinct flow IDs
	// Base port for UDP is typically 33434, so we offset from there
	// For ICMP, this value will be incorporated into the payload to affect checksum
	return uint16(33434 + probeNum*7) // Prime multiplier for better distribution
}

// matchUDPLength reports whether an ICMP error payload quotes a UDP header
// whose Length field equals length.
func matchUDPLength(data []byte, length int) bool {
	proto, l4, ok := quotedTransport(data)
	if !ok || proto != syscall.IPPROTO_UDP || len(l4) < 6 {
		return false
	}
	return int(binary.BigEndian.Uint16(l4[4:6])) == length
}

// HasECMP returns true if any hop in the trace exhibits ECMP routing.
func HasECMP(tr *hop.TraceResult) bool {
	for _, h := range tr.Hops {
		if DetectECMP(h).Detected {
			return true
		}
	}
	return false
}
