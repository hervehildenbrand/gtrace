package trace

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// UDPTracer implements traceroute using UDP probes.
type UDPTracer struct {
	config *Config
	id     int
}

// NewUDPTracer creates a new UDP tracer with the given configuration.
func NewUDPTracer(cfg *Config) *UDPTracer {
	return &UDPTracer{
		config: cfg,
		id:     os.Getpid() & 0xffff,
	}
}

// Trace performs a UDP traceroute to the target IP.
// Supports both IPv4 and IPv6 targets.
func (t *UDPTracer) Trace(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
	result := hop.NewTraceResult(target.String(), target.String())
	result.Protocol = string(ProtocolUDP)
	result.StartTime = time.Now()

	// Open raw socket for receiving ICMP responses based on IP version
	proto := ICMPProtocol(target)
	listenAddr := ListenAddress(target)
	icmpConn, err := icmp.ListenPacket(proto, listenAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to open ICMP socket: %w (try running with sudo)", err)
	}
	defer icmpConn.Close()

	var mtuState *MTUProbeState
	if t.config.DiscoverMTU {
		mtuState = newMTUStateForTarget(target)
	}

	probeNum := 0
	sentAny := false
	for ttl := 1; ttl <= t.config.MaxHops; ttl++ {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}

		h := hop.NewHop(ttl)
		reached := false

		probeCount := t.config.PacketsPerHop
		if t.config.ECMPFlows > 0 {
			probeCount = t.config.ECMPFlows
		}

		if mtuState != nil {
			// Active MTU discovery drives its own probe loop for this TTL.
			mtuState.NextTTL()
			probeCtx, cancelProbe := context.WithCancel(ctx)
			var localErr error
			d, pr := runMTUDiscovery(probeCtx, mtuState, func(size int) (MTUProbeEvent, *probeResult) {
				probeNum++
				pr, err := t.sendProbe(icmpConn, target, ttl, probeNum, size)
				if err != nil && isLocalSendError(err) {
					if !sentAny {
						localErr = err
						cancelProbe()
					}
					return MTUProbeEvent{Type: MTUEventTimeout}, nil
				}
				sentAny = true
				return classifyMTUProbe(pr, err), pr
			})
			cancelProbe()
			if localErr != nil {
				return result, localErr
			}
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			if recordMTUOutcome(h, d, pr, target) {
				reached = true
			}
		}

		for i := 0; mtuState == nil && i < probeCount; i++ {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			probeNum++
			flowID := 0
			if t.config.ECMPFlows > 0 {
				flowID = i + 1
			}
			pr, err := t.sendProbe(icmpConn, target, ttl, probeNum, 0)
			if err != nil {
				if isLocalSendError(err) {
					if !sentAny {
						return result, err
					}
					h.AddTimeout()
					continue
				}
				sentAny = true
				h.AddTimeout()
				continue
			}
			sentAny = true

			// Set MTU if discovered (may come from EMSGSIZE with nil IP)
			if pr.MTU > 0 && h.MTU == 0 {
				h.MTU = pr.MTU
			}

			// EMSGSIZE returns nil IP - record as timeout
			if pr.IP == nil {
				h.AddTimeout()
				continue
			}

			probe := hop.Probe{IP: pr.IP, RTT: pr.RTT, ResponseTTL: pr.ResponseTTL, IPID: pr.IPID, ICMPType: pr.ICMPType, ICMPCode: pr.ICMPCode, OriginalTTL: pr.OriginalTTL, FlowID: flowID, TransportInfo: pr.TransportInfo}
			h.Probes = append(h.Probes, probe)

			// Set MPLS labels if discovered (first probe with labels wins)
			if len(pr.MPLS) > 0 && len(h.MPLS) == 0 {
				h.SetMPLS(pr.MPLS)
			}

			// Set interface info if discovered
			if pr.InterfaceInfo != nil && h.InterfaceInfo == nil {
				h.InterfaceInfo = pr.InterfaceInfo
			}

			if pr.IP.Equal(target) {
				reached = true
			}
		}

		// NAT detection: IP-based (Tier 1) and TTL-based (Tier 2) only.
		// See icmp.go comment for why IP ID analysis (Tier 3) is not used.
		if t.config.DetectNAT {
			for _, p := range h.Probes {
				if p.Timeout || p.IP == nil {
					continue
				}
				if DetectNATFromIP(p.IP, ttl) {
					h.NAT = true
					break
				}
				if p.ResponseTTL > 0 && DetectNATFromTTL(ttl, p.ResponseTTL) {
					h.NAT = true
					break
				}
			}
		}

		result.AddHop(h)
		if callback != nil {
			callback(h)
		}

		if reached {
			result.ReachedTarget = true
			break
		}
	}

	if !result.ReachedTarget && ctx.Err() != nil {
		return result, ctx.Err()
	}

	if mtuState != nil && result.ReachedTarget {
		result.PathMTU = mtuState.Candidate
	}

	result.EndTime = time.Now()
	return result, nil
}

// sendProbe sends a single UDP probe and waits for ICMP response.
// Supports both IPv4 and IPv6 targets. mtuSize > 0 pads the probe to that
// total IP-layer size.
func (t *UDPTracer) sendProbe(icmpConn *icmp.PacketConn, target net.IP, ttl, seq, mtuSize int) (*probeResult, error) {
	port := t.getPort(seq)

	// Create UDP socket with specific TTL/Hop Limit
	domain := SocketDomain(target)
	fd, err := createRawSocket(domain, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return nil, fmt.Errorf("failed to create UDP socket: %w", err)
	}
	defer closeSocket(fd)

	// Set TTL/Hop Limit
	level := ProtocolLevel(target)
	opt := TTLSocketOption(target)
	if err := setSocketTTL(fd, level, opt, ttl); err != nil {
		return nil, fmt.Errorf("failed to set TTL/hop limit: %w", err)
	}

	// Set Don't Fragment bit for MTU discovery
	if t.config.DiscoverMTU {
		var dfErr error
		if IsIPv6(target) {
			dfErr = setDontFragmentV6(fd)
		} else {
			dfErr = setDontFragmentProbe(fd)
		}
		if dfErr != nil {
			return nil, fmt.Errorf("failed to set DF bit: %w", dfErr)
		}
	}

	// Build destination address
	sa := buildSockaddr(target, port)

	// Build payload
	payload := t.buildPayload(ttl, seq, target, mtuSize)

	start := time.Now()

	// Send UDP packet
	if err := sendToSocket(fd, payload, 0, sa); err != nil {
		if isEMSGSIZE(err) {
			// Returned unwrapped so MTU discovery can classify it.
			return nil, err
		}
		return nil, fmt.Errorf("failed to send UDP: %w", err)
	}

	srcPort, err := localPort(fd)
	if err != nil {
		return nil, fmt.Errorf("failed to get local UDP port: %w", err)
	}

	// Set read deadline on ICMP socket
	deadline := start.Add(t.config.Timeout)
	if err := icmpConn.SetReadDeadline(deadline); err != nil {
		return nil, fmt.Errorf("failed to set deadline: %w", err)
	}

	// Protocol number for parsing ICMP messages
	protoNum := ICMPProtocolNum(target)

	// Enable TTL control messages for NAT detection (IPv4 only)
	isV6 := IsIPv6(target)
	if !isV6 && t.config.DetectNAT {
		_ = icmpConn.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true)
	}

	// Wait for ICMP response
	reply := make([]byte, 1500)
	for {
		var n int
		var peer net.Addr
		var responseTTL int

		if !isV6 && t.config.DetectNAT {
			var cm *ipv4.ControlMessage
			n, cm, peer, err = icmpConn.IPv4PacketConn().ReadFrom(reply)
			if cm != nil {
				responseTTL = cm.TTL
			}
		} else {
			n, peer, err = icmpConn.ReadFrom(reply)
		}
		if err != nil {
			return nil, err
		}

		end := time.Now()
		rtt := end.Sub(start)

		// Parse the ICMP response
		rm, err := icmp.ParseMessage(protoNum, reply[:n])
		if err != nil {
			continue
		}

		peerIP := peer.(*net.IPAddr).IP

		// Check for Time Exceeded (intermediate hop)
		if isTimeExceeded(rm.Type, target) {
			if body, ok := rm.Body.(*icmp.TimeExceeded); ok {
				if matchPorts(body.Data, syscall.IPPROTO_UDP, srcPort, port) {
					var mplsLabels []hop.MPLSLabel
					var ifInfo *hop.InterfaceInfo
					if n > 8 {
						if ext := ExtractICMPExtensionsFromData(reply[8:n]); ext != nil {
							mplsLabels = ext.MPLS
							ifInfo = ext.InterfaceInfo
						}
					}
					ipid := ExtractIPID(body.Data)
					origTTL := ExtractOriginalTTL(body.Data)
					ipHdrSize := IPHeaderSize(target)
					var transportInfo *hop.TransportInfo
					if t.config.Decode {
						transportInfo = ExtractTransportInfo(body.Data, ipHdrSize, string(t.config.Protocol))
					}
					return &probeResult{IP: peerIP, RTT: rtt, MPLS: mplsLabels, ResponseTTL: responseTTL, IPID: ipid, ICMPType: 11, ICMPCode: rm.Code, OriginalTTL: origTTL, InterfaceInfo: ifInfo, TransportInfo: transportInfo}, nil
				}
			}
		}

		// Check for Packet Too Big (IPv6 path MTU discovery)
		if isPacketTooBig(rm.Type, target) {
			if body, ok := rm.Body.(*icmp.PacketTooBig); ok {
				if matchPorts(body.Data, syscall.IPPROTO_UDP, srcPort, port) {
					mtu, _ := ParseMTUFromICMPv6PacketTooBig(reply[:n])
					return &probeResult{IP: peerIP, RTT: rtt, ResponseTTL: responseTTL, MTU: mtu, ICMPType: 2, ICMPCode: rm.Code}, nil
				}
			}
		}

		// Check for Destination Unreachable (target reached, port unreachable)
		if isDestUnreachable(rm.Type, target) {
			if body, ok := rm.Body.(*icmp.DstUnreach); ok {
				if matchPorts(body.Data, syscall.IPPROTO_UDP, srcPort, port) {
					// Check for IPv4 Fragmentation Needed (Code 4) with MTU discovery
					var mtu int
					if !isV6 && rm.Code == 4 && t.config.DiscoverMTU && n >= 8 {
						mtu = int(reply[6])<<8 | int(reply[7])
						if mtu < MinMTU {
							mtu = 0
						}
					}
					ipid := ExtractIPID(body.Data)
					origTTL := ExtractOriginalTTL(body.Data)
					ipHdrSize := IPHeaderSize(target)
					var transportInfo *hop.TransportInfo
					if t.config.Decode {
						transportInfo = ExtractTransportInfo(body.Data, ipHdrSize, string(t.config.Protocol))
					}
					return &probeResult{IP: peerIP, RTT: rtt, ResponseTTL: responseTTL, MTU: mtu, IPID: ipid, ICMPType: 3, ICMPCode: rm.Code, OriginalTTL: origTTL, TransportInfo: transportInfo}, nil
				}
			}
		}

		// Check deadline
		if time.Now().After(deadline) {
			return nil, &net.OpError{Op: "read", Err: &timeoutError{}}
		}
	}
}

// getPort returns the UDP destination port for a given sequence number.
// When ECMP flows are enabled, uses GenerateFlowID for port diversity.
func (t *UDPTracer) getPort(seq int) int {
	if t.config.ECMPFlows > 0 {
		return int(GenerateFlowID(seq))
	}
	offset := (t.config.Port - 1 + (seq - 1)) % 65535
	if offset < 0 {
		offset += 65535
	}
	return offset + 1
}

// buildPayload creates the UDP payload. mtuSize > 0 pads so the packet's
// total IP-layer size (IP header + UDP header + payload) equals mtuSize.
func (t *UDPTracer) buildPayload(ttl, seq int, target net.IP, mtuSize int) []byte {
	payload := []byte(fmt.Sprintf("gtr-%d-%d-%d", time.Now().UnixNano(), ttl, seq))

	if mtuSize > 0 {
		targetPayload := mtuSize - IPHeaderSize(target) - 8 // UDP header is 8 bytes
		if targetPayload > len(payload) {
			payload = append(payload, make([]byte, targetPayload-len(payload))...)
		}
		return payload
	}

	// Pad payload to reach desired probe size (minus IP+UDP header overhead)
	if t.config.ProbeSize > 0 {
		overhead := 28 // 20 bytes IP header + 8 bytes UDP header
		targetPayload := t.config.ProbeSize - overhead
		if targetPayload > len(payload) {
			padding := make([]byte, targetPayload-len(payload))
			payload = append(payload, padding...)
		}
	}

	return payload
}

// getUDPID returns the identifier for this tracer.
func (t *UDPTracer) getUDPID() int {
	return t.id
}

// buildSockaddr creates the appropriate sockaddr structure for the target IP.
func buildSockaddr(target net.IP, port int) syscall.Sockaddr {
	if IsIPv6(target) {
		var addr [16]byte
		copy(addr[:], target.To16())
		return &syscall.SockaddrInet6{
			Port: port,
			Addr: addr,
		}
	}
	var addr [4]byte
	copy(addr[:], target.To4())
	return &syscall.SockaddrInet4{
		Port: port,
		Addr: addr,
	}
}

// timeoutError implements net.Error for timeout handling.
type timeoutError struct{}

func (e *timeoutError) Error() string   { return "timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }
