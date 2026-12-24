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
	config    *Config
	id        int
	flowPorts map[int]int
}

// NewUDPTracer creates a new UDP tracer with the given configuration.
func NewUDPTracer(cfg *Config) *UDPTracer {
	return &UDPTracer{
		config:    cfg,
		id:        os.Getpid() & 0xffff,
		flowPorts: make(map[int]int),
	}
}

// Trace performs a UDP traceroute to the target IP.
// Supports both IPv4 and IPv6 targets.
func (t *UDPTracer) Trace(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
	result := hop.NewTraceResult(target.String(), target.String())
	result.Protocol = string(ProtocolUDP)
	result.StartTime = time.Now()

	// Open raw socket for receiving ICMP responses based on IP version.
	// net.ListenPacket exposes the fd so socket buffer sizes can be raised.
	proto := ICMPProtocol(target)
	listenAddr := ListenAddress(target)
	pc, err := net.ListenPacket(proto, listenAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to open ICMP socket: %w (try running with sudo)", err)
	}
	defer pc.Close()

	conn := &icmpConn{pc: pc}
	if !IsIPv6(target) {
		conn.p4 = ipv4.NewPacketConn(pc)
	}

	var mtuState *MTUProbeState
	if t.config.DiscoverMTU {
		mtuState = newMTUStateForTarget(target)
		if err := raiseSocketBuffers(pc, max(mtuState.Candidate+1024, 65536)); err != nil {
			return nil, fmt.Errorf("failed to raise socket buffers: %w", err)
		}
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
				pr, err := t.sendProbe(conn, target, ttl, probeNum, 0, size)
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
			pr, err := t.sendProbe(conn, target, ttl, probeNum, flowID, 0)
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
			finishReached(result, h, mtuState)
			break
		}
		if blockedAt(h) {
			break
		}
	}

	if !result.ReachedTarget && ctx.Err() != nil {
		return result, ctx.Err()
	}

	result.EndTime = time.Now()
	return result, nil
}

// sendProbe sends a single UDP probe and waits for ICMP response.
// Supports both IPv4 and IPv6 targets. flowID > 0 keeps the 5-tuple stable
// across hops and distinguishes probes by UDP length. mtuSize > 0 pads the
// probe to that total IP-layer size.
func (t *UDPTracer) sendProbe(conn *icmpConn, target net.IP, ttl, seq, flowID, mtuSize int) (*probeResult, error) {
	port := t.probePort(seq, flowID)

	// Create UDP socket with specific TTL/Hop Limit
	fd, err := t.openUDPSocket(target, flowID)
	if err != nil {
		return nil, err
	}
	defer closeSocket(fd)

	// Set TTL/Hop Limit
	level := ProtocolLevel(target)
	opt := TTLSocketOption(target)
	if err := setSocketTTL(fd, level, opt, ttl); err != nil {
		return nil, fmt.Errorf("failed to set TTL/hop limit: %w", err)
	}

	// Set Don't Fragment bit and raise send buffer for MTU discovery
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
		bufSize := max(mtuSize+1024, 65536)
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, bufSize); err != nil {
			return nil, fmt.Errorf("failed to raise UDP send buffer: %w", err)
		}
	}

	// Build destination address
	sa := buildSockaddr(target, port)

	// Build payload
	payload := t.buildProbePayload(ttl, seq, flowID, target, mtuSize)
	udpLen := 8 + len(payload)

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
	if flowID > 0 {
		t.saveFlowPort(flowID, srcPort)
	}

	// Set read deadline on ICMP socket
	deadline := start.Add(t.config.Timeout)
	if err := conn.pc.SetReadDeadline(deadline); err != nil {
		return nil, fmt.Errorf("failed to set deadline: %w", err)
	}

	// Protocol number for parsing ICMP messages
	protoNum := ICMPProtocolNum(target)

	// Enable TTL control messages for NAT detection (IPv4 only)
	isV6 := IsIPv6(target)
	if !isV6 && t.config.DetectNAT {
		_ = conn.p4.SetControlMessage(ipv4.FlagTTL, true)
	}

	// Wait for ICMP response
	reply := make([]byte, 1500)
	for {
		var n int
		var peer net.Addr
		var responseTTL int

		if !isV6 && t.config.DetectNAT {
			var cm *ipv4.ControlMessage
			n, cm, peer, err = conn.p4.ReadFrom(reply)
			if cm != nil {
				responseTTL = cm.TTL
			}
		} else {
			n, peer, err = conn.pc.ReadFrom(reply)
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
				if matchPorts(body.Data, syscall.IPPROTO_UDP, srcPort, port) && (flowID == 0 || matchUDPLength(body.Data, udpLen)) {
					mplsLabels, ifInfo := convertExtensions(body.Extensions)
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
				if matchPorts(body.Data, syscall.IPPROTO_UDP, srcPort, port) && (flowID == 0 || matchUDPLength(body.Data, udpLen)) {
					mtu, _ := ParseMTUFromICMPv6PacketTooBig(reply[:n])
					return &probeResult{IP: peerIP, RTT: rtt, ResponseTTL: responseTTL, MTU: mtu, ICMPType: 2, ICMPCode: rm.Code}, nil
				}
			}
		}

		// Check for Destination Unreachable (target reached, port unreachable)
		if isDestUnreachable(rm.Type, target) {
			if body, ok := rm.Body.(*icmp.DstUnreach); ok {
				if matchPorts(body.Data, syscall.IPPROTO_UDP, srcPort, port) && (flowID == 0 || matchUDPLength(body.Data, udpLen)) {
					// Check for IPv4 Fragmentation Needed (Code 4) with MTU discovery
					var mtu int
					if !isV6 && rm.Code == 4 && t.config.DiscoverMTU && n >= 8 {
						mtu = int(reply[6])<<8 | int(reply[7])
						if mtu < MinMTU {
							mtu = 0
						}
					}
					mplsLabels, ifInfo := convertExtensions(body.Extensions)
					ipid := ExtractIPID(body.Data)
					origTTL := ExtractOriginalTTL(body.Data)
					ipHdrSize := IPHeaderSize(target)
					var transportInfo *hop.TransportInfo
					if t.config.Decode {
						transportInfo = ExtractTransportInfo(body.Data, ipHdrSize, string(t.config.Protocol))
					}
					return &probeResult{IP: peerIP, RTT: rtt, MPLS: mplsLabels, ResponseTTL: responseTTL, MTU: mtu, IPID: ipid, ICMPType: 3, ICMPCode: rm.Code, OriginalTTL: origTTL, InterfaceInfo: ifInfo, TransportInfo: transportInfo}, nil
				}
			}
		}

		// Check deadline
		if time.Now().After(deadline) {
			return nil, &net.OpError{Op: "read", Err: &timeoutError{}}
		}
	}
}

// probePort returns the UDP destination port for a probe. When flowID > 0,
// the port depends only on flowID so the flow stays stable across hops.
func (t *UDPTracer) probePort(seq, flowID int) int {
	if flowID > 0 {
		return int(GenerateFlowID(flowID))
	}
	return t.getPort(seq)
}

// openUDPSocket creates a UDP probe socket, rebinding the saved source port
// when flowID > 0 already has one.
func (t *UDPTracer) openUDPSocket(target net.IP, flowID int) (socketFD, error) {
	fd, err := createRawSocket(SocketDomain(target), syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return invalidSocket, fmt.Errorf("failed to create UDP socket: %w", err)
	}
	if flowID > 0 && t.flowPorts[flowID] > 0 {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
			closeSocket(fd)
			return invalidSocket, fmt.Errorf("failed to set SO_REUSEADDR: %w", err)
		}
		bindIP := net.IPv4zero
		if IsIPv6(target) {
			bindIP = net.IPv6zero
		}
		if err := syscall.Bind(int(fd), buildSockaddr(bindIP, t.flowPorts[flowID])); err != nil {
			closeSocket(fd)
			return invalidSocket, fmt.Errorf("failed to bind UDP flow port %d: %w", t.flowPorts[flowID], err)
		}
	}
	return fd, nil
}

// saveFlowPort records the local UDP source port assigned to flowID.
func (t *UDPTracer) saveFlowPort(flowID, srcPort int) {
	if t.flowPorts == nil {
		t.flowPorts = make(map[int]int)
	}
	t.flowPorts[flowID] = srcPort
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

// buildProbePayload builds the UDP payload for a probe. When flowID > 0 and
// mtuSize == 0, it varies length by seq % 256 so late replies sharing an ECMP
// 5-tuple remain distinguishable; if growing would exceed 1500 total IP bytes,
// it shrinks the padding instead (never below the base prefix).
func (t *UDPTracer) buildProbePayload(ttl, seq, flowID int, target net.IP, mtuSize int) []byte {
	payload := t.buildPayload(ttl, seq, target, mtuSize)
	if flowID > 0 && mtuSize == 0 {
		offset := seq % 256
		hdr := IPHeaderSize(target) + 8
		if hdr+len(payload)+offset > 1500 {
			minLen := len(fmt.Sprintf("gtr-%d-%d", ttl, seq))
			newLen := len(payload) - offset
			if newLen < minLen {
				newLen = minLen
			}
			payload = payload[:newLen]
		} else {
			payload = append(payload, make([]byte, offset)...)
		}
	}
	return payload
}

// buildPayload creates the UDP payload. mtuSize > 0 (or config.ProbeSize > 0)
// pads so the packet's total IP-layer size (IP header + UDP header + payload) matches it.
func (t *UDPTracer) buildPayload(ttl, seq int, target net.IP, mtuSize int) []byte {
	payload := []byte(fmt.Sprintf("gtr-%d-%d", ttl, seq))

	targetSize := mtuSize
	if targetSize == 0 {
		targetSize = t.config.ProbeSize
	}
	if targetSize > 0 {
		targetPayload := targetSize - IPHeaderSize(target) - 8 // UDP header is 8 bytes
		if targetPayload > len(payload) {
			payload = append(payload, make([]byte, targetPayload-len(payload))...)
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
