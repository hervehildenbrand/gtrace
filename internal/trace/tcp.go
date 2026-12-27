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

// TCPTracer implements traceroute using TCP SYN probes.
type TCPTracer struct {
	config *Config
	id     int
}

// NewTCPTracer creates a new TCP tracer with the given configuration.
func NewTCPTracer(cfg *Config) *TCPTracer {
	return &TCPTracer{
		config: cfg,
		id:     os.Getpid() & 0xffff,
	}
}

// Trace performs a TCP traceroute to the target IP.
// Supports both IPv4 and IPv6 targets.
func (t *TCPTracer) Trace(ctx context.Context, target net.IP, callback HopCallback) (*hop.TraceResult, error) {
	if t.config.DiscoverMTU {
		// The kernel builds SYN probes via connect(), so their size cannot
		// be varied for active discovery.
		return nil, fmt.Errorf("MTU discovery is not supported with TCP probes; use --protocol icmp or udp")
	}

	result := hop.NewTraceResult(target.String(), target.String())
	result.Protocol = string(ProtocolTCP)
	result.StartTime = time.Now()

	// Open raw socket for receiving ICMP responses based on IP version
	proto := ICMPProtocol(target)
	listenAddr := ListenAddress(target)
	icmpConn, err := icmp.ListenPacket(proto, listenAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to open ICMP socket: %w (try running with sudo)", err)
	}
	defer icmpConn.Close()

	sentAny := false
	for ttl := 1; ttl <= t.config.MaxHops; ttl++ {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}

		h := hop.NewHop(ttl)
		reached := false

		for i := 0; i < t.config.PacketsPerHop; i++ {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			pr, err := t.sendProbe(icmpConn, target, ttl, i)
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

			probe := hop.Probe{IP: pr.IP, RTT: pr.RTT, ResponseTTL: pr.ResponseTTL, IPID: pr.IPID, ICMPType: pr.ICMPType, ICMPCode: pr.ICMPCode, OriginalTTL: pr.OriginalTTL, TransportInfo: pr.TransportInfo}
			h.Probes = append(h.Probes, probe)

			// Set MPLS labels if discovered (first probe with labels wins)
			if len(pr.MPLS) > 0 && len(h.MPLS) == 0 {
				h.SetMPLS(pr.MPLS)
			}

			// Set MTU if discovered
			if pr.MTU > 0 && h.MTU == 0 {
				h.MTU = pr.MTU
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

// sendProbe sends a single TCP SYN probe and waits for response.
// Supports both IPv4 and IPv6 targets.
func (t *TCPTracer) sendProbe(icmpConn *icmp.PacketConn, target net.IP, ttl, seq int) (*probeResult, error) {
	port := t.getPort()

	// Create TCP socket
	domain := SocketDomain(target)
	fd, err := createRawSocket(domain, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("failed to create TCP socket: %w", err)
	}
	defer closeSocket(fd)

	// Set TTL/Hop Limit
	level := ProtocolLevel(target)
	opt := TTLSocketOption(target)
	if err := setSocketTTL(fd, level, opt, ttl); err != nil {
		return nil, fmt.Errorf("failed to set TTL/hop limit: %w", err)
	}

	// Set non-blocking
	if err := setSocketNonBlocking(fd); err != nil {
		return nil, fmt.Errorf("failed to set non-blocking: %w", err)
	}

	// Build destination address
	sa := buildSockaddr(target, port)

	start := time.Now()

	// Initiate TCP connection (will send SYN)
	err = connectSocket(fd, sa)
	if err == nil || isErrConnRefused(err) {
		return &probeResult{IP: target, RTT: time.Since(start)}, nil
	}
	// Non-blocking connect returns EINPROGRESS while the handshake is in flight;
	// any other immediate error (e.g. ENETUNREACH) means the probe failed.
	if !isErrInProgress(err) {
		return nil, fmt.Errorf("connect failed: %w", err)
	}

	srcPort, err := localPort(fd)
	if err != nil {
		return nil, fmt.Errorf("failed to get local TCP port: %w", err)
	}

	deadline := start.Add(t.config.Timeout)

	// Protocol number for parsing ICMP messages
	protoNum := ICMPProtocolNum(target)

	// Enable TTL control messages for NAT detection (IPv4 only)
	isV6 := IsIPv6(target)
	if !isV6 && t.config.DetectNAT {
		_ = icmpConn.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true)
	}

	// Wait for ICMP response or TCP connection.
	// Use short ICMP read intervals scaled to elapsed time so we can poll the
	// TCP socket between reads without delaying fast SYN-ACK/RST detection.
	reply := make([]byte, 1500)
	state := connPending
	for {
		// Poll the TCP socket until it reaches the target or fails permanently.
		// Once connFailed is observed, SO_ERROR has been cleared by the kernel,
		// so re-polling would misreport the cleared error as connected.
		state = nextConnState(state, fd)
		if state == connReached {
			return &probeResult{IP: target, RTT: time.Since(start)}, nil
		}

		if time.Now().After(deadline) {
			return nil, &timeoutError{}
		}

		icmpDeadline := time.Now().Add(icmpSlice(time.Since(start)))
		if icmpDeadline.After(deadline) {
			icmpDeadline = deadline
		}
		if err := icmpConn.SetReadDeadline(icmpDeadline); err != nil {
			return nil, fmt.Errorf("failed to set deadline: %w", err)
		}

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
			if isTimeout(err) {
				continue // Loop back to check TCP and deadline
			}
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
				if matchPorts(body.Data, syscall.IPPROTO_TCP, srcPort, port) {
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

		// Check for Destination Unreachable (target reached but filtered)
		if isDestUnreachable(rm.Type, target) {
			if body, ok := rm.Body.(*icmp.DstUnreach); ok {
				if matchPorts(body.Data, syscall.IPPROTO_TCP, srcPort, port) {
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

	}
}

// getPort returns the TCP destination port.
func (t *TCPTracer) getPort() int {
	if t.config.Port <= 0 {
		return DefaultPort(ProtocolTCP)
	}
	return t.config.Port
}

// getTCPID returns the identifier for this tracer.
func (t *TCPTracer) getTCPID() int {
	return t.id
}

// connState represents the observed state of a non-blocking TCP connect probe.
type connState int

const (
	connPending connState = iota
	connReached
	connFailed
)

// nextConnState polls fd unless a terminal failure has already been latched.
func nextConnState(prev connState, fd socketFD) connState {
	if prev == connFailed {
		return connFailed
	}
	return tcpConnState(fd)
}

// tcpConnState checks whether the non-blocking TCP connection completed,
// was refused (target reached), failed, or is still pending.
func tcpConnState(fd socketFD) connState {
	ready, err := pollWritable(socketFDInt(fd))
	if err != nil || !ready {
		return connPending
	}

	// Socket is writable or errored - check SO_ERROR once (reading clears it).
	val, err := getSocketError(fd)
	if err != nil {
		return connFailed
	}
	// val == 0 means connected, ECONNREFUSED means RST received (target reached).
	if val == 0 || val == int(errConnRefused) {
		return connReached
	}
	return connFailed
}

// icmpSlice returns the ICMP read wait window for the current probe age,
// clamped to [200µs, 5ms].
func icmpSlice(elapsed time.Duration) time.Duration {
	const (
		minSlice = 200 * time.Microsecond
		maxSlice = 5 * time.Millisecond
	)
	d := elapsed / 10
	if d < minSlice {
		return minSlice
	}
	if d > maxSlice {
		return maxSlice
	}
	return d
}
