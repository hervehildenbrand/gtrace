package trace

import (
	"encoding/binary"
	"os"
	"sync"
	"sync/atomic"
)

const (
	ianaProtoICMP      = 1
	ianaProtoICMPv6    = 58
	icmpEchoRequest    = 8
	icmpv6EchoRequest  = 128
	ipv4MinHeaderBytes = 20
	ipv6HeaderBytes    = 40
)

var (
	icmpIDOnce sync.Once
	icmpIDSeq  atomic.Uint32
)

// nextICMPID returns a process-unique 16-bit ICMP identifier in 1..65535.
func nextICMPID() int {
	icmpIDOnce.Do(func() {
		icmpIDSeq.Store(uint32(os.Getpid()))
	})
	for {
		if id := uint16(icmpIDSeq.Add(1)); id != 0 {
			return int(id)
		}
	}
}

// quotedTransport parses the quoted IP header from an ICMP error payload and
// returns its transport protocol number and L4 bytes.
func quotedTransport(data []byte) (proto int, l4 []byte, ok bool) {
	if len(data) == 0 {
		return 0, nil, false
	}
	switch data[0] >> 4 {
	case 4:
		ihl := int(data[0]&0x0f) * 4
		if ihl < ipv4MinHeaderBytes || len(data) < ihl {
			return 0, nil, false
		}
		return int(data[9]), data[ihl:], true
	case 6:
		if len(data) < ipv6HeaderBytes {
			return 0, nil, false
		}
		return int(data[6]), data[ipv6HeaderBytes:], true
	default:
		return 0, nil, false
	}
}

// matchEcho reports whether an ICMP error payload quotes an Echo Request
// matching id and seq (compared modulo 65536).
func matchEcho(data []byte, id, seq int) bool {
	proto, l4, ok := quotedTransport(data)
	if !ok || len(l4) < 8 {
		return false
	}
	isEchoReq := (proto == ianaProtoICMP && l4[0] == icmpEchoRequest) ||
		(proto == ianaProtoICMPv6 && l4[0] == icmpv6EchoRequest)
	if !isEchoReq {
		return false
	}
	// Do not compare the quoted destination IP: NAT rewrites it.
	return binary.BigEndian.Uint16(l4[4:6]) == uint16(id) &&
		binary.BigEndian.Uint16(l4[6:8]) == uint16(seq)
}

// matchPorts reports whether an ICMP error payload quotes a transport header
// for proto with the given source and destination ports.
func matchPorts(data []byte, proto, srcPort, dstPort int) bool {
	gotProto, l4, ok := quotedTransport(data)
	if !ok || gotProto != proto || len(l4) < 4 {
		return false
	}
	// Do not compare the quoted destination IP: NAT rewrites it.
	return binary.BigEndian.Uint16(l4[0:2]) == uint16(srcPort) &&
		binary.BigEndian.Uint16(l4[2:4]) == uint16(dstPort)
}
