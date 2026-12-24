package trace

import (
	"bytes"
	"encoding/binary"
	"syscall"
	"testing"
)

func buildIPv4Quoted(ihlWords int, proto byte, dst [4]byte, l4 []byte) []byte {
	hdrLen := ihlWords * 4
	buf := make([]byte, hdrLen+len(l4))
	buf[0] = byte(4<<4 | (ihlWords & 0x0f))
	buf[9] = proto
	copy(buf[16:20], dst[:])
	copy(buf[hdrLen:], l4)
	return buf
}

func buildIPv6Quoted(nextHdr byte, dst [16]byte, l4 []byte) []byte {
	buf := make([]byte, 40+len(l4))
	buf[0] = 6 << 4
	buf[6] = nextHdr
	copy(buf[24:40], dst[:])
	copy(buf[40:], l4)
	return buf
}

func buildEchoL4(msgType byte, id, seq uint16) []byte {
	l4 := make([]byte, 8)
	l4[0] = msgType
	binary.BigEndian.PutUint16(l4[4:6], id)
	binary.BigEndian.PutUint16(l4[6:8], seq)
	return l4
}

func buildPortsL4(srcPort, dstPort uint16) []byte {
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	return l4
}

func TestQuotedTransport(t *testing.T) {
	wantL4 := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	var dst4 [4]byte
	var dst6 [16]byte

	tests := []struct {
		name      string
		data      []byte
		wantProto int
		wantL4    []byte
		wantOK    bool
	}{
		{
			name:      "ipv4 with options IHL=6",
			data:      buildIPv4Quoted(6, 17, dst4, wantL4),
			wantProto: 17,
			wantL4:    wantL4,
			wantOK:    true,
		},
		{
			name:      "ipv6",
			data:      buildIPv6Quoted(58, dst6, wantL4),
			wantProto: 58,
			wantL4:    wantL4,
			wantOK:    true,
		},
		{
			name:   "empty",
			data:   nil,
			wantOK: false,
		},
		{
			name:   "unknown version",
			data:   make([]byte, 40),
			wantOK: false,
		},
		{
			name:   "ipv4 invalid IHL=4",
			data:   []byte{0x44, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			wantOK: false,
		},
		{
			name:   "ipv4 truncated header",
			data:   make([]byte, 19),
			wantOK: false,
		},
		{
			name:   "ipv4 truncated options header",
			data:   buildIPv4Quoted(6, 1, dst4, nil)[:23],
			wantOK: false,
		},
		{
			name:   "ipv6 truncated header",
			data:   buildIPv6Quoted(58, dst6, nil)[:39],
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "ipv4 truncated header" {
				tc.data[0] = 0x45
			}
			if tc.name == "unknown version" {
				tc.data[0] = 0x50
			}
			proto, l4, ok := quotedTransport(tc.data)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			if proto != tc.wantProto {
				t.Errorf("proto = %d, want %d", proto, tc.wantProto)
			}
			if !bytes.Equal(l4, tc.wantL4) {
				t.Errorf("l4 = %x, want %x", l4, tc.wantL4)
			}
		})
	}
}

func TestMatchEcho(t *testing.T) {
	dst4 := [4]byte{192, 0, 2, 1}
	dst6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

	tests := []struct {
		name string
		data []byte
		id   int
		seq  int
		want bool
	}{
		{
			name: "ipv4 valid",
			data: buildIPv4Quoted(5, 1, dst4, buildEchoL4(8, 0x1234, 7)),
			id:   0x1234,
			seq:  7,
			want: true,
		},
		{
			name: "ipv4 wrong seq",
			data: buildIPv4Quoted(5, 1, dst4, buildEchoL4(8, 0x1234, 8)),
			id:   0x1234,
			seq:  7,
			want: false,
		},
		{
			name: "ipv4 seq 65536 matches reply 0",
			data: buildIPv4Quoted(5, 1, dst4, buildEchoL4(8, 0x1234, 0)),
			id:   0x1234,
			seq:  65536,
			want: true,
		},
		{
			name: "ipv4 wrong id",
			data: buildIPv4Quoted(5, 1, dst4, buildEchoL4(8, 0x1235, 7)),
			id:   0x1234,
			seq:  7,
			want: false,
		},
		{
			name: "ipv4 wrong icmp type",
			data: buildIPv4Quoted(5, 1, dst4, buildEchoL4(0, 0x1234, 7)),
			id:   0x1234,
			seq:  7,
			want: false,
		},
		{
			name: "ipv4 options IHL=6 valid",
			data: buildIPv4Quoted(6, 1, dst4, buildEchoL4(8, 0x1234, 7)),
			id:   0x1234,
			seq:  7,
			want: true,
		},
		{
			name: "ipv4 truncated l4",
			data: buildIPv4Quoted(5, 1, dst4, buildEchoL4(8, 0x1234, 7)[:7]),
			id:   0x1234,
			seq:  7,
			want: false,
		},
		{
			name: "ipv6 valid echo request type 128",
			data: buildIPv6Quoted(58, dst6, buildEchoL4(128, 0x4321, 42)),
			id:   0x4321,
			seq:  42,
			want: true,
		},
		{
			name: "ipv6 wrong icmpv6 type",
			data: buildIPv6Quoted(58, dst6, buildEchoL4(129, 0x4321, 42)),
			id:   0x4321,
			seq:  42,
			want: false,
		},
		{
			name: "ipv6 seq 65536 matches reply 0",
			data: buildIPv6Quoted(58, dst6, buildEchoL4(128, 0x4321, 0)),
			id:   0x4321,
			seq:  65536,
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchEcho(tc.data, tc.id, tc.seq); got != tc.want {
				t.Errorf("matchEcho() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchEcho_RewrittenDestination(t *testing.T) {
	// Quoted destination differs from the original target (e.g. rewritten by NAT).
	natDst4 := [4]byte{10, 20, 30, 40}
	pkt4 := buildIPv4Quoted(5, 1, natDst4, buildEchoL4(8, 0x2222, 9))
	if !matchEcho(pkt4, 0x2222, 9) {
		t.Error("expected IPv4 matchEcho to succeed despite rewritten destination")
	}

	natDst6 := [16]byte{0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
	pkt6 := buildIPv6Quoted(58, natDst6, buildEchoL4(128, 0x3333, 10))
	if !matchEcho(pkt6, 0x3333, 10) {
		t.Error("expected IPv6 matchEcho to succeed despite rewritten destination")
	}
}

func TestMatchPorts(t *testing.T) {
	dst4 := [4]byte{10, 99, 99, 99}
	dst6 := [16]byte{0xfd, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}

	tests := []struct {
		name    string
		data    []byte
		proto   int
		srcPort int
		dstPort int
		want    bool
	}{
		{
			name:    "ipv4 udp valid",
			data:    buildIPv4Quoted(5, syscall.IPPROTO_UDP, dst4, buildPortsL4(51234, 33434)),
			proto:   syscall.IPPROTO_UDP,
			srcPort: 51234,
			dstPort: 33434,
			want:    true,
		},
		{
			name:    "ipv4 tcp valid",
			data:    buildIPv4Quoted(5, syscall.IPPROTO_TCP, dst4, buildPortsL4(51234, 80)),
			proto:   syscall.IPPROTO_TCP,
			srcPort: 51234,
			dstPort: 80,
			want:    true,
		},
		{
			name:    "ipv4 options IHL=6 udp valid",
			data:    buildIPv4Quoted(6, syscall.IPPROTO_UDP, dst4, buildPortsL4(51234, 33434)),
			proto:   syscall.IPPROTO_UDP,
			srcPort: 51234,
			dstPort: 33434,
			want:    true,
		},
		{
			name:    "ipv6 udp valid",
			data:    buildIPv6Quoted(syscall.IPPROTO_UDP, dst6, buildPortsL4(51234, 33434)),
			proto:   syscall.IPPROTO_UDP,
			srcPort: 51234,
			dstPort: 33434,
			want:    true,
		},
		{
			name:    "ipv6 tcp valid",
			data:    buildIPv6Quoted(syscall.IPPROTO_TCP, dst6, buildPortsL4(51234, 80)),
			proto:   syscall.IPPROTO_TCP,
			srcPort: 51234,
			dstPort: 80,
			want:    true,
		},
		{
			name:    "wrong src port",
			data:    buildIPv4Quoted(5, syscall.IPPROTO_UDP, dst4, buildPortsL4(51235, 33434)),
			proto:   syscall.IPPROTO_UDP,
			srcPort: 51234,
			dstPort: 33434,
			want:    false,
		},
		{
			name:    "wrong dst port",
			data:    buildIPv4Quoted(5, syscall.IPPROTO_UDP, dst4, buildPortsL4(51234, 33435)),
			proto:   syscall.IPPROTO_UDP,
			srcPort: 51234,
			dstPort: 33434,
			want:    false,
		},
		{
			name:    "wrong proto",
			data:    buildIPv4Quoted(5, syscall.IPPROTO_UDP, dst4, buildPortsL4(51234, 33434)),
			proto:   syscall.IPPROTO_TCP,
			srcPort: 51234,
			dstPort: 33434,
			want:    false,
		},
		{
			name:    "truncated l4",
			data:    buildIPv4Quoted(5, syscall.IPPROTO_UDP, dst4, buildPortsL4(51234, 33434)[:3]),
			proto:   syscall.IPPROTO_UDP,
			srcPort: 51234,
			dstPort: 33434,
			want:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchPorts(tc.data, tc.proto, tc.srcPort, tc.dstPort); got != tc.want {
				t.Errorf("matchPorts() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNewICMPTracer_UniqueIDs(t *testing.T) {
	cfg := DefaultConfig()
	t1 := NewICMPTracer(cfg)
	t2 := NewICMPTracer(cfg)

	if t1.id == t2.id {
		t.Fatalf("expected distinct ICMP IDs, both got %d", t1.id)
	}
	for _, id := range []int{t1.id, t2.id} {
		if id <= 0 || id > 65535 {
			t.Errorf("ICMP ID %d out of range 1..65535", id)
		}
	}
}
