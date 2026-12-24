package trace

import (
	"net"
	"syscall"
	"testing"
)

func TestNewUDPTracer_CreatesTracer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocol = ProtocolUDP
	tracer := NewUDPTracer(cfg)

	if tracer == nil {
		t.Fatal("expected non-nil tracer")
	}
	if tracer.config != cfg {
		t.Error("expected config to be stored")
	}
}

func TestUDPTracer_GetPort_ReturnsSequentialPorts(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Port = 33434
	tracer := NewUDPTracer(cfg)

	port1 := tracer.getPort(1)
	port2 := tracer.getPort(2)
	port3 := tracer.getPort(3)

	if port1 != 33434 {
		t.Errorf("expected port 33434, got %d", port1)
	}
	if port2 != 33435 {
		t.Errorf("expected port 33435, got %d", port2)
	}
	if port3 != 33436 {
		t.Errorf("expected port 33436, got %d", port3)
	}
}

func TestUDPPort_Wraps(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Port = 65535
	tracer := NewUDPTracer(cfg)

	if got := tracer.getPort(1); got != 65535 {
		t.Errorf("getPort(1) = %d, want 65535", got)
	}
	if got := tracer.getPort(2); got != 1 {
		t.Errorf("getPort(2) = %d, want 1", got)
	}
}

func TestUDPTracer_BuildPayload_CreatesValidPayload(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewUDPTracer(cfg)

	payload := tracer.buildPayload(1, 1, net.ParseIP("8.8.8.8"), 0)

	if len(payload) == 0 {
		t.Error("expected non-empty payload")
	}
}

func TestUDPTracer_GetUDPID_ReturnsProcessID(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewUDPTracer(cfg)

	id := tracer.getUDPID()

	if id == 0 {
		t.Error("expected non-zero UDP ID")
	}
	if id > 65535 {
		t.Error("UDP ID should fit in 16 bits")
	}
}

func TestUDPTracer_BuildSockaddr_IPv4(t *testing.T) {
	target := net.ParseIP("8.8.8.8")
	port := 33434

	sa := buildSockaddr(target, port)

	sa4, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		t.Fatalf("expected SockaddrInet4, got %T", sa)
	}
	if sa4.Port != port {
		t.Errorf("expected port %d, got %d", port, sa4.Port)
	}
	// 8.8.8.8
	expected := [4]byte{8, 8, 8, 8}
	if sa4.Addr != expected {
		t.Errorf("expected addr %v, got %v", expected, sa4.Addr)
	}
}

func TestUDPTracer_BuildSockaddr_IPv6(t *testing.T) {
	target := net.ParseIP("2001:4860:4860::8888")
	port := 33434

	sa := buildSockaddr(target, port)

	sa6, ok := sa.(*syscall.SockaddrInet6)
	if !ok {
		t.Fatalf("expected SockaddrInet6, got %T", sa)
	}
	if sa6.Port != port {
		t.Errorf("expected port %d, got %d", port, sa6.Port)
	}
	// Verify first bytes match
	if sa6.Addr[0] != 0x20 || sa6.Addr[1] != 0x01 {
		t.Errorf("expected addr to start with 2001, got %x%x", sa6.Addr[0], sa6.Addr[1])
	}
}

func TestUDPTracer_IsOurProbe_IPv4(t *testing.T) {
	// Build mock data: 20 byte IPv4 header + 8 byte UDP header
	data := make([]byte, 28)
	data[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	data[9] = syscall.IPPROTO_UDP
	// Src port 51234 (0xc822) at offset 20-21, dest port 33434 (0x829a) at offset 22-23
	data[20] = 0xc8
	data[21] = 0x22
	data[22] = 0x82
	data[23] = 0x9a

	if !matchPorts(data, syscall.IPPROTO_UDP, 51234, 33434) {
		t.Error("expected probe to be recognized as ours")
	}
	if matchPorts(data, syscall.IPPROTO_UDP, 51234, 33435) {
		t.Error("expected different port to not match")
	}
}

func TestUDPTracer_IsOurProbe_IPv6(t *testing.T) {
	// Build mock data: 40 byte IPv6 header + 8 byte UDP header
	data := make([]byte, 48)
	data[0] = 0x60 // IPv6
	data[6] = syscall.IPPROTO_UDP
	// Src port 51234 (0xc822) at offset 40-41, dest port 33434 (0x829a) at offset 42-43
	data[40] = 0xc8
	data[41] = 0x22
	data[42] = 0x82
	data[43] = 0x9a

	if !matchPorts(data, syscall.IPPROTO_UDP, 51234, 33434) {
		t.Error("expected IPv6 probe to be recognized as ours")
	}
	if matchPorts(data, syscall.IPPROTO_UDP, 51234, 33435) {
		t.Error("expected different port to not match")
	}
}

func TestRaiseSocketBuffers(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()

	if err := raiseSocketBuffers(pc, 65536); err != nil {
		t.Errorf("raiseSocketBuffers(udp4, 65536) = %v, want nil", err)
	}
}

func TestUDPFlow_StablePorts(t *testing.T) {
	tr := NewUDPTracer(&Config{ECMPFlows: 2, Port: 33434})
	target := net.ParseIP("127.0.0.1")

	srcByFlow := make(map[int]int)
	dstByFlow := make(map[int]int)
	seq := 0

	for run := 1; run <= 2; run++ {
		for ttl := 1; ttl <= 5; ttl++ {
			for flowID := 1; flowID <= 2; flowID++ {
				seq++
				dstPort := tr.probePort(seq, flowID)
				fd, err := tr.openUDPSocket(target, flowID)
				if err != nil {
					t.Fatalf("run=%d ttl=%d flow=%d openUDPSocket: %v", run, ttl, flowID, err)
				}
				if err := setSocketTTL(fd, ProtocolLevel(target), TTLSocketOption(target), ttl); err != nil {
					closeSocket(fd)
					t.Fatalf("run=%d ttl=%d flow=%d setSocketTTL: %v", run, ttl, flowID, err)
				}
				if err := sendToSocket(fd, []byte("probe"), 0, buildSockaddr(target, dstPort)); err != nil {
					closeSocket(fd)
					t.Fatalf("run=%d ttl=%d flow=%d sendToSocket: %v", run, ttl, flowID, err)
				}
				srcPort, err := localPort(fd)
				closeSocket(fd)
				if err != nil {
					t.Fatalf("run=%d ttl=%d flow=%d localPort: %v", run, ttl, flowID, err)
				}
				if srcPort <= 0 {
					t.Fatalf("run=%d ttl=%d flow=%d got non-positive srcPort %d", run, ttl, flowID, srcPort)
				}
				tr.saveFlowPort(flowID, srcPort)

				if prev, ok := srcByFlow[flowID]; ok && prev != srcPort {
					t.Errorf("run=%d ttl=%d flow=%d srcPort=%d, want %d", run, ttl, flowID, srcPort, prev)
				} else {
					srcByFlow[flowID] = srcPort
				}
				if prev, ok := dstByFlow[flowID]; ok && prev != dstPort {
					t.Errorf("run=%d ttl=%d flow=%d dstPort=%d, want %d", run, ttl, flowID, dstPort, prev)
				} else {
					dstByFlow[flowID] = dstPort
				}
				if got := tr.flowPorts[flowID]; got != srcPort {
					t.Errorf("run=%d ttl=%d flow=%d flowPorts[%d]=%d, want %d", run, ttl, flowID, flowID, got, srcPort)
				}
			}
		}
	}

	if dstByFlow[1] == dstByFlow[2] {
		t.Errorf("flow 1 dstPort %d equals flow 2 dstPort %d, want distinct", dstByFlow[1], dstByFlow[2])
	}
}

func TestUDPTracer_BuildProbePayload_ECMPLengthBoundedAndDistinct(t *testing.T) {
	targets := []struct {
		name string
		ip   net.IP
	}{
		{"ipv4", net.ParseIP("192.0.2.1")},
		{"ipv6", net.ParseIP("2001:db8::1")},
	}
	seqs := []int{1, 65, 129, 193}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.ProbeSize = 1500
			tr := NewUDPTracer(cfg)

			hdr := IPHeaderSize(tc.ip) + 8
			seen := make(map[int]int)
			for _, seq := range seqs {
				payload := tr.buildProbePayload(1, seq, 1, tc.ip, 0)
				udpLen := 8 + len(payload)
				totalIP := hdr + len(payload)
				if totalIP > 1500 {
					t.Errorf("seq=%d: total IP size %d exceeds 1500 (hdr=%d payload=%d)", seq, totalIP, hdr, len(payload))
				}
				if prev, dup := seen[udpLen]; dup {
					t.Errorf("seq=%d: UDP length %d collides with seq=%d", seq, udpLen, prev)
				}
				seen[udpLen] = seq
			}
		})
	}
}
