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
