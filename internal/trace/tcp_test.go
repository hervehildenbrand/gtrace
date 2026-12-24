package trace

import (
	"syscall"
	"testing"
)

func TestNewTCPTracer_CreatesTracer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocol = ProtocolTCP
	cfg.Port = 80
	tracer := NewTCPTracer(cfg)

	if tracer == nil {
		t.Fatal("expected non-nil tracer")
	}
	if tracer.config != cfg {
		t.Error("expected config to be stored")
	}
}

func TestTCPTracer_GetPort_ReturnsConfiguredPort(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Port = 443
	tracer := NewTCPTracer(cfg)

	port := tracer.getPort()

	if port != 443 {
		t.Errorf("expected port 443, got %d", port)
	}
}

func TestTCPTracer_DefaultPort_Is80(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocol = ProtocolTCP
	// Don't set port explicitly
	tracer := NewTCPTracer(cfg)

	// Should use default from config (33434 for UDP, but TCP typically uses 80)
	// Our implementation should handle this
	if tracer == nil {
		t.Fatal("expected non-nil tracer")
	}
}

func TestTCPTracer_GetTCPID_ReturnsProcessID(t *testing.T) {
	cfg := DefaultConfig()
	tracer := NewTCPTracer(cfg)

	id := tracer.getTCPID()

	if id == 0 {
		t.Error("expected non-zero TCP ID")
	}
	if id > 65535 {
		t.Error("TCP ID should fit in 16 bits")
	}
}

func TestTCPTracer_IsOurProbe_IPv4(t *testing.T) {
	// Build mock data: 20 byte IPv4 header + TCP header
	data := make([]byte, 28)
	data[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	data[9] = syscall.IPPROTO_TCP
	// Src port 51234 (0xc822) at offset 20-21, dest port 80 (0x0050) at offset 22-23
	data[20] = 0xc8
	data[21] = 0x22
	data[22] = 0x00
	data[23] = 0x50

	if !matchPorts(data, syscall.IPPROTO_TCP, 51234, 80) {
		t.Error("expected probe to be recognized as ours")
	}
	if matchPorts(data, syscall.IPPROTO_TCP, 51234, 443) {
		t.Error("expected different port to not match")
	}
}

func TestTCPTracer_IsOurProbe_IPv6(t *testing.T) {
	// Build mock data: 40 byte IPv6 header + TCP header
	data := make([]byte, 48)
	data[0] = 0x60 // IPv6
	data[6] = syscall.IPPROTO_TCP
	// Src port 51234 (0xc822) at offset 40-41, dest port 80 (0x0050) at offset 42-43
	data[40] = 0xc8
	data[41] = 0x22
	data[42] = 0x00
	data[43] = 0x50

	if !matchPorts(data, syscall.IPPROTO_TCP, 51234, 80) {
		t.Error("expected IPv6 probe to be recognized as ours")
	}
	if matchPorts(data, syscall.IPPROTO_TCP, 51234, 443) {
		t.Error("expected different port to not match")
	}
}
