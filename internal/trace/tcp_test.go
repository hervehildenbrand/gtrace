package trace

import (
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
	if got := DefaultPort(ProtocolTCP); got != 80 {
		t.Errorf("DefaultPort(ProtocolTCP) = %d, want 80", got)
	}
	if got := DefaultPort(ProtocolUDP); got != 33434 {
		t.Errorf("DefaultPort(ProtocolUDP) = %d, want 33434", got)
	}
	tracer := NewTCPTracer(&Config{Protocol: ProtocolTCP})
	if got := tracer.getPort(); got != 80 {
		t.Errorf("NewTCPTracer(&Config{Protocol: ProtocolTCP}).getPort() = %d, want 80", got)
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

func TestPollWritable_HighFD(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	connCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		connCh <- c
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	if server := <-connCh; server != nil {
		defer server.Close()
	}

	raw, err := client.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}

	var rlim syscall.Rlimit
	hasRlimit := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim) == nil
	canUse1100 := hasRlimit && rlim.Cur > 1100
	if hasRlimit && !canUse1100 {
		newCur := uint64(2048)
		if rlim.Max < newCur {
			newCur = rlim.Max
		}
		if newCur > 1100 {
			rlim.Cur = newCur
			if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rlim) == nil {
				canUse1100 = true
			}
		}
	}

	for _, target := range []int{31, 32, 63, 64, 1100} {
		t.Run(fmt.Sprintf("fd_%d", target), func(t *testing.T) {
			if target == 1100 && !canUse1100 {
				t.Skip("RLIMIT_NOFILE cannot be raised above 1100")
			}
			var occupied bool
			var dupErr error
			var ready bool
			var pollErr error
			ctrlErr := raw.Control(func(fd uintptr) {
				if _, err := unix.FcntlInt(uintptr(target), unix.F_GETFD, 0); err == nil {
					occupied = true
					return
				}
				dupErr = unix.Dup2(int(fd), target)
				if dupErr != nil {
					return
				}
				defer syscall.Close(target)
				ready, pollErr = pollWritable(target)
			})
			if ctrlErr != nil {
				t.Fatalf("Control: %v", ctrlErr)
			}
			if occupied {
				t.Skipf("fd %d already in use by test process", target)
			}
			if dupErr != nil {
				t.Fatalf("Dup2 to %d: %v", target, dupErr)
			}
			if pollErr != nil {
				t.Fatalf("pollWritable(%d) error: %v", target, pollErr)
			}
			if !ready {
				t.Fatalf("pollWritable(%d) = false, want true", target)
			}
		})
	}
}

func TestTCPConnState_FailureStaysFailed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	addr := ln.Addr().(*net.TCPAddr)
	resetDone := make(chan struct{})
	go func() {
		defer close(resetDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		tc := c.(*net.TCPConn)
		_ = tc.SetLinger(0)
		_ = tc.Close()
	}()

	fd, err := createRawSocket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		t.Fatalf("createRawSocket: %v", err)
	}
	defer closeSocket(fd)

	if err := setSocketNonBlocking(fd); err != nil {
		t.Fatalf("setSocketNonBlocking: %v", err)
	}

	sa := buildSockaddr(addr.IP, addr.Port)
	if err := connectSocket(fd, sa); err != nil && !isErrInProgress(err) {
		t.Fatalf("connectSocket: %v", err)
	}

	<-resetDone

	// Wait for the RST to register on the client socket without calling SO_ERROR.
	fds := []unix.PollFd{{Fd: int32(socketFDInt(fd)), Events: unix.POLLIN}}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		n, err := unix.Poll(fds, 10)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.Fatalf("Poll: %v", err)
		}
		if n > 0 && fds[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0 {
			break
		}
	}

	first := tcpConnState(fd)
	if first != connFailed {
		t.Fatalf("first tcpConnState(fd) = %v, want connFailed (%v)", first, connFailed)
	}

	// State tracking must latch connFailed instead of re-polling SO_ERROR.
	latched := nextConnState(first, fd)
	if latched != connFailed {
		t.Fatalf("nextConnState(connFailed, fd) = %v, want connFailed (%v)", latched, connFailed)
	}

	// Confirm the underlying kernel clears SO_ERROR on first read so re-polling
	// would falsely report connReached.
	if repolled := tcpConnState(fd); repolled != connReached {
		t.Fatalf("second raw tcpConnState(fd) = %v, want connReached (%v) after SO_ERROR clear", repolled, connReached)
	}
}

func TestIcmpSlice(t *testing.T) {
	cases := []struct {
		elapsed time.Duration
		want    time.Duration
	}{
		{-time.Millisecond, 200 * time.Microsecond},
		{0, 200 * time.Microsecond},
		{10 * time.Millisecond, time.Millisecond},
		{time.Second, 5 * time.Millisecond},
	}
	for _, tc := range cases {
		if got := icmpSlice(tc.elapsed); got != tc.want {
			t.Errorf("icmpSlice(%v) = %v, want %v", tc.elapsed, got, tc.want)
		}
	}
}
