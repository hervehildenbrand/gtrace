//go:build darwin

package trace

import (
	"fmt"
	"net"
	"syscall"
)

// Darwin socket option numbers not exposed by the syscall package.
const (
	ipDontFrag   = 28 // IP_DONTFRAG
	ipv6DontFrag = 62 // IPV6_DONTFRAG
)

// setDontFragmentProbe sets the Don't Fragment (DF) bit for active probing.
// Darwin has no PMTU-cache enforcement mode, so plain IP_DONTFRAG suffices.
func setDontFragmentProbe(fd socketFD) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipDontFrag, 1)
}

// setDontFragmentV6 sets the IPv6 don't-fragment option.
func setDontFragmentV6(fd socketFD) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6DontFrag, 1)
}

// raiseSocketBuffers sets SO_SNDBUF and SO_RCVBUF on pc to size so jumbo MTU
// probes and replies are not dropped or truncated by small default buffers.
func raiseSocketBuffers(pc net.PacketConn, size int) error {
	sc, ok := pc.(syscall.Conn)
	if !ok {
		return fmt.Errorf("connection type %T does not expose a file descriptor", pc)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, size); e != nil {
			optErr = e
			return
		}
		if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, size); e != nil {
			optErr = e
		}
	})
	if err != nil {
		return err
	}
	return optErr
}
