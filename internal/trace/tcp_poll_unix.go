//go:build !windows

package trace

import (
	"errors"

	"golang.org/x/sys/unix"
)

// pollWritable reports whether fd is writable (or has a pending error/hangup)
// without blocking, avoiding select's FD_SETSIZE limit.
func pollWritable(fd int) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for {
		n, err := unix.Poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		return n > 0 && fds[0].Revents&(unix.POLLOUT|unix.POLLERR|unix.POLLHUP) != 0, nil
	}
}
