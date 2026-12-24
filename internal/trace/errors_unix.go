//go:build !windows

package trace

import (
	"errors"
	"syscall"
)

// Platform-specific error codes for Unix systems.
var (
	// errInProgress indicates a non-blocking connect is in progress.
	errInProgress = syscall.EINPROGRESS

	// errConnRefused indicates the connection was refused (RST received).
	errConnRefused = syscall.ECONNREFUSED
)

// isErrInProgress checks if the error indicates a connection in progress.
func isErrInProgress(err error) bool {
	return err == syscall.EINPROGRESS
}

// isErrConnRefused checks if the error indicates connection refused.
func isErrConnRefused(err error) bool {
	return err == syscall.ECONNREFUSED
}

// isLocalSendError reports whether err is a local socket/routing failure
// rather than a transient buffer shortage, EMSGSIZE, or timeout.
func isLocalSendError(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.ENETDOWN)
}
