//go:build !windows

package trace

import (
	"context"
	"fmt"
	"syscall"
	"testing"
)

func TestIsLocalSendError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"wrapped ENETUNREACH", fmt.Errorf("send: %w", syscall.ENETUNREACH), true},
		{"wrapped EHOSTUNREACH", fmt.Errorf("send: %w", syscall.EHOSTUNREACH), true},
		{"wrapped EINVAL", fmt.Errorf("send: %w", syscall.EINVAL), true},
		{"wrapped EACCES", fmt.Errorf("send: %w", syscall.EACCES), true},
		{"wrapped EPERM", fmt.Errorf("send: %w", syscall.EPERM), true},
		{"wrapped EADDRNOTAVAIL", fmt.Errorf("send: %w", syscall.EADDRNOTAVAIL), true},
		{"wrapped ENETDOWN", fmt.Errorf("send: %w", syscall.ENETDOWN), true},
		{"EMSGSIZE", syscall.EMSGSIZE, false},
		{"ENOBUFS", syscall.ENOBUFS, false},
		{"timeoutError", &timeoutError{}, false},
		{"deadline exceeded", context.DeadlineExceeded, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isLocalSendError(tt.err); got != tt.want {
				t.Errorf("isLocalSendError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
