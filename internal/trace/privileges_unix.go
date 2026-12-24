//go:build !windows

package trace

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const capNetRaw = 1 << 13

// CheckPrivileges verifies that the current process has the necessary privileges
// to perform raw socket operations (required for traceroute).
// On Linux, when CapEff is readable from /proc/self/status, it is authoritative
// even for root (e.g. Docker --cap-drop NET_RAW).
func CheckPrivileges() error {
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		if has, known := netRawFromStatus(string(data)); known {
			if has {
				return nil
			}
			return missingPrivilegesError()
		}
	}

	// Non-Linux Unix systems (macOS, BSD) have no /proc/self/status CapEff.
	if os.Geteuid() == 0 {
		return nil
	}

	return missingPrivilegesError()
}

func missingPrivilegesError() error {
	return fmt.Errorf("gtrace requires elevated privileges for raw socket access.\n\nRun with: sudo %s", strings.Join(os.Args, " "))
}

// HasNetRawCapability checks if the current process has CAP_NET_RAW capability (Linux only).
// On non-Linux Unix systems (macOS, BSD), this always returns false since capabilities aren't supported.
func HasNetRawCapability() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	has, known := netRawFromStatus(string(data))
	return known && has
}

// netRawFromStatus parses CAP_NET_RAW (bit 13) from Linux /proc/self/status content.
// known is false when no valid CapEff line is present.
func netRawFromStatus(status string) (has, known bool) {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false, false
		}
		capMask, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			return false, false
		}
		return (capMask & capNetRaw) != 0, true
	}
	return false, false
}
