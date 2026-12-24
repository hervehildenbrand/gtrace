//go:build linux

package update

import "syscall"

// HasFileCaps reports whether path has a Linux security.capability extended attribute.
func HasFileCaps(path string) bool {
	sz, err := syscall.Getxattr(path, "security.capability", nil)
	return err == nil && sz > 0
}
