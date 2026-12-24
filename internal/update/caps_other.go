//go:build !linux

package update

// HasFileCaps reports whether path has Linux file capabilities.
// Always returns false on non-Linux platforms.
func HasFileCaps(path string) bool {
	return false
}
