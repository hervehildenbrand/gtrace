//go:build !windows

package update

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

var codesignPath = "/usr/bin/codesign"

func replaceBinary(oldPath, newPath string) error {
	var oldInfo os.FileInfo
	mode := os.FileMode(0o755)
	if info, err := os.Stat(oldPath); err == nil {
		oldInfo = info
		mode = info.Mode().Perm()
	}

	src, err := os.Open(newPath)
	if err != nil {
		return fmt.Errorf("open new binary: %w", err)
	}
	defer src.Close()

	tmpFile, err := os.CreateTemp(filepath.Dir(oldPath), ".gtrace-update-*")
	if err != nil {
		return fmt.Errorf("create temp binary: %w", err)
	}
	tmpPath := tmpFile.Name()
	keep := false
	defer func() {
		if !keep {
			os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmpFile, src); err != nil {
		tmpFile.Close()
		return fmt.Errorf("copy binary: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp binary: %w", err)
	}

	if err := codesignIfMacOS(tmpPath); err != nil {
		return fmt.Errorf("codesign failed: %w", err)
	}

	if err := preserveOwner(tmpPath, oldInfo, os.Geteuid(), os.Chown); err != nil {
		return fmt.Errorf("chown temp binary: %w", err)
	}

	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod temp binary: %w", err)
	}

	f, err := os.Open(tmpPath)
	if err != nil {
		return fmt.Errorf("open temp binary for sync: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync temp binary: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close synced temp binary: %w", err)
	}

	if err := os.Rename(tmpPath, oldPath); err != nil {
		return fmt.Errorf("rename binary: %w", err)
	}

	keep = true
	return nil
}

// preserveOwner restores oldInfo's UID/GID on path when running as root.
func preserveOwner(path string, info os.FileInfo, euid int, chownFn func(string, int, int) error) error {
	if euid != 0 || info == nil {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return chownFn(path, int(st.Uid), int(st.Gid))
}

// codesignIfMacOS ad-hoc signs the binary on macOS.
// Goreleaser builds on Linux produce unsigned binaries that macOS
// will kill when run with elevated privileges (sudo).
func codesignIfMacOS(path string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if out, err := exec.Command(codesignPath, "--force", "--sign", "-", path).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w (%s)", codesignPath, err, string(out))
	}
	return nil
}
