//go:build linux

package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHasFileCaps(t *testing.T) {
	t.Run("plain file returns false", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "gtrace")
		if err := os.WriteFile(path, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if HasFileCaps(path) {
			t.Fatalf("HasFileCaps(%q) = true, want false for plain file", path)
		}
	})

	t.Run("nonexistent path returns false", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "does-not-exist")
		if HasFileCaps(path) {
			t.Fatalf("HasFileCaps(%q) = true, want false for nonexistent path", path)
		}
	})

	t.Run("file with cap_net_raw+ep returns true", func(t *testing.T) {
		setcap, err := exec.LookPath("setcap")
		if err != nil {
			t.Skipf("setcap not available: %v", err)
		}
		path := filepath.Join(t.TempDir(), "gtrace")
		if err := os.WriteFile(path, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(setcap, "cap_net_raw+ep", path).CombinedOutput(); err != nil {
			msg := strings.ToLower(string(out))
			if strings.Contains(msg, "not permitted") || strings.Contains(msg, "permission denied") {
				t.Skipf("setcap failed due to permissions: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			t.Fatalf("setcap failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		if !HasFileCaps(path) {
			t.Fatalf("HasFileCaps(%q) = false, want true after setcap cap_net_raw+ep", path)
		}
	})
}
