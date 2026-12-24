package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hervehildenbrand/gtrace/internal/update"
)

func TestResolveVersion(t *testing.T) {
	tests := []struct {
		name     string
		injected string
		module   string
		want     string
	}{
		{"injected release", "0.16.0", "", "0.16.0"},
		{"injected wins over module", "0.16.0", "v0.15.1", "0.16.0"},
		{"dev uses clean module tag", "dev", "v0.15.1", "0.15.1"},
		{"dev ignores devel module", "dev", "(devel)", "dev"},
		{"dev ignores dirty module", "dev", "v0.15.1+dirty", "dev"},
		{"dev ignores zero pseudo-version", "dev", "v0.0.0-20260101000000-abcdef123456", "dev"},
		{"dev ignores pseudo-version", "dev", "v0.15.2-0.20260101000000-abcdef123456", "dev"},
		{"dev with empty module", "dev", "", "dev"},
		{"dev ignores negative module version", "dev", "v-1.2.3", "dev"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.injected, tt.module); got != tt.want {
				t.Errorf("resolveVersion(%q, %q) = %q, want %q", tt.injected, tt.module, got, tt.want)
			}
		})
	}
}

func TestStartUpdateCheck_DevVersion_Silent(t *testing.T) {
	if ch := startUpdateCheck("dev"); ch != nil {
		t.Fatalf("startUpdateCheck(\"dev\") returned non-nil channel %v, want nil", ch)
	}
	if ch := startUpdateCheck(""); ch != nil {
		t.Fatalf("startUpdateCheck(\"\") returned non-nil channel %v, want nil", ch)
	}
}

func TestUpgradeCmd_CheckError_ReturnsError(t *testing.T) {
	cause := errors.New("connection refused")
	deps := upgradeDeps{
		check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
			return nil, cause
		},
		executable:  func() (string, error) { t.Fatal("executable should not be called"); return "", nil },
		hasFileCaps: func(path string) bool { t.Fatal("hasFileCaps should not be called"); return false },
		selfUpdate:  func(ctx context.Context, result *update.CheckResult, binaryPath string) error { t.Fatal("selfUpdate should not be called"); return nil },
	}

	cmd := newUpgradeCmd("0.15.1", deps)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--force"})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when check fails, got nil")
	}
	if !strings.Contains(err.Error(), "update check failed:") {
		t.Errorf("error %q does not contain %q", err.Error(), "update check failed:")
	}
	if !errors.Is(err, cause) {
		t.Errorf("error %q does not wrap underlying cause %v", err.Error(), cause)
	}
	if strings.Contains(out.String(), "already the latest version") {
		t.Errorf("output unexpectedly claims already latest: %q", out.String())
	}
}

func TestUpgradeCmd_AlreadyLatest(t *testing.T) {
	deps := upgradeDeps{
		check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
			return nil, nil
		},
		executable:  func() (string, error) { t.Fatal("executable should not be called"); return "", nil },
		hasFileCaps: func(path string) bool { t.Fatal("hasFileCaps should not be called"); return false },
		selfUpdate:  func(ctx context.Context, result *update.CheckResult, binaryPath string) error { t.Fatal("selfUpdate should not be called"); return nil },
	}

	cmd := newUpgradeCmd("0.15.1", deps)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "gtrace 0.15.1 is already the latest version."
	if !strings.Contains(out.String(), want) {
		t.Errorf("output %q does not contain %q", out.String(), want)
	}
}

func TestUpgradeCmd_FileCapsResetWarningAndOrder(t *testing.T) {
	dir := t.TempDir()
	realBin := filepath.Join(dir, "gtrace-real")
	if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(dir, "gtrace")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}
	resolvedBin, err := filepath.EvalSymlinks(linkBin)
	if err != nil {
		t.Fatal(err)
	}

	var calls []string
	var capsPath, updatePath string
	deps := upgradeDeps{
		check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
			return &update.CheckResult{
				UpdateAvailable: true,
				CurrentVersion:  "0.15.1",
				LatestVersion:   "0.16.0",
				AssetName:       "gtrace_0.16.0_linux_amd64.tar.gz",
				AssetURL:        "https://example.com/gtrace.tar.gz",
			}, nil
		},
		executable: func() (string, error) { return linkBin, nil },
		hasFileCaps: func(path string) bool {
			calls = append(calls, "hasFileCaps")
			capsPath = path
			return true
		},
		selfUpdate: func(ctx context.Context, result *update.CheckResult, binaryPath string) error {
			calls = append(calls, "selfUpdate")
			updatePath = binaryPath
			return nil
		},
	}

	cmd := newUpgradeCmd("0.15.1", deps)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--force"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(calls) != 2 || calls[0] != "hasFileCaps" || calls[1] != "selfUpdate" {
		t.Fatalf("call order = %v, want [hasFileCaps selfUpdate]", calls)
	}
	if capsPath != resolvedBin {
		t.Errorf("hasFileCaps path = %q, want resolved %q", capsPath, resolvedBin)
	}
	if updatePath != resolvedBin {
		t.Errorf("selfUpdate path = %q, want resolved %q", updatePath, resolvedBin)
	}

	wantMsg := "Capabilities were reset. Run: sudo setcap cap_net_raw+ep " + resolvedBin
	if !strings.Contains(out.String(), wantMsg) {
		t.Errorf("output %q does not contain %q", out.String(), wantMsg)
	}
}

func TestUpgradeCmd_NoFileCaps_NoWarning(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "gtrace")
	if err := os.WriteFile(bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	deps := upgradeDeps{
		check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
			return &update.CheckResult{
				UpdateAvailable: true,
				CurrentVersion:  "0.15.1",
				LatestVersion:   "0.16.0",
				AssetName:       "gtrace_0.16.0_linux_amd64.tar.gz",
				AssetURL:        "https://example.com/gtrace.tar.gz",
			}, nil
		},
		executable:  func() (string, error) { return bin, nil },
		hasFileCaps: func(path string) bool { return false },
		selfUpdate:  func(ctx context.Context, result *update.CheckResult, binaryPath string) error { return nil },
	}

	cmd := newUpgradeCmd("0.15.1", deps)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--force"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(out.String(), "Capabilities were reset") {
		t.Errorf("output unexpectedly contains capabilities warning: %q", out.String())
	}
}

type hookReader struct {
	onRead func()
	data   []byte
	read   bool
}

func (r *hookReader) Read(p []byte) (int, error) {
	if r.read {
		return 0, io.EOF
	}
	r.read = true
	if r.onRead != nil {
		r.onRead()
	}
	return copy(p, r.data), nil
}

func TestUpgradeCmd_SplitTimeouts(t *testing.T) {
	var checkCtx context.Context
	var checkDeadline time.Time
	var checkCanceledAtPrompt bool
	var promptDone time.Time
	var dlDeadline time.Time
	var dlOK bool

	deps := upgradeDeps{
		check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
			checkCtx = ctx
			var ok bool
			checkDeadline, ok = ctx.Deadline()
			if !ok {
				t.Error("expected check ctx to have a deadline")
			}
			rem := time.Until(checkDeadline)
			if rem < 25*time.Second || rem > 31*time.Second {
				t.Errorf("check ctx remaining = %v, want ~30s", rem)
			}
			return &update.CheckResult{
				UpdateAvailable: true,
				CurrentVersion:  "0.15.1",
				LatestVersion:   "0.16.0",
				AssetName:       "gtrace_0.16.0_linux_amd64.tar.gz",
				AssetURL:        "https://example.com/gtrace.tar.gz",
			}, nil
		},
		executable:  func() (string, error) { return "/nonexistent/gtrace", nil },
		hasFileCaps: func(path string) bool { return false },
		selfUpdate: func(ctx context.Context, result *update.CheckResult, binaryPath string) error {
			dlDeadline, dlOK = ctx.Deadline()
			return nil
		},
	}

	in := &hookReader{
		data: []byte("y\n"),
		onRead: func() {
			checkCanceledAtPrompt = errors.Is(checkCtx.Err(), context.Canceled)
			promptDone = time.Now()
		},
	}

	cmd := newUpgradeCmd("0.15.1", deps)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(in)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !checkCanceledAtPrompt {
		t.Error("expected check ctx to be canceled before confirmation prompt")
	}
	if !dlOK {
		t.Fatal("expected download ctx to have a deadline")
	}
	if dlDeadline.Before(promptDone.Add(5 * time.Minute)) {
		t.Errorf("download ctx deadline %v was created before confirmation completed at %v (want >= +5m)", dlDeadline, promptDone)
	}
	dlRem := time.Until(dlDeadline)
	if dlRem < 4*time.Minute+55*time.Second || dlRem > 5*time.Minute+1*time.Second {
		t.Errorf("download ctx remaining = %v, want ~5m", dlRem)
	}
}

func TestUpgradeCmd_CancelledAndNoAssetAndFailure(t *testing.T) {
	t.Run("cancelled", func(t *testing.T) {
		deps := upgradeDeps{
			check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
				return &update.CheckResult{
					UpdateAvailable: true,
					CurrentVersion:  "0.15.1",
					LatestVersion:   "0.16.0",
					AssetName:       "gtrace.tar.gz",
					AssetURL:        "https://example.com/gtrace.tar.gz",
				}, nil
			},
			executable:  func() (string, error) { t.Fatal("executable should not be called"); return "", nil },
			hasFileCaps: func(path string) bool { t.Fatal("hasFileCaps should not be called"); return false },
			selfUpdate:  func(ctx context.Context, result *update.CheckResult, binaryPath string) error { t.Fatal("selfUpdate should not be called"); return nil },
		}
		cmd := newUpgradeCmd("0.15.1", deps)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetIn(strings.NewReader("n\n"))

		if err := cmd.Execute(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out.String(), "Upgrade cancelled.") {
			t.Errorf("output %q does not contain %q", out.String(), "Upgrade cancelled.")
		}
	})

	t.Run("no asset URL", func(t *testing.T) {
		deps := upgradeDeps{
			check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
				return &update.CheckResult{
					UpdateAvailable: true,
					CurrentVersion:  "0.15.1",
					LatestVersion:   "0.16.0",
					ReleaseURL:      "https://github.com/hervehildenbrand/gtrace/releases/tag/v0.16.0",
				}, nil
			},
			executable:  func() (string, error) { t.Fatal("executable should not be called"); return "", nil },
			hasFileCaps: func(path string) bool { t.Fatal("hasFileCaps should not be called"); return false },
			selfUpdate:  func(ctx context.Context, result *update.CheckResult, binaryPath string) error { t.Fatal("selfUpdate should not be called"); return nil },
		}
		cmd := newUpgradeCmd("0.15.1", deps)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"--force"})

		if err := cmd.Execute(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out.String(), "No pre-built binary available") {
			t.Errorf("output %q does not mention missing pre-built binary", out.String())
		}
	})

	t.Run("selfUpdate failure suppresses caps warning", func(t *testing.T) {
		deps := upgradeDeps{
			check: func(ctx context.Context, currentVersion string) (*update.CheckResult, error) {
				return &update.CheckResult{
					UpdateAvailable: true,
					CurrentVersion:  "0.15.1",
					LatestVersion:   "0.16.0",
					AssetName:       "gtrace.tar.gz",
					AssetURL:        "https://example.com/gtrace.tar.gz",
				}, nil
			},
			executable:  func() (string, error) { return "/nonexistent/gtrace", nil },
			hasFileCaps: func(path string) bool { return true },
			selfUpdate:  func(ctx context.Context, result *update.CheckResult, binaryPath string) error { return errors.New("boom") },
		}
		cmd := newUpgradeCmd("0.15.1", deps)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"--force"})

		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "upgrade failed:") {
			t.Fatalf("err = %v, want error containing 'upgrade failed:'", err)
		}
		if strings.Contains(out.String(), "Capabilities were reset") {
			t.Errorf("output unexpectedly contains capabilities warning on failure: %q", out.String())
		}
	})
}
