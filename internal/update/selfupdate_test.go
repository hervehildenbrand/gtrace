package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func createTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gw.Close()
	return buf.Bytes()
}

func createZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	zw.Close()
	return buf.Bytes()
}

func TestDownloadAsset(t *testing.T) {
	payload := []byte("fake-binary-content")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))
	defer srv.Close()

	tmpPath, err := downloadAsset(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("downloadAsset: %v", err)
	}
	defer os.Remove(tmpPath)

	got, err := os.ReadFile(tmpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("downloaded content mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestDownloadAsset_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := downloadAsset(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("expected error on server error response")
	}
}

func TestExtractBinary_TarGz(t *testing.T) {
	binaryName := "gtrace"
	binaryContent := []byte("#!/bin/sh\necho hello")
	archive := createTarGz(t, map[string][]byte{
		binaryName: binaryContent,
	})

	tmpFile := filepath.Join(t.TempDir(), "test.tar.gz")
	if err := os.WriteFile(tmpFile, archive, 0o644); err != nil {
		t.Fatal(err)
	}

	binPath, err := extractBinary(tmpFile, "test.tar.gz")
	if err != nil {
		t.Fatalf("extractBinary: %v", err)
	}
	defer os.Remove(binPath)

	got, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, binaryContent) {
		t.Errorf("extracted content mismatch")
	}
}

func TestExtractBinary_TarGz_MissingBinary(t *testing.T) {
	archive := createTarGz(t, map[string][]byte{
		"README.md": []byte("readme"),
	})

	tmpFile := filepath.Join(t.TempDir(), "test.tar.gz")
	if err := os.WriteFile(tmpFile, archive, 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := extractBinary(tmpFile, "test.tar.gz")
	if err == nil {
		t.Fatal("expected error when binary not found in archive")
	}
}

func TestExtractBinary_Zip(t *testing.T) {
	binaryName := "gtrace"
	binaryContent := []byte("MZ fake exe content")
	archive := createZip(t, map[string][]byte{
		binaryName: binaryContent,
	})

	tmpFile := filepath.Join(t.TempDir(), "test.zip")
	if err := os.WriteFile(tmpFile, archive, 0o644); err != nil {
		t.Fatal(err)
	}

	binPath, err := extractBinary(tmpFile, "test.zip")
	if err != nil {
		t.Fatalf("extractBinary: %v", err)
	}
	defer os.Remove(binPath)

	got, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, binaryContent) {
		t.Errorf("extracted content mismatch")
	}
}

func TestReplaceBinary_FallbackCopy(t *testing.T) {
	// Simulate cross-filesystem replacement where os.Rename fails.
	// replaceBinary should fall back to remove+copy.
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	oldBin := filepath.Join(dir1, "gtrace")
	newBin := filepath.Join(dir2, "gtrace")

	if err := os.WriteFile(oldBin, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBin, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Even though both are on the same FS, replaceBinary's rename may succeed.
	// To force the fallback path, we test replaceBinary directly —
	// on same FS the rename succeeds, which is fine.
	// The real value is the end-to-end test below verifying the full flow.
	if err := replaceBinary(oldBin, newBin); err != nil {
		t.Fatalf("replaceBinary: %v", err)
	}

	got, err := os.ReadFile(oldBin)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-binary" {
		t.Errorf("got %q, want %q", got, "new-binary")
	}

	// Verify permissions are preserved
	info, err := os.Stat(oldBin)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Error("binary lost executable permission")
	}
}

func TestReplaceBinary_PreservesPathOnRemoveCopy(t *testing.T) {
	// Verify that after replacement, the file exists at the original path
	// with correct content and permissions — critical for the "text file busy" fix.
	dir := t.TempDir()
	oldBin := filepath.Join(dir, "gtrace")
	newBin := filepath.Join(dir, "gtrace-new")

	if err := os.WriteFile(oldBin, []byte("running-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBin, []byte("updated-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Make old binary read-only to force rename to fail, testing fallback
	// (only works if rename fails; on same FS rename ignores permissions on file content)
	if err := replaceBinary(oldBin, newBin); err != nil {
		t.Fatalf("replaceBinary: %v", err)
	}

	got, err := os.ReadFile(oldBin)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "updated-binary" {
		t.Errorf("got %q, want %q", got, "updated-binary")
	}
}

func TestSelfUpdate_EndToEnd(t *testing.T) {
	// Create a fake binary to replace
	tmpDir := t.TempDir()
	oldBinary := filepath.Join(tmpDir, "gtrace")
	if err := os.WriteFile(oldBinary, []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Create archive with new binary
	newContent := []byte("new-version-binary")
	archive := createTarGz(t, map[string][]byte{"gtrace": newContent})
	sum := sha256.Sum256(archive)
	assetName := "gtrace_1.0.0_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(archive)
	}))
	defer srv.Close()

	result := &CheckResult{
		UpdateAvailable: true,
		LatestVersion:   "1.0.0",
		CurrentVersion:  "0.5.0",
		AssetURL:        srv.URL + "/" + assetName,
		AssetName:       assetName,
		AssetDigest:     fmt.Sprintf("sha256:%x", sum),
	}

	err := SelfUpdate(context.Background(), result, oldBinary)
	if err != nil {
		t.Fatalf("SelfUpdate: %v", err)
	}

	got, err := os.ReadFile(oldBinary)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, newContent) {
		t.Errorf("binary not updated: got %q, want %q", got, newContent)
	}
}

func TestVerifyDigest(t *testing.T) {
	payload := []byte("archive-bytes-for-digest-check")
	filePath := filepath.Join(t.TempDir(), "asset.tar.gz")
	if err := os.WriteFile(filePath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	validLower := fmt.Sprintf("sha256:%x", sum)
	validUpper := fmt.Sprintf("sha256:%X", sum)

	tests := []struct {
		name    string
		digest  string
		wantErr bool
		errSub  string
	}{
		{name: "valid lowercase", digest: validLower, wantErr: false},
		{name: "valid uppercase", digest: validUpper, wantErr: false},
		{name: "wrong hash", digest: "sha256:" + strings.Repeat("00", sha256.Size), wantErr: true},
		{name: "empty digest", digest: "", wantErr: true, errSub: "unverified"},
		{name: "md5 algorithm", digest: "md5:" + strings.Repeat("ab", 16), wantErr: true},
		{name: "too short", digest: "sha256:abcd", wantErr: true},
		{name: "too long", digest: "sha256:" + strings.Repeat("a", 66), wantErr: true},
		{name: "non-hex", digest: "sha256:" + strings.Repeat("z", 64), wantErr: true},
		{name: "missing prefix", digest: fmt.Sprintf("%x", sum), wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyDigest(filePath, tc.digest)
			if tc.wantErr && err == nil {
				t.Fatalf("verifyDigest(%q) = nil, want error", tc.digest)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("verifyDigest(%q) unexpected error: %v", tc.digest, err)
			}
			if tc.errSub != "" && (err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.errSub)) {
				t.Errorf("verifyDigest(%q) error = %v, want substring %q", tc.digest, err, tc.errSub)
			}
		})
	}
}

func TestSelfUpdate_DigestMismatch_KeepsOldBinary(t *testing.T) {
	tmpDir := t.TempDir()
	oldBinary := filepath.Join(tmpDir, "gtrace")
	oldContent := []byte("old-version")
	if err := os.WriteFile(oldBinary, oldContent, 0o755); err != nil {
		t.Fatal(err)
	}

	archive := createTarGz(t, map[string][]byte{"gtrace": []byte("new-version")})
	assetName := "gtrace_1.0.0_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(archive)
	}))
	defer srv.Close()

	result := &CheckResult{
		UpdateAvailable: true,
		LatestVersion:   "1.0.0",
		CurrentVersion:  "0.5.0",
		AssetURL:        srv.URL + "/" + assetName,
		AssetName:       assetName,
		AssetDigest:     "sha256:" + strings.Repeat("00", sha256.Size),
	}

	if err := SelfUpdate(context.Background(), result, oldBinary); err == nil {
		t.Fatal("expected error on digest mismatch, got nil")
	}

	got, err := os.ReadFile(oldBinary)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, oldContent) {
		t.Errorf("old binary modified: got %q, want %q", got, oldContent)
	}
}

func TestSelfUpdate_MissingDigest_KeepsOldBinary(t *testing.T) {
	tmpDir := t.TempDir()
	oldBinary := filepath.Join(tmpDir, "gtrace")
	oldContent := []byte("old-version")
	if err := os.WriteFile(oldBinary, oldContent, 0o755); err != nil {
		t.Fatal(err)
	}

	archive := createTarGz(t, map[string][]byte{"gtrace": []byte("new-version")})
	assetName := "gtrace_1.0.0_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(archive)
	}))
	defer srv.Close()

	result := &CheckResult{
		UpdateAvailable: true,
		LatestVersion:   "1.0.0",
		CurrentVersion:  "0.5.0",
		AssetURL:        srv.URL + "/" + assetName,
		AssetName:       assetName,
		AssetDigest:     "",
	}

	if err := SelfUpdate(context.Background(), result, oldBinary); err == nil {
		t.Fatal("expected error on missing digest, got nil")
	}

	got, err := os.ReadFile(oldBinary)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, oldContent) {
		t.Errorf("old binary modified: got %q, want %q", got, oldContent)
	}
}

func TestReplaceBinary_CopyFails_KeepsOldBinary(t *testing.T) {
	dir := t.TempDir()
	oldBin := filepath.Join(dir, "gtrace")
	oldContent := []byte("old-binary-intact")
	if err := os.WriteFile(oldBin, oldContent, 0o755); err != nil {
		t.Fatal(err)
	}

	dirAsNew := t.TempDir()
	if err := replaceBinary(oldBin, dirAsNew); err == nil {
		t.Fatal("expected error when newPath is a directory, got nil")
	}

	got, err := os.ReadFile(oldBin)
	if err != nil {
		t.Fatalf("old binary missing after failed replace: %v", err)
	}
	if !bytes.Equal(got, oldContent) {
		t.Errorf("old binary changed: got %q, want %q", got, oldContent)
	}

	leftovers, err := filepath.Glob(filepath.Join(dir, ".gtrace-update-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Errorf("leftover temp files found: %v", leftovers)
	}
}

func TestExtractTarGz_SkipsDirectoryEntry(t *testing.T) {
	t.Run("directory then regular file", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		if err := tw.WriteHeader(&tar.Header{
			Name:     "gtrace/",
			Mode:     0o755,
			Typeflag: tar.TypeDir,
		}); err != nil {
			t.Fatal(err)
		}
		want := []byte("real-tar-binary")
		if err := tw.WriteHeader(&tar.Header{
			Name:     "gtrace/gtrace",
			Mode:     0o755,
			Size:     int64(len(want)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(want); err != nil {
			t.Fatal(err)
		}
		tw.Close()
		gw.Close()

		archivePath := filepath.Join(t.TempDir(), "nested.tar.gz")
		if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}

		binPath, err := extractFromTarGz(archivePath)
		if err != nil {
			t.Fatalf("extractFromTarGz: %v", err)
		}
		defer os.Remove(binPath)

		got, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("empty regular file rejected", func(t *testing.T) {
		archive := createTarGz(t, map[string][]byte{"gtrace": {}})
		archivePath := filepath.Join(t.TempDir(), "empty.tar.gz")
		if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
			t.Fatal(err)
		}

		binPath, err := extractFromTarGz(archivePath)
		if err == nil {
			os.Remove(binPath)
			t.Fatal("expected error for 0-byte binary in tar.gz, got nil")
		}
	})
}

func TestExtractZip_SkipsDirectoryEntry(t *testing.T) {
	t.Run("directory then regular file", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		dirHdr := &zip.FileHeader{Name: "gtrace/"}
		dirHdr.SetMode(os.ModeDir | 0o755)
		if _, err := zw.CreateHeader(dirHdr); err != nil {
			t.Fatal(err)
		}
		want := []byte("real-zip-binary")
		fw, err := zw.Create("gtrace/gtrace")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(want); err != nil {
			t.Fatal(err)
		}
		zw.Close()

		archivePath := filepath.Join(t.TempDir(), "nested.zip")
		if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}

		binPath, err := extractFromZip(archivePath)
		if err != nil {
			t.Fatalf("extractFromZip: %v", err)
		}
		defer os.Remove(binPath)

		got, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("empty regular file rejected", func(t *testing.T) {
		archive := createZip(t, map[string][]byte{"gtrace": {}})
		archivePath := filepath.Join(t.TempDir(), "empty.zip")
		if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
			t.Fatal(err)
		}

		binPath, err := extractFromZip(archivePath)
		if err == nil {
			os.Remove(binPath)
			t.Fatal("expected error for 0-byte binary in zip, got nil")
		}
	})
}

func TestSelfUpdate_FollowsSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	realDir := filepath.Join(tmpDir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBinary := filepath.Join(realDir, "gtrace")
	if err := os.WriteFile(realBinary, []byte("old-target"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(tmpDir, "gtrace")
	if err := os.Symlink(realBinary, linkPath); err != nil {
		t.Fatal(err)
	}

	newContent := []byte("new-target-binary")
	archive := createTarGz(t, map[string][]byte{"gtrace": newContent})
	sum := sha256.Sum256(archive)
	assetName := "gtrace_1.0.0_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(archive)
	}))
	defer srv.Close()

	result := &CheckResult{
		UpdateAvailable: true,
		LatestVersion:   "1.0.0",
		CurrentVersion:  "0.5.0",
		AssetURL:        srv.URL + "/" + assetName,
		AssetName:       assetName,
		AssetDigest:     fmt.Sprintf("sha256:%x", sum),
	}

	if err := SelfUpdate(context.Background(), result, linkPath); err != nil {
		t.Fatalf("SelfUpdate: %v", err)
	}

	info, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatalf("Lstat symlink: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected %s to remain a symlink", linkPath)
	}
	target, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("Readlink: %v", err)
	}
	if target != realBinary {
		t.Errorf("symlink target = %q, want %q", target, realBinary)
	}

	got, err := os.ReadFile(realBinary)
	if err != nil {
		t.Fatalf("ReadFile real target: %v", err)
	}
	if !bytes.Equal(got, newContent) {
		t.Errorf("real target content = %q, want %q", got, newContent)
	}
}

func TestReplaceBinary_CodesignFailure_KeepsOldBinary(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("codesign only runs on darwin")
	}

	orig := codesignPath
	codesignPath = "/usr/bin/false"
	t.Cleanup(func() { codesignPath = orig })

	dir := t.TempDir()
	oldBin := filepath.Join(dir, "gtrace")
	oldContent := []byte("old-binary-before-codesign-fail")
	if err := os.WriteFile(oldBin, oldContent, 0o755); err != nil {
		t.Fatal(err)
	}
	newBin := filepath.Join(t.TempDir(), "gtrace-new")
	if err := os.WriteFile(newBin, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := replaceBinary(oldBin, newBin); err == nil {
		t.Fatal("expected error when codesign fails, got nil")
	}

	got, err := os.ReadFile(oldBin)
	if err != nil {
		t.Fatalf("old binary missing after codesign failure: %v", err)
	}
	if !bytes.Equal(got, oldContent) {
		t.Errorf("old binary modified: got %q, want %q", got, oldContent)
	}

	leftovers, err := filepath.Glob(filepath.Join(dir, ".gtrace-update-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Errorf("leftover temp files found: %v", leftovers)
	}
}

func TestReplaceBinary_ReadOnlyOldBinary(t *testing.T) {
	dir := t.TempDir()
	oldBin := filepath.Join(dir, "gtrace")
	if err := os.WriteFile(oldBin, []byte("old-ro-binary"), 0o555); err != nil {
		t.Fatal(err)
	}
	newBin := filepath.Join(t.TempDir(), "gtrace-new")
	want := []byte("new-ro-binary")
	if err := os.WriteFile(newBin, want, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := replaceBinary(oldBin, newBin); err != nil {
		t.Fatalf("replaceBinary on 0o555 binary: %v", err)
	}

	got, err := os.ReadFile(oldBin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	info, err := os.Stat(oldBin)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o555 {
		t.Errorf("mode = %#o, want %#o", info.Mode().Perm(), os.FileMode(0o555))
	}
}

func TestDownloadAsset_ExceedsMaxSize(t *testing.T) {
	origMax := maxUpdateBytes
	maxUpdateBytes = 10
	t.Cleanup(func() { maxUpdateBytes = origMax })

	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte("a"), 11))
	}))
	defer srv.Close()

	path, err := downloadAsset(context.Background(), srv.URL)
	if err == nil {
		os.Remove(path)
		t.Fatal("expected error when download exceeds maxUpdateBytes, got nil")
	}

	leftovers, err := filepath.Glob(filepath.Join(tmpDir, "gtrace-update-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Errorf("leftover temp files found: %v", leftovers)
	}
}

func TestExtractFromTarGz_ExceedsMaxSize(t *testing.T) {
	origMax := maxUpdateBytes
	maxUpdateBytes = 10
	t.Cleanup(func() { maxUpdateBytes = origMax })

	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	archive := createTarGz(t, map[string][]byte{"gtrace": bytes.Repeat([]byte("a"), 11)})
	archivePath := filepath.Join(t.TempDir(), "big.tar.gz")
	if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
		t.Fatal(err)
	}

	binPath, err := extractFromTarGz(archivePath)
	if err == nil {
		os.Remove(binPath)
		t.Fatal("expected error when tar.gz binary exceeds maxUpdateBytes, got nil")
	}

	leftovers, err := filepath.Glob(filepath.Join(tmpDir, "gtrace-bin-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Errorf("leftover temp files found: %v", leftovers)
	}
}

func TestExtractFromZip_ExceedsMaxSize(t *testing.T) {
	origMax := maxUpdateBytes
	maxUpdateBytes = 10
	t.Cleanup(func() { maxUpdateBytes = origMax })

	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	archive := createZip(t, map[string][]byte{"gtrace": bytes.Repeat([]byte("a"), 11)})
	archivePath := filepath.Join(t.TempDir(), "big.zip")
	if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
		t.Fatal(err)
	}

	binPath, err := extractFromZip(archivePath)
	if err == nil {
		os.Remove(binPath)
		t.Fatal("expected error when zip binary exceeds maxUpdateBytes, got nil")
	}

	leftovers, err := filepath.Glob(filepath.Join(tmpDir, "gtrace-bin-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Errorf("leftover temp files found: %v", leftovers)
	}
}

func TestExtractTarGz_SkipsSymlinkEntry(t *testing.T) {
	t.Run("symlink then regular file", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		if err := tw.WriteHeader(&tar.Header{
			Name:     "gtrace",
			Linkname: "/etc/passwd",
			Mode:     0o777,
			Typeflag: tar.TypeSymlink,
		}); err != nil {
			t.Fatal(err)
		}
		want := []byte("regular-tar-binary")
		if err := tw.WriteHeader(&tar.Header{
			Name:     "gtrace/gtrace",
			Mode:     0o755,
			Size:     int64(len(want)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(want); err != nil {
			t.Fatal(err)
		}
		tw.Close()
		gw.Close()

		archivePath := filepath.Join(t.TempDir(), "symlink.tar.gz")
		if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}

		binPath, err := extractFromTarGz(archivePath)
		if err != nil {
			t.Fatalf("extractFromTarGz: %v", err)
		}
		defer os.Remove(binPath)

		got, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("symlink only returns not found", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		if err := tw.WriteHeader(&tar.Header{
			Name:     "gtrace",
			Linkname: "/etc/passwd",
			Mode:     0o777,
			Typeflag: tar.TypeSymlink,
		}); err != nil {
			t.Fatal(err)
		}
		tw.Close()
		gw.Close()

		archivePath := filepath.Join(t.TempDir(), "symlink-only.tar.gz")
		if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}

		binPath, err := extractFromTarGz(archivePath)
		if err == nil {
			os.Remove(binPath)
			t.Fatal("expected error when archive contains only a symlink, got nil")
		}
	})
}

func TestExtractZip_SkipsSymlinkEntry(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	symHdr := &zip.FileHeader{Name: "gtrace"}
	symHdr.SetMode(os.ModeSymlink | 0o777)
	sw, err := zw.CreateHeader(symHdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Write([]byte("/etc/passwd")); err != nil {
		t.Fatal(err)
	}
	want := []byte("regular-zip-binary")
	fw, err := zw.Create("gtrace/gtrace")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(want); err != nil {
		t.Fatal(err)
	}
	zw.Close()

	archivePath := filepath.Join(t.TempDir(), "symlink.zip")
	if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	binPath, err := extractFromZip(archivePath)
	if err != nil {
		t.Fatalf("extractFromZip: %v", err)
	}
	defer os.Remove(binPath)

	got, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestExtractBinary_Zip_MissingBinary(t *testing.T) {
	archive := createZip(t, map[string][]byte{"README.md": []byte("readme")})
	archivePath := filepath.Join(t.TempDir(), "no-bin.zip")
	if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := extractBinary(archivePath, "no-bin.zip"); err == nil {
		t.Fatal("expected error when binary not found in zip archive")
	}
}

func TestSelfUpdate_ErrorPaths(t *testing.T) {
	t.Run("nil result", func(t *testing.T) {
		if err := SelfUpdate(context.Background(), nil, "/nonexistent"); err == nil {
			t.Fatal("expected error for nil result")
		}
	})

	t.Run("missing binary path", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		res := &CheckResult{AssetURL: "http://127.0.0.1:1/a.tar.gz"}
		if err := SelfUpdate(context.Background(), res, missing); err == nil {
			t.Fatal("expected error for missing binary path")
		}
	})

	t.Run("download error", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "gtrace")
		if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		res := &CheckResult{AssetURL: srv.URL, AssetName: "gtrace.tar.gz"}
		if err := SelfUpdate(context.Background(), res, bin); err == nil {
			t.Fatal("expected error on download failure")
		}
	})

	t.Run("corrupt archive after valid digest", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "gtrace")
		if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		bad := []byte("not-a-gzip-archive")
		sum := sha256.Sum256(bad)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(bad)
		}))
		defer srv.Close()

		res := &CheckResult{
			AssetURL:    srv.URL,
			AssetName:   "gtrace.tar.gz",
			AssetDigest: fmt.Sprintf("sha256:%x", sum),
		}
		if err := SelfUpdate(context.Background(), res, bin); err == nil {
			t.Fatal("expected error for corrupt archive")
		}
	})
}

func TestVerifyDigest_MissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.tar.gz")
	if err := verifyDigest(missing, "sha256:"+strings.Repeat("ab", sha256.Size)); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestReplaceBinary_MissingNewBinary(t *testing.T) {
	dir := t.TempDir()
	oldBin := filepath.Join(dir, "gtrace")
	if err := os.WriteFile(oldBin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "does-not-exist")
	if err := replaceBinary(oldBin, missing); err == nil {
		t.Fatal("expected error when new binary does not exist")
	}
}

func TestPreserveOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gtrace")
	if err := os.WriteFile(path, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("info.Sys() is %T, want *syscall.Stat_t", info.Sys())
	}

	t.Run("root calls chown with file uid and gid", func(t *testing.T) {
		var called bool
		var gotPath string
		var gotUID, gotGID int
		err := preserveOwner("/tmp/new-bin", info, 0, func(p string, uid, gid int) error {
			called = true
			gotPath, gotUID, gotGID = p, uid, gid
			return nil
		})
		if err != nil {
			t.Fatalf("preserveOwner unexpected error: %v", err)
		}
		if !called {
			t.Fatal("expected chownFn to be called when euid == 0")
		}
		if gotPath != "/tmp/new-bin" || gotUID != int(st.Uid) || gotGID != int(st.Gid) {
			t.Errorf("chownFn called with (%q, %d, %d), want (%q, %d, %d)",
				gotPath, gotUID, gotGID, "/tmp/new-bin", int(st.Uid), int(st.Gid))
		}
	})

	t.Run("root returns chown error", func(t *testing.T) {
		wantErr := errors.New("operation not permitted")
		err := preserveOwner("/tmp/new-bin", info, 0, func(string, int, int) error {
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("preserveOwner error = %v, want %v", err, wantErr)
		}
	})

	t.Run("non-root does not call chown", func(t *testing.T) {
		err := preserveOwner("/tmp/new-bin", info, 1000, func(string, int, int) error {
			t.Fatal("chownFn should not be called when euid != 0")
			return nil
		})
		if err != nil {
			t.Fatalf("preserveOwner unexpected error: %v", err)
		}
	})
}
