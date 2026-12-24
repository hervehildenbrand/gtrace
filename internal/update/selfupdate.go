package update

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

var maxUpdateBytes int64 = 200 << 20 // 200 MiB

// SelfUpdate downloads the release asset and replaces the current binary.
func SelfUpdate(ctx context.Context, result *CheckResult, binaryPath string) error {
	if result == nil || result.AssetURL == "" {
		return fmt.Errorf("no asset URL available for update")
	}

	resolvedPath, err := filepath.EvalSymlinks(binaryPath)
	if err != nil {
		return fmt.Errorf("resolve binary path: %w", err)
	}

	// Download archive
	archivePath, err := downloadAsset(ctx, result.AssetURL)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer os.Remove(archivePath)

	// Verify archive digest before extraction
	if err := verifyDigest(archivePath, result.AssetDigest); err != nil {
		return fmt.Errorf("digest verification failed: %w", err)
	}

	// Extract binary from archive
	newBinaryPath, err := extractBinary(archivePath, result.AssetName)
	if err != nil {
		return fmt.Errorf("extract failed: %w", err)
	}
	defer os.Remove(newBinaryPath)

	// Replace current binary
	if err := replaceBinary(resolvedPath, newBinaryPath); err != nil {
		return fmt.Errorf("replace failed: %w", err)
	}

	return nil
}

func verifyDigest(path, digest string) error {
	if digest == "" {
		return fmt.Errorf("missing release digest; refusing to install unverified binary")
	}
	hexDigest, ok := strings.CutPrefix(digest, "sha256:")
	if !ok {
		return fmt.Errorf("unsupported digest format %q (expected sha256:<hex>)", digest)
	}
	expected, err := hex.DecodeString(hexDigest)
	if err != nil || len(expected) != sha256.Size {
		return fmt.Errorf("invalid sha256 digest %q", digest)
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := h.Sum(nil)

	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return fmt.Errorf("digest mismatch: got sha256:%x, want sha256:%x", actual, expected)
	}
	return nil
}

func downloadAsset(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp("", "gtrace-update-*")
	if err != nil {
		return "", err
	}

	n, err := io.Copy(tmpFile, io.LimitReader(resp.Body, maxUpdateBytes+1))
	if err != nil {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
		return "", err
	}
	if n > maxUpdateBytes {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
		return "", fmt.Errorf("asset exceeds maximum allowed size (%d bytes)", maxUpdateBytes)
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpFile.Name())
		return "", err
	}

	return tmpFile.Name(), nil
}

func extractBinary(archivePath, assetName string) (string, error) {
	if strings.HasSuffix(assetName, ".zip") {
		return extractFromZip(archivePath)
	}
	return extractFromTarGz(archivePath)
}

func extractFromTarGz(archivePath string) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)

	binaryName := "gtrace"

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		name := filepath.Base(hdr.Name)
		if name != binaryName {
			continue
		}

		tmpFile, err := os.CreateTemp("", "gtrace-bin-*")
		if err != nil {
			return "", err
		}

		n, err := io.Copy(tmpFile, io.LimitReader(tr, maxUpdateBytes+1))
		if err != nil {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return "", err
		}
		if n > maxUpdateBytes {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return "", fmt.Errorf("binary exceeds maximum allowed size (%d bytes)", maxUpdateBytes)
		}
		if n == 0 {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return "", fmt.Errorf("binary %q in archive is empty", binaryName)
		}
		if err := tmpFile.Close(); err != nil {
			os.Remove(tmpFile.Name())
			return "", err
		}

		if err := os.Chmod(tmpFile.Name(), 0o755); err != nil {
			os.Remove(tmpFile.Name())
			return "", err
		}

		return tmpFile.Name(), nil
	}

	return "", fmt.Errorf("binary %q not found in archive", binaryName)
}

func extractFromZip(archivePath string) (string, error) {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", err
	}
	defer r.Close()

	binaryName := "gtrace"

	for _, f := range r.File {
		if f.FileInfo().IsDir() || !f.Mode().IsRegular() {
			continue
		}

		name := filepath.Base(f.Name)
		if name != binaryName {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			return "", err
		}

		tmpFile, err := os.CreateTemp("", "gtrace-bin-*")
		if err != nil {
			rc.Close()
			return "", err
		}

		n, err := io.Copy(tmpFile, io.LimitReader(rc, maxUpdateBytes+1))
		rc.Close()
		if err != nil {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return "", err
		}
		if n > maxUpdateBytes {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return "", fmt.Errorf("binary exceeds maximum allowed size (%d bytes)", maxUpdateBytes)
		}
		if n == 0 {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return "", fmt.Errorf("binary %q in archive is empty", binaryName)
		}
		if err := tmpFile.Close(); err != nil {
			os.Remove(tmpFile.Name())
			return "", err
		}

		if err := os.Chmod(tmpFile.Name(), 0o755); err != nil {
			os.Remove(tmpFile.Name())
			return "", err
		}

		return tmpFile.Name(), nil
	}

	return "", fmt.Errorf("binary %q not found in archive", binaryName)
}
