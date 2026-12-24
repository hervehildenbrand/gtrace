package update

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
)

const defaultBaseURL = "https://api.github.com/repos/hervehildenbrand/gtrace/releases/latest"

// CheckResult contains the result of an update check.
type CheckResult struct {
	UpdateAvailable bool
	LatestVersion   string
	CurrentVersion  string
	ReleaseURL      string
	AssetURL        string
	AssetName       string
	AssetDigest     string
}

// Checker queries GitHub for the latest release.
type Checker struct {
	baseURL    string
	httpClient *http.Client
}

// NewChecker returns a Checker configured for the gtrace repository.
// Request deadlines are governed by the caller's context.
func NewChecker() *Checker {
	return &Checker{
		baseURL:    defaultBaseURL,
		httpClient: &http.Client{},
	}
}

// Check queries GitHub for the latest release and compares it to currentVersion.
// Returns (nil, nil) if already on the latest version, or (nil, err) if the check fails.
func (c *Checker) Check(ctx context.Context, currentVersion string) (*CheckResult, error) {
	// Treat "dev" builds as 0.0.0 so any release is considered an upgrade.
	if currentVersion == "dev" {
		currentVersion = "0.0.0"
	}
	current, err := ParseVersion(currentVersion)
	if err != nil {
		return nil, fmt.Errorf("parse current version: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	var release struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Digest             string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return nil, fmt.Errorf("decode release response: %w", err)
	}

	latest, err := ParseVersion(release.TagName)
	if err != nil {
		return nil, fmt.Errorf("parse release tag %q: %w", release.TagName, err)
	}

	if !latest.IsNewer(current) {
		return nil, nil
	}

	result := &CheckResult{
		UpdateAvailable: true,
		LatestVersion:   latest.String(),
		CurrentVersion:  current.String(),
		ReleaseURL:      release.HTMLURL,
	}

	assetName := getAssetName(latest.String())
	result.AssetName = assetName
	for _, a := range release.Assets {
		if a.Name == assetName {
			result.AssetURL = a.BrowserDownloadURL
			result.AssetDigest = a.Digest
			break
		}
	}

	return result, nil
}

// getAssetName returns the expected archive name for the current platform.
func getAssetName(version string) string {
	ext := ".tar.gz"
	if runtime.GOOS == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("gtrace_%s_%s_%s%s", version, runtime.GOOS, runtime.GOARCH, ext)
}
