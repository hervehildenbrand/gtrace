package update

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

// githubRelease mirrors the subset of the GitHub API response we parse.
type githubRelease struct {
	TagName string        `json:"tag_name"`
	HTMLURL string        `json:"html_url"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest,omitempty"`
}

func newTestServer(t *testing.T, release githubRelease) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(release); err != nil {
			t.Fatal(err)
		}
	}))
}

func TestChecker_NewVersionAvailable(t *testing.T) {
	assetName := getAssetName("0.6.0")
	srv := newTestServer(t, githubRelease{
		TagName: "v0.6.0",
		HTMLURL: "https://github.com/hervehildenbrand/gtrace/releases/tag/v0.6.0",
		Assets: []githubAsset{
			{Name: assetName, BrowserDownloadURL: "https://example.com/" + assetName},
		},
	})
	defer srv.Close()

	c := &Checker{baseURL: srv.URL, httpClient: srv.Client()}
	result, err := c.Check(context.Background(), "0.5.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if !result.UpdateAvailable {
		t.Error("expected UpdateAvailable to be true")
	}
	if result.LatestVersion != "0.6.0" {
		t.Errorf("LatestVersion = %q, want %q", result.LatestVersion, "0.6.0")
	}
	if result.CurrentVersion != "0.5.0" {
		t.Errorf("CurrentVersion = %q, want %q", result.CurrentVersion, "0.5.0")
	}
	if result.AssetURL == "" {
		t.Error("expected AssetURL to be set")
	}
}

func TestChecker_ReadsAssetDigest(t *testing.T) {
	assetName := getAssetName("0.6.0")
	wantDigest := "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	srv := newTestServer(t, githubRelease{
		TagName: "v0.6.0",
		HTMLURL: "https://github.com/hervehildenbrand/gtrace/releases/tag/v0.6.0",
		Assets: []githubAsset{
			{
				Name:               assetName,
				BrowserDownloadURL: "https://example.com/" + assetName,
				Digest:             wantDigest,
			},
		},
	})
	defer srv.Close()

	c := &Checker{baseURL: srv.URL, httpClient: srv.Client()}
	result, err := c.Check(context.Background(), "0.5.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.AssetDigest != wantDigest {
		t.Errorf("AssetDigest = %q, want %q", result.AssetDigest, wantDigest)
	}
}

func TestChecker_AlreadyLatest(t *testing.T) {
	srv := newTestServer(t, githubRelease{
		TagName: "v0.5.0",
		HTMLURL: "https://github.com/hervehildenbrand/gtrace/releases/tag/v0.5.0",
	})
	defer srv.Close()

	c := &Checker{baseURL: srv.URL, httpClient: srv.Client()}
	result, err := c.Check(context.Background(), "0.5.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result != nil {
		t.Errorf("expected nil result when already latest, got %+v", result)
	}
}

func TestChecker_NetworkError_ReturnsError(t *testing.T) {
	c := &Checker{baseURL: "http://127.0.0.1:1", httpClient: http.DefaultClient}
	result, err := c.Check(context.Background(), "0.5.0")
	if result != nil {
		t.Errorf("expected nil result on network error, got %+v", result)
	}
	if err == nil {
		t.Fatal("expected error on network error, got nil")
	}
}

func TestChecker_DevVersion_FindsUpdate(t *testing.T) {
	assetName := getAssetName("0.6.0")
	srv := newTestServer(t, githubRelease{
		TagName: "v0.6.0",
		HTMLURL: "https://github.com/hervehildenbrand/gtrace/releases/tag/v0.6.0",
		Assets: []githubAsset{
			{Name: assetName, BrowserDownloadURL: "https://example.com/" + assetName},
		},
	})
	defer srv.Close()

	c := &Checker{baseURL: srv.URL, httpClient: srv.Client()}
	result, err := c.Check(context.Background(), "dev")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result for dev version when release exists")
	}
	if !result.UpdateAvailable {
		t.Error("expected UpdateAvailable to be true")
	}
	if result.CurrentVersion != "0.0.0" {
		t.Errorf("CurrentVersion = %q, want %q for dev build", result.CurrentVersion, "0.0.0")
	}
}

func TestGetAssetName(t *testing.T) {
	name := getAssetName("0.6.0")

	// Should contain version, OS, and arch
	wantOS := runtime.GOOS
	wantArch := runtime.GOARCH
	if wantOS == "darwin" {
		wantOS = "darwin"
	}

	expected := "gtrace_0.6.0_" + wantOS + "_" + wantArch
	if runtime.GOOS == "windows" {
		expected += ".zip"
	} else {
		expected += ".tar.gz"
	}
	if name != expected {
		t.Errorf("getAssetName(0.6.0) = %q, want %q", name, expected)
	}
}

func TestChecker_ServerError_ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := &Checker{baseURL: srv.URL, httpClient: srv.Client()}
	result, err := c.Check(context.Background(), "0.5.0")
	if result != nil {
		t.Errorf("expected nil result on server error, got %+v", result)
	}
	if err == nil {
		t.Fatal("expected error on server error, got nil")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error %q does not include status code 500", err.Error())
	}
}

func TestChecker_InvalidJSON_ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{not json"))
	}))
	defer srv.Close()

	c := &Checker{baseURL: srv.URL, httpClient: srv.Client()}
	result, err := c.Check(context.Background(), "0.5.0")
	if result != nil {
		t.Errorf("expected nil result on invalid JSON, got %+v", result)
	}
	if err == nil {
		t.Fatal("expected error on invalid JSON, got nil")
	}
}

func TestChecker_InvalidTag_ReturnsError(t *testing.T) {
	srv := newTestServer(t, githubRelease{
		TagName: "not-a-version",
		HTMLURL: "https://github.com/hervehildenbrand/gtrace/releases/tag/bad",
	})
	defer srv.Close()

	c := &Checker{baseURL: srv.URL, httpClient: srv.Client()}
	result, err := c.Check(context.Background(), "0.5.0")
	if result != nil {
		t.Errorf("expected nil result on invalid tag, got %+v", result)
	}
	if err == nil {
		t.Fatal("expected error on invalid tag, got nil")
	}
}

func TestNewChecker_UsesContextDeadline(t *testing.T) {
	c := NewChecker()
	if c.httpClient == nil {
		t.Fatal("expected non-nil httpClient")
	}
	if c.httpClient.Timeout != 0 {
		t.Errorf("NewChecker().httpClient.Timeout = %v, want 0 so caller context governs deadline", c.httpClient.Timeout)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	c.baseURL = srv.URL
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	result, err := c.Check(ctx, "0.5.0")
	if result != nil {
		t.Errorf("expected nil result on context timeout, got %+v", result)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestChecker_InvalidCurrentVersion_ReturnsError(t *testing.T) {
	c := &Checker{baseURL: "http://127.0.0.1:1", httpClient: http.DefaultClient}
	result, err := c.Check(context.Background(), "not-a-version")
	if result != nil {
		t.Errorf("expected nil result on invalid current version, got %+v", result)
	}
	if err == nil {
		t.Fatal("expected error on invalid current version, got nil")
	}
}
