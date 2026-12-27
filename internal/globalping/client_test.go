package globalping

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewClient_CreatesClientWithDefaults(t *testing.T) {
	client := NewClient("")

	if client == nil {
		t.Fatal("expected non-nil client")
	}
	if client.baseURL != DefaultBaseURL {
		t.Errorf("expected base URL %q, got %q", DefaultBaseURL, client.baseURL)
	}
}

func TestNewClient_AcceptsAPIKey(t *testing.T) {
	client := NewClient("test-api-key")

	if client.apiKey != "test-api-key" {
		t.Errorf("expected API key 'test-api-key', got %q", client.apiKey)
	}
}

func TestClient_CreateMeasurement_SendsCorrectRequest(t *testing.T) {
	var receivedReq MeasurementRequest

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/v1/measurements" {
			t.Errorf("expected /v1/measurements, got %s", r.URL.Path)
		}

		if err := json.NewDecoder(r.Body).Decode(&receivedReq); err != nil {
			t.Fatalf("failed to decode request: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MeasurementResponse{
			ID:          "test-measurement-id",
			ProbesCount: 1,
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	req := &MeasurementRequest{
		Type:   MeasurementTypeTraceroute,
		Target: "google.com",
		Locations: []Location{
			{Magic: "London"},
		},
	}

	resp, err := client.CreateMeasurement(context.Background(), req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.ID != "test-measurement-id" {
		t.Errorf("expected ID 'test-measurement-id', got %q", resp.ID)
	}
	if receivedReq.Target != "google.com" {
		t.Errorf("expected target 'google.com', got %q", receivedReq.Target)
	}
}

func TestClient_CreateMeasurement_IncludesAPIKey(t *testing.T) {
	var receivedAuth string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MeasurementResponse{ID: "id"})
	}))
	defer server.Close()

	client := NewClient("my-api-key")
	client.baseURL = server.URL

	req := &MeasurementRequest{
		Type:   MeasurementTypeTraceroute,
		Target: "google.com",
		Locations: []Location{{Magic: "London"}},
	}

	_, _ = client.CreateMeasurement(context.Background(), req)

	if receivedAuth != "Bearer my-api-key" {
		t.Errorf("expected 'Bearer my-api-key', got %q", receivedAuth)
	}
}

func TestClient_GetMeasurement_ReturnsResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.URL.Path != "/v1/measurements/test-id" {
			t.Errorf("expected /v1/measurements/test-id, got %s", r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MeasurementResult{
			ID:     "test-id",
			Status: StatusFinished,
			Results: []ProbeResult{
				{
					Probe: ProbeInfo{City: "London", Country: "GB"},
					Result: TracerouteResult{
						Status:          "finished",
						ResolvedAddress: "8.8.8.8",
						Hops: []TracerouteHop{
							{
								Resolvers: []HopResolver{
									{
										Address: "192.168.1.1",
										Timings: []HopTiming{{RTT: 5.0}},
									},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	result, err := client.GetMeasurement(context.Background(), "test-id")

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ID != "test-id" {
		t.Errorf("expected ID 'test-id', got %q", result.ID)
	}
	if result.Status != StatusFinished {
		t.Errorf("expected status 'finished', got %q", result.Status)
	}
	if len(result.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(result.Results))
	}
}

func TestClient_WaitForMeasurement_PollsUntilComplete(t *testing.T) {
	calls := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		status := StatusInProgress
		if calls >= 3 {
			status = StatusFinished
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MeasurementResult{
			ID:     "test-id",
			Status: status,
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL
	client.pollInterval = 10 * time.Millisecond

	result, err := client.WaitForMeasurement(context.Background(), "test-id")

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != StatusFinished {
		t.Errorf("expected status 'finished', got %q", result.Status)
	}
	if calls < 3 {
		t.Errorf("expected at least 3 calls, got %d", calls)
	}
}

func TestClient_WaitForMeasurement_RespectsContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MeasurementResult{
			ID:     "test-id",
			Status: StatusInProgress,
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL
	client.pollInterval = 100 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := client.WaitForMeasurement(ctx, "test-id")

	if err == nil {
		t.Error("expected error due to context cancellation")
	}
}

func TestClient_GetMTRMeasurement_ReturnsResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("expected GET, got %s", r.Method)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MTRMeasurementResult{
			ID:     "test-mtr-id",
			Type:   MeasurementTypeMTR,
			Status: StatusFinished,
			Results: []MTRProbeResult{
				{
					Probe: ProbeInfo{City: "London", Country: "GB"},
					Result: MTRResult{
						Status:          "finished",
						ResolvedAddress: "8.8.8.8",
						Hops: []MTRHop{
							{
								Resolvers: []MTRHopResolver{
									{
										Address:  "192.168.1.1",
										Hostname: "router.local",
										Stats: MTRStats{
											Total: 10,
											Rcv:   10,
											Loss:  0,
											Avg:   5.0,
										},
									},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	result, err := client.GetMTRMeasurement(context.Background(), "test-mtr-id")

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ID != "test-mtr-id" {
		t.Errorf("expected ID 'test-mtr-id', got %q", result.ID)
	}
	if result.Type != MeasurementTypeMTR {
		t.Errorf("expected type 'mtr', got %q", result.Type)
	}
	if len(result.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(result.Results))
	}
	if len(result.Results[0].Result.Hops) != 1 {
		t.Fatalf("expected 1 hop, got %d", len(result.Results[0].Result.Hops))
	}
}

func TestClient_WaitForMTRMeasurement_PollsUntilComplete(t *testing.T) {
	calls := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		status := StatusInProgress
		if calls >= 2 {
			status = StatusFinished
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MTRMeasurementResult{
			ID:     "test-mtr-id",
			Type:   MeasurementTypeMTR,
			Status: status,
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL
	client.pollInterval = 10 * time.Millisecond

	result, err := client.WaitForMTRMeasurement(context.Background(), "test-mtr-id")

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != StatusFinished {
		t.Errorf("expected status 'finished', got %q", result.Status)
	}
	if calls < 2 {
		t.Errorf("expected at least 2 calls, got %d", calls)
	}
}

func TestClient_GetMeasurement_RetriesOn429(t *testing.T) {
	calls := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			// Return 429 for first two calls
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":{"type":"too_many_requests","message":"Too many requests"}}`))
			return
		}
		// Third call succeeds
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(MeasurementResult{
			ID:     "test-id",
			Status: StatusFinished,
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL
	client.retryDelay = 10 * time.Millisecond // Fast retry for tests

	result, err := client.GetMeasurement(context.Background(), "test-id")

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.ID != "test-id" {
		t.Errorf("expected ID 'test-id', got %q", result.ID)
	}
	if calls != 3 {
		t.Errorf("expected 3 calls (2 retries + 1 success), got %d", calls)
	}
}

func TestClient_ListProbes_ReturnsProbes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.URL.Path != "/v1/probes" {
			t.Errorf("expected /v1/probes, got %s", r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{
				Version: "0.28.0",
				Location: ProbeLocation{
					Continent: "EU",
					Country:   "GB",
					City:      "London",
					ASN:       5089,
					Network:   "Virgin Media",
					Latitude:  51.5074,
					Longitude: -0.1278,
				},
				Tags: []string{"datacenter"},
			},
			{
				Version: "0.28.0",
				Location: ProbeLocation{
					Continent: "AS",
					Country:   "JP",
					City:      "Tokyo",
					ASN:       2497,
					Network:   "IIJ",
					Latitude:  35.6762,
					Longitude: 139.6503,
				},
			},
			{
				Version: "0.28.0",
				Location: ProbeLocation{
					Continent: "EU",
					Country:   "DE",
					City:      "Frankfurt",
					ASN:       24940,
					Network:   "Hetzner",
				},
			},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	// nil filter returns all probes (API only returns online probes)
	probes, err := client.ListProbes(context.Background(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 3 {
		t.Fatalf("expected 3 probes, got %d", len(probes))
	}
}

func TestClient_ListProbes_FiltersByCountry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{Location: ProbeLocation{Country: "GB", City: "London", ASN: 5089, Network: "Virgin Media"}},
			{Location: ProbeLocation{Country: "JP", City: "Tokyo", ASN: 2497, Network: "IIJ"}},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	probes, err := client.ListProbes(context.Background(), &ProbeFilter{Country: "JP"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].Location.City != "Tokyo" {
		t.Errorf("expected Tokyo, got %s", probes[0].Location.City)
	}
}

func TestClient_ListProbes_FiltersByASN(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{Location: ProbeLocation{Country: "US", City: "San Jose", ASN: 13335, Network: "Cloudflare"}},
			{Location: ProbeLocation{Country: "JP", City: "Tokyo", ASN: 2497, Network: "IIJ"}},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	probes, err := client.ListProbes(context.Background(), &ProbeFilter{ASN: 13335})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].Location.Network != "Cloudflare" {
		t.Errorf("expected Cloudflare, got %s", probes[0].Location.Network)
	}
}

func TestClient_ListProbes_FiltersByCitySubstring(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{Location: ProbeLocation{Country: "GB", City: "London", ASN: 5089}},
			{Location: ProbeLocation{Country: "CA", City: "London", ASN: 577}},
			{Location: ProbeLocation{Country: "JP", City: "Tokyo", ASN: 2497}},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	probes, err := client.ListProbes(context.Background(), &ProbeFilter{City: "london"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 2 {
		t.Fatalf("expected 2 probes matching 'london', got %d", len(probes))
	}
}

func TestClient_ListProbes_FiltersByNetworkSubstring(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{Location: ProbeLocation{Country: "GB", Network: "LINX"}},
			{Location: ProbeLocation{Country: "US", Network: "Cloudflare"}},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	probes, err := client.ListProbes(context.Background(), &ProbeFilter{Network: "linx"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
}

func TestClient_ListProbes_FiltersByTag(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{Location: ProbeLocation{City: "London"}, Tags: []string{"datacenter"}},
			{Location: ProbeLocation{City: "Tokyo"}, Tags: []string{"eyeball"}},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	probes, err := client.ListProbes(context.Background(), &ProbeFilter{Tag: "datacenter"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	if probes[0].Location.City != "London" {
		t.Errorf("expected London, got %s", probes[0].Location.City)
	}
}

func TestClient_ListProbes_EmptyFilterReturnsAll(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{Location: ProbeLocation{City: "London"}},
			{Location: ProbeLocation{City: "Tokyo"}},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	probes, err := client.ListProbes(context.Background(), &ProbeFilter{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 2 {
		t.Fatalf("expected 2 probes, got %d", len(probes))
	}
}

func TestClient_GetMeasurement_FailsAfterMaxRetries(t *testing.T) {
	calls := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Always return 429
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error":{"type":"too_many_requests","message":"Too many requests"}}`))
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL
	client.retryDelay = 10 * time.Millisecond
	client.maxRetries = 3

	_, err := client.GetMeasurement(context.Background(), "test-id")

	if err == nil {
		t.Fatal("expected error after max retries")
	}
	if calls != 4 {
		t.Errorf("expected 4 calls (1 initial + 3 retries), got %d", calls)
	}
}

func TestClient_ListProbes_FiltersByTagSubstring(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]Probe{
			{Location: ProbeLocation{City: "London"}, Tags: []string{"datacenter-network"}},
			{Location: ProbeLocation{City: "Tokyo"}, Tags: []string{"eyeball-network"}},
		})
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL

	probes, err := client.ListProbes(context.Background(), &ProbeFilter{Tag: "DATACENTER"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(probes) != 1 || probes[0].Location.City != "London" {
		t.Fatalf("got %+v, want single London probe matching datacenter-network", probes)
	}
}

func TestWaitFor_Deadline(t *testing.T) {
	if defaultWaitDeadline != 2*time.Minute {
		t.Fatalf("defaultWaitDeadline = %v, want 2m", defaultWaitDeadline)
	}
	orig := defaultWaitDeadline
	defaultWaitDeadline = 40 * time.Millisecond
	defer func() { defaultWaitDeadline = orig }()

	calls := 0
	_, err := waitFor(context.Background(), 10*time.Millisecond, func(ctx context.Context) (string, bool, error) {
		calls++
		return "", false, nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if calls == 0 {
		t.Error("expected at least one poll call before deadline")
	}
}

func TestCreateMeasurement_RateLimited(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"error":{"type":"too_many_requests","message":"Rate limit exceeded"}}`))
	}))
	defer server.Close()

	client := NewClient("")
	client.baseURL = server.URL
	client.retryDelay = time.Millisecond

	_, err := client.CreateMeasurement(context.Background(), &MeasurementRequest{
		Type:      MeasurementTypeTraceroute,
		Target:    "example.com",
		Locations: []Location{{Magic: "Paris"}},
	})
	if err == nil {
		t.Fatal("expected RateLimitError, got nil")
	}
	var rlErr *RateLimitError
	if !errors.As(err, &rlErr) {
		t.Fatalf("err is %T (%v), want *RateLimitError", err, err)
	}
	if rlErr.Reset != 120*time.Second {
		t.Errorf("Reset = %v, want 2m0s", rlErr.Reset)
	}
	if !strings.Contains(rlErr.Error(), "2m0s") || !strings.Contains(rlErr.Error(), "--api-key") {
		t.Errorf("error message = %q, want reset duration and --api-key hint", rlErr.Error())
	}
	if calls != 1 {
		t.Errorf("calls = %d, want 1 (no retry on create 429)", calls)
	}
}

func TestParseRateLimitReset(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name    string
		headers map[string]string
		want    time.Duration
		minDur  time.Duration
		maxDur  time.Duration
	}{
		{
			name:    "integer Retry-After",
			headers: map[string]string{"Retry-After": "120"},
			want:    120 * time.Second,
		},
		{
			name:    "HTTP-date Retry-After",
			headers: map[string]string{"Retry-After": now.Add(90 * time.Second).UTC().Format(http.TimeFormat)},
			minDur:  80 * time.Second,
			maxDur:  95 * time.Second,
		},
		{
			name:    "future Unix X-RateLimit-Reset",
			headers: map[string]string{"X-RateLimit-Reset": strconv.FormatInt(now.Add(60*time.Second).Unix(), 10)},
			minDur:  55 * time.Second,
			maxDur:  65 * time.Second,
		},
		{
			name:    "past Unix X-RateLimit-Reset",
			headers: map[string]string{"X-RateLimit-Reset": strconv.FormatInt(now.Add(-60*time.Second).Unix(), 10)},
			want:    0,
		},
		{
			name:    "relative seconds X-RateLimit-Reset",
			headers: map[string]string{"X-RateLimit-Reset": "45"},
			want:    45 * time.Second,
		},
		{
			name:    "missing headers",
			headers: map[string]string{},
			want:    0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range tc.headers {
				h.Set(k, v)
			}
			got := parseRateLimitReset(h)
			if tc.minDur > 0 || tc.maxDur > 0 {
				if got < tc.minDur || got > tc.maxDur {
					t.Errorf("parseRateLimitReset() = %v, want in [%v, %v]", got, tc.minDur, tc.maxDur)
				}
				return
			}
			if got != tc.want {
				t.Errorf("parseRateLimitReset() = %v, want %v", got, tc.want)
			}
		})
	}
}
