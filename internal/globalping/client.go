package globalping

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the GlobalPing API base URL.
	DefaultBaseURL = "https://api.globalping.io"

	// DefaultPollInterval is the default interval for polling measurement status.
	DefaultPollInterval = 500 * time.Millisecond

	// DefaultTimeout is the default HTTP client timeout.
	DefaultTimeout = 30 * time.Second

	// DefaultRetryDelay is the default delay between retries on rate limit.
	DefaultRetryDelay = 5 * time.Second

	// DefaultMaxRetries is the default number of retries on rate limit.
	DefaultMaxRetries = 3
)

// RetryCallback is called when a retry is about to happen.
type RetryCallback func(attempt int, delay time.Duration)

// Client is a GlobalPing API client.
type Client struct {
	baseURL       string
	apiKey        string
	httpClient    *http.Client
	pollInterval  time.Duration
	retryDelay    time.Duration
	maxRetries    int
	retryCallback RetryCallback
}

// NewClient creates a new GlobalPing API client.
func NewClient(apiKey string) *Client {
	return &Client{
		baseURL: DefaultBaseURL,
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout: DefaultTimeout,
		},
		pollInterval: DefaultPollInterval,
		retryDelay:   DefaultRetryDelay,
		maxRetries:   DefaultMaxRetries,
	}
}

// defaultWaitDeadline caps measurement polling so stuck measurements cannot hang forever.
var defaultWaitDeadline = 2 * time.Minute

// RateLimitError is returned when creating a measurement hits HTTP 429.
type RateLimitError struct {
	Reset time.Duration
}

func (e *RateLimitError) Error() string {
	if e.Reset > 0 {
		return fmt.Sprintf("rate limited by GlobalPing API (resets in %s); pass --api-key for higher limits", e.Reset.Round(time.Second))
	}
	return "rate limited by GlobalPing API; pass --api-key for higher limits"
}

func parseRateLimitReset(h http.Header) time.Duration {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
		if t, err := http.ParseTime(v); err == nil {
			if d := time.Until(t); d > 0 {
				return d
			}
		}
	}
	if v := strings.TrimSpace(h.Get("X-RateLimit-Reset")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			if n > 1_000_000_000 {
				if d := time.Until(time.Unix(n, 0)); d > 0 {
					return d
				}
			} else {
				return time.Duration(n) * time.Second
			}
		}
	}
	return 0
}

func waitFor[T any](ctx context.Context, poll time.Duration, get func(context.Context) (T, bool, error)) (T, error) {
	var zero T
	ctx, cancel := context.WithTimeout(ctx, defaultWaitDeadline)
	defer cancel()

	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		result, done, err := get(ctx)
		if err != nil {
			return zero, err
		}
		if done {
			return result, nil
		}

		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-ticker.C:
		}
	}
}

// SetBaseURL overrides the API base URL (used in tests).
func (c *Client) SetBaseURL(url string) {
	c.baseURL = url
}

// SetRetryCallback sets a callback to be called when retrying after rate limit.
func (c *Client) SetRetryCallback(cb RetryCallback) {
	c.retryCallback = cb
}

// CreateMeasurement creates a new measurement.
func (c *Client) CreateMeasurement(ctx context.Context, req *MeasurementRequest) (*MeasurementResponse, error) {
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", c.baseURL+"/v1/measurements", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	c.setHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &RateLimitError{Reset: parseRateLimitReset(resp.Header)}
	}
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error (status %d): %s", resp.StatusCode, string(body))
	}

	var result MeasurementResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// GetMeasurement retrieves the current state of a measurement.
// Retries on rate limit (429) errors.
func (c *Client) GetMeasurement(ctx context.Context, id string) (*MeasurementResult, error) {
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		result, err := c.getMeasurementOnce(ctx, id)
		if err == nil {
			return result, nil
		}

		// Check if it's a rate limit error
		if !isRateLimitError(err) {
			return nil, err
		}

		lastErr = err

		// Don't retry if we've exhausted retries
		if attempt >= c.maxRetries {
			break
		}

		// Notify callback about retry
		if c.retryCallback != nil {
			c.retryCallback(attempt+1, c.retryDelay)
		}

		// Wait before retry
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.retryDelay):
			// Continue to retry
		}
	}

	return nil, lastErr
}

// getMeasurementOnce performs a single measurement retrieval.
func (c *Client) getMeasurementOnce(ctx context.Context, id string) (*MeasurementResult, error) {
	httpReq, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/v1/measurements/"+id, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	c.setHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(body)}
	}

	var result MeasurementResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// APIError represents an API error response.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("API error (status %d): %s", e.StatusCode, e.Body)
}

// isRateLimitError checks if an error is a rate limit (429) error.
func isRateLimitError(err error) bool {
	if apiErr, ok := err.(*APIError); ok {
		return apiErr.StatusCode == http.StatusTooManyRequests
	}
	return false
}

// WaitForMeasurement polls until the measurement is complete.
func (c *Client) WaitForMeasurement(ctx context.Context, id string) (*MeasurementResult, error) {
	return waitFor(ctx, c.pollInterval, func(ctx context.Context) (*MeasurementResult, bool, error) {
		result, err := c.GetMeasurement(ctx, id)
		if err != nil {
			return nil, false, err
		}
		return result, result.Status.IsComplete(), nil
	})
}

// RunMeasurement creates a measurement and waits for completion.
func (c *Client) RunMeasurement(ctx context.Context, req *MeasurementRequest) (*MeasurementResult, error) {
	resp, err := c.CreateMeasurement(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create measurement: %w", err)
	}

	return c.WaitForMeasurement(ctx, resp.ID)
}

// ListProbes retrieves available probes from the GlobalPing API.
// Filters results client-side based on the provided filter criteria.
// If filter is nil, returns all probes with status "ready".
func (c *Client) ListProbes(ctx context.Context, filter *ProbeFilter) ([]Probe, error) {
	httpReq, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/v1/probes", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	c.setHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error (status %d): %s", resp.StatusCode, string(body))
	}

	var probes []Probe
	if err := json.NewDecoder(resp.Body).Decode(&probes); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return filterProbes(probes, filter), nil
}

// filterProbes applies client-side filtering to a list of probes.
func filterProbes(probes []Probe, filter *ProbeFilter) []Probe {
	if filter == nil {
		return probes
	}

	var result []Probe
	for _, p := range probes {
		if filter.Country != "" && !strings.EqualFold(p.Location.Country, filter.Country) {
			continue
		}
		if filter.City != "" && !strings.Contains(strings.ToLower(p.Location.City), strings.ToLower(filter.City)) {
			continue
		}
		if filter.ASN != 0 && p.Location.ASN != filter.ASN {
			continue
		}
		if filter.Network != "" && !strings.Contains(strings.ToLower(p.Location.Network), strings.ToLower(filter.Network)) {
			continue
		}
		if filter.Tag != "" && !containsTag(p.Tags, filter.Tag) {
			continue
		}
		result = append(result, p)
	}
	return result
}

// containsTag checks if a tag list matches as a case-insensitive substring.
func containsTag(tags []string, tag string) bool {
	needle := strings.ToLower(tag)
	for _, t := range tags {
		if strings.Contains(strings.ToLower(t), needle) {
			return true
		}
	}
	return false
}

// setHeaders sets common request headers.
func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
}

// GetMTRMeasurement retrieves the current state of an MTR measurement.
// Retries on rate limit (429) errors.
func (c *Client) GetMTRMeasurement(ctx context.Context, id string) (*MTRMeasurementResult, error) {
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		result, err := c.getMTRMeasurementOnce(ctx, id)
		if err == nil {
			return result, nil
		}

		// Check if it's a rate limit error
		if !isRateLimitError(err) {
			return nil, err
		}

		lastErr = err

		// Don't retry if we've exhausted retries
		if attempt >= c.maxRetries {
			break
		}

		// Notify callback about retry
		if c.retryCallback != nil {
			c.retryCallback(attempt+1, c.retryDelay)
		}

		// Wait before retry
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.retryDelay):
			// Continue to retry
		}
	}

	return nil, lastErr
}

// getMTRMeasurementOnce performs a single MTR measurement retrieval.
func (c *Client) getMTRMeasurementOnce(ctx context.Context, id string) (*MTRMeasurementResult, error) {
	httpReq, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/v1/measurements/"+id, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	c.setHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(body)}
	}

	var result MTRMeasurementResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// WaitForMTRMeasurement polls until the MTR measurement is complete.
func (c *Client) WaitForMTRMeasurement(ctx context.Context, id string) (*MTRMeasurementResult, error) {
	return waitFor(ctx, c.pollInterval, func(ctx context.Context) (*MTRMeasurementResult, bool, error) {
		result, err := c.GetMTRMeasurement(ctx, id)
		if err != nil {
			return nil, false, err
		}
		return result, result.Status.IsComplete(), nil
	})
}

// RunMTRMeasurement creates an MTR measurement and waits for completion.
func (c *Client) RunMTRMeasurement(ctx context.Context, req *MeasurementRequest) (*MTRMeasurementResult, error) {
	// Ensure we're using MTR type
	req.Type = MeasurementTypeMTR

	resp, err := c.CreateMeasurement(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create measurement: %w", err)
	}

	return c.WaitForMTRMeasurement(ctx, resp.ID)
}

// GetPingMeasurement retrieves the current state of a ping measurement.
func (c *Client) GetPingMeasurement(ctx context.Context, id string) (*PingMeasurementResult, error) {
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		result, err := c.getPingMeasurementOnce(ctx, id)
		if err == nil {
			return result, nil
		}
		if !isRateLimitError(err) {
			return nil, err
		}
		lastErr = err
		if attempt >= c.maxRetries {
			break
		}
		if c.retryCallback != nil {
			c.retryCallback(attempt+1, c.retryDelay)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.retryDelay):
		}
	}
	return nil, lastErr
}

func (c *Client) getPingMeasurementOnce(ctx context.Context, id string) (*PingMeasurementResult, error) {
	httpReq, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/v1/measurements/"+id, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	c.setHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(body)}
	}

	var result PingMeasurementResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &result, nil
}

// WaitForPingMeasurement polls until the ping measurement is complete.
func (c *Client) WaitForPingMeasurement(ctx context.Context, id string) (*PingMeasurementResult, error) {
	return waitFor(ctx, c.pollInterval, func(ctx context.Context) (*PingMeasurementResult, bool, error) {
		result, err := c.GetPingMeasurement(ctx, id)
		if err != nil {
			return nil, false, err
		}
		return result, result.Status.IsComplete(), nil
	})
}

// RunPingMeasurement creates a ping measurement and waits for completion.
func (c *Client) RunPingMeasurement(ctx context.Context, req *MeasurementRequest) (*PingMeasurementResult, error) {
	req.Type = MeasurementTypePing

	resp, err := c.CreateMeasurement(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create measurement: %w", err)
	}
	return c.WaitForPingMeasurement(ctx, resp.ID)
}

// GetDNSMeasurement retrieves the current state of a DNS measurement.
func (c *Client) GetDNSMeasurement(ctx context.Context, id string) (*DNSMeasurementResult, error) {
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		result, err := c.getDNSMeasurementOnce(ctx, id)
		if err == nil {
			return result, nil
		}
		if !isRateLimitError(err) {
			return nil, err
		}
		lastErr = err
		if attempt >= c.maxRetries {
			break
		}
		if c.retryCallback != nil {
			c.retryCallback(attempt+1, c.retryDelay)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.retryDelay):
		}
	}
	return nil, lastErr
}

func (c *Client) getDNSMeasurementOnce(ctx context.Context, id string) (*DNSMeasurementResult, error) {
	httpReq, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/v1/measurements/"+id, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	c.setHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(body)}
	}

	var result DNSMeasurementResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &result, nil
}

// WaitForDNSMeasurement polls until the DNS measurement is complete.
func (c *Client) WaitForDNSMeasurement(ctx context.Context, id string) (*DNSMeasurementResult, error) {
	return waitFor(ctx, c.pollInterval, func(ctx context.Context) (*DNSMeasurementResult, bool, error) {
		result, err := c.GetDNSMeasurement(ctx, id)
		if err != nil {
			return nil, false, err
		}
		return result, result.Status.IsComplete(), nil
	})
}

// RunDNSMeasurement creates a DNS measurement and waits for completion.
func (c *Client) RunDNSMeasurement(ctx context.Context, req *MeasurementRequest) (*DNSMeasurementResult, error) {
	req.Type = MeasurementTypeDNS

	resp, err := c.CreateMeasurement(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create measurement: %w", err)
	}
	return c.WaitForDNSMeasurement(ctx, resp.ID)
}
