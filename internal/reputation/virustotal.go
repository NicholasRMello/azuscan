package reputation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// defaultVTBaseURL is the production base URL for the VirusTotal v3 API.
const defaultVTBaseURL = "https://www.virustotal.com/api/v3"

// VirusTotal queries the VirusTotal v3 API by hash.
//
// Free tier: 4 lookups/min, 500/day, ~15.5k/month.
// Therefore, this implementation rate-limits requests (1 request every 15s by default)
// and caches results in memory (the same hash is not queried again during a run).
//
// IMPORTANT: only the hash is sent, never the FILE. This protects user privacy;
// file contents never leave the machine.
type VirusTotal struct {
	apiKey   string
	baseURL  string // no trailing slash; overridable via WithBaseURL (tests)
	client   *http.Client
	interval time.Duration

	// threshold: minimum number of "malicious" engine results for a malicious verdict.
	malThreshold int
	// susThreshold: minimum number of results for a suspicious verdict.
	susThreshold int

	mu      sync.Mutex
	lastReq time.Time
	cache   map[string]Report
}

// VTOption configures the client.
type VTOption func(*VirusTotal)

// WithInterval sets the minimum interval between requests.
func WithInterval(d time.Duration) VTOption {
	return func(v *VirusTotal) { v.interval = d }
}

// WithBaseURL overrides the API base URL (default: VirusTotal v3 API).
// It is primarily used to point the client to an httptest.Server in tests.
func WithBaseURL(url string) VTOption {
	return func(v *VirusTotal) { v.baseURL = strings.TrimRight(url, "/") }
}

// WithThresholds sets the classification thresholds.
func WithThresholds(malicious, suspicious int) VTOption {
	return func(v *VirusTotal) {
		v.malThreshold = malicious
		v.susThreshold = suspicious
	}
}

// NewVirusTotal creates the client. apiKey is the user's API key (from .env/config).
func NewVirusTotal(apiKey string, opts ...VTOption) *VirusTotal {
	v := &VirusTotal{
		apiKey:       apiKey,
		baseURL:      defaultVTBaseURL,
		client:       &http.Client{Timeout: 30 * time.Second},
		interval:     15 * time.Second, // free tier: 4/min
		malThreshold: 3,
		susThreshold: 1,
		cache:        make(map[string]Report),
	}
	for _, o := range opts {
		o(v)
	}
	return v
}

func (v *VirusTotal) Name() string { return "virustotal" }

// vtResponse maps only the fields used from the v3 API response.
type vtResponse struct {
	Data struct {
		Attributes struct {
			LastAnalysisStats struct {
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Harmless   int `json:"harmless"`
				Undetected int `json:"undetected"`
			} `json:"last_analysis_stats"`
			MeaningfulName  string `json:"meaningful_name"`
			TypeDescription string `json:"type_description"`
		} `json:"attributes"`
	} `json:"data"`
}

// throttle blocks until `interval` has elapsed since the previous request.
func (v *VirusTotal) throttle(ctx context.Context) error {
	v.mu.Lock()
	wait := v.interval - time.Since(v.lastReq)
	v.mu.Unlock()
	if wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	v.mu.Lock()
	v.lastReq = time.Now()
	v.mu.Unlock()
	return nil
}

func (v *VirusTotal) Lookup(ctx context.Context, sha string) (Report, error) {
	// Cache hit?
	v.mu.Lock()
	if r, ok := v.cache[sha]; ok {
		v.mu.Unlock()
		return r, nil
	}
	v.mu.Unlock()

	if v.apiKey == "" {
		return Report{Verdict: Unknown, Detail: "no API key"}, nil
	}

	if err := v.throttle(ctx); err != nil {
		return Report{}, err
	}

	url := v.baseURL + "/files/" + sha
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Report{}, err
	}
	req.Header.Set("x-apikey", v.apiKey)

	resp, err := v.client.Do(req)
	if err != nil {
		return Report{}, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotFound:
		// 404 means the hash is not in VirusTotal; it does not mean "clean".
		r := Report{Verdict: Unknown, Detail: "not found in VirusTotal"}
		v.store(sha, r)
		return r, nil
	case http.StatusTooManyRequests:
		return Report{Verdict: Unknown, Detail: "rate limit reached"},
			fmt.Errorf("virustotal: 429 too many requests")
	case http.StatusUnauthorized:
		return Report{Verdict: Unknown, Detail: "invalid API key"},
			fmt.Errorf("virustotal: 401 unauthorized")
	case http.StatusOK:
		// Continue below.
	default:
		return Report{Verdict: Unknown},
			fmt.Errorf("virustotal: unexpected status %d", resp.StatusCode)
	}

	var body vtResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return Report{}, err
	}

	st := body.Data.Attributes.LastAnalysisStats
	total := st.Malicious + st.Suspicious + st.Harmless + st.Undetected

	var r Report
	switch {
	case st.Malicious >= v.malThreshold:
		r = Report{Verdict: Malicious,
			Detail: fmt.Sprintf("%d/%d engines flagged it as malicious", st.Malicious, total)}
	case st.Malicious+st.Suspicious >= v.susThreshold:
		r = Report{Verdict: Suspicious,
			Detail: fmt.Sprintf("%d malicious / %d suspicious out of %d engines",
				st.Malicious, st.Suspicious, total)}
	default:
		r = Report{Verdict: Clean,
			Detail: fmt.Sprintf("clean (%d engines)", total)}
	}

	v.store(sha, r)
	return r, nil
}

func (v *VirusTotal) store(sha string, r Report) {
	v.mu.Lock()
	v.cache[sha] = r
	v.mu.Unlock()
}
