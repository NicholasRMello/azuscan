package reputation

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// vtBody builds the minimal v3 API JSON with analysis statistics.
func vtBody(malicious, suspicious, harmless, undetected int) string {
	return fmt.Sprintf(`{"data":{"attributes":{"last_analysis_stats":`+
		`{"malicious":%d,"suspicious":%d,"harmless":%d,"undetected":%d}}}}`,
		malicious, suspicious, harmless, undetected)
}

// newVT starts an httptest.Server with the given handler and returns a client
// pointed at it (without a delay between requests). No test accesses the real network.
func newVT(t *testing.T, h http.HandlerFunc, opts ...VTOption) *VirusTotal {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	all := append([]VTOption{WithBaseURL(srv.URL), WithInterval(0)}, opts...)
	return NewVirusTotal("test-api-key", all...)
}

// fakeVT always responds with the given status/body and counts requests.
func fakeVT(t *testing.T, status int, body string) (vt *VirusTotal, hits *int32) {
	t.Helper()
	hits = new(int32)
	vt = newVT(t, func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(hits, 1)
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	})
	return vt, hits
}

func TestVT_MaliciousAboveThreshold(t *testing.T) {
	cases := []struct {
		name string
		mal  int
		want string
	}{
		{"exactly at threshold", 3, "3/70"},
		{"above threshold", 5, "5/70"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Fixed total of 70 engines.
			vt, _ := fakeVT(t, http.StatusOK, vtBody(tc.mal, 0, 60-tc.mal, 10))
			r, err := vt.Lookup(context.Background(), hashA)
			if err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			if r.Verdict != Malicious {
				t.Errorf("Verdict = %v, want Malicious", r.Verdict)
			}
			if !strings.Contains(r.Detail, tc.want) {
				t.Errorf("Detail = %q, want it to contain %q", r.Detail, tc.want)
			}
		})
	}
}

func TestVT_SuspiciousRange(t *testing.T) {
	cases := []struct {
		name     string
		mal, sus int
	}{
		{"1 suspicious, 0 malicious", 0, 1},
		{"2 malicious, below threshold", 2, 0},
		{"1 malicious + 1 suspicious", 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vt, _ := fakeVT(t, http.StatusOK, vtBody(tc.mal, tc.sus, 50, 10))
			r, err := vt.Lookup(context.Background(), hashA)
			if err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			if r.Verdict != Suspicious {
				t.Errorf("Verdict = %v, want Suspicious", r.Verdict)
			}
		})
	}
}

func TestVT_CustomThresholds(t *testing.T) {
	// With a malicious threshold of 10, 5 detections are only "suspicious".
	vt, _ := fakeVT(t, http.StatusOK, vtBody(5, 0, 55, 10))
	vt.malThreshold, vt.susThreshold = 10, 2
	r, err := vt.Lookup(context.Background(), hashA)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if r.Verdict != Suspicious {
		t.Errorf("Verdict = %v, want Suspicious", r.Verdict)
	}

	// The same applies to the public WithThresholds option.
	opt := NewVirusTotal("k", WithThresholds(7, 4))
	if opt.malThreshold != 7 || opt.susThreshold != 4 {
		t.Errorf("WithThresholds: got (%d,%d), want (7,4)", opt.malThreshold, opt.susThreshold)
	}
}

func TestVT_Clean(t *testing.T) {
	vt, _ := fakeVT(t, http.StatusOK, vtBody(0, 0, 60, 10))
	r, err := vt.Lookup(context.Background(), hashA)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if r.Verdict != Clean {
		t.Errorf("Verdict = %v, want Clean", r.Verdict)
	}
	if !strings.Contains(r.Detail, "70") {
		t.Errorf("Detail = %q, expected it to mention the total number of engines (70)", r.Detail)
	}
}

func TestVT_NotFoundIsUnknown(t *testing.T) {
	vt, hits := fakeVT(t, http.StatusNotFound, `{"error":{"code":"NotFoundError"}}`)
	ctx := context.Background()

	r, err := vt.Lookup(ctx, hashA)
	if err != nil {
		t.Fatalf("404 should not return an error, got: %v", err)
	}
	if r.Verdict != Unknown {
		t.Errorf("Verdict = %v, want Unknown (404 does not mean \"clean\")", r.Verdict)
	}
	if r.Detail != "not found in VirusTotal" {
		t.Errorf("Detail = %q", r.Detail)
	}

	// The 404 is cached too: the second lookup does not repeat the request.
	if _, err := vt.Lookup(ctx, hashA); err != nil {
		t.Fatalf("second lookup: %v", err)
	}
	if got := atomic.LoadInt32(hits); got != 1 {
		t.Errorf("requests = %d, want 1 (404 should be cached)", got)
	}
}

func TestVT_UnauthorizedErrors(t *testing.T) {
	vt, _ := fakeVT(t, http.StatusUnauthorized, `{}`)
	r, err := vt.Lookup(context.Background(), hashA)
	if err == nil {
		t.Fatal("expected an error for HTTP 401")
	}
	if r.Verdict != Unknown {
		t.Errorf("Verdict = %v, want Unknown", r.Verdict)
	}
}

func TestVT_RateLimitErrors(t *testing.T) {
	vt, hits := fakeVT(t, http.StatusTooManyRequests, `{}`)
	ctx := context.Background()

	r, err := vt.Lookup(ctx, hashA)
	if err == nil {
		t.Fatal("expected an error for HTTP 429")
	}
	if r.Verdict != Unknown {
		t.Errorf("Verdict = %v, want Unknown", r.Verdict)
	}

	// A rate-limit error must NOT be cached: a retry makes another request.
	_, _ = vt.Lookup(ctx, hashA)
	if got := atomic.LoadInt32(hits); got != 2 {
		t.Errorf("requests = %d, want 2 (429 must not be cached)", got)
	}
}

func TestVT_UnexpectedStatusErrors(t *testing.T) {
	vt, _ := fakeVT(t, http.StatusInternalServerError, `oops`)
	r, err := vt.Lookup(context.Background(), hashA)
	if err == nil {
		t.Fatal("expected an error for HTTP 500")
	}
	if r.Verdict != Unknown {
		t.Errorf("Verdict = %v, want Unknown", r.Verdict)
	}
}

func TestVT_MalformedJSONErrors(t *testing.T) {
	vt, _ := fakeVT(t, http.StatusOK, `{this is not json`)
	if _, err := vt.Lookup(context.Background(), hashA); err == nil {
		t.Fatal("expected a decoding error for invalid JSON")
	}
}

func TestVT_CacheAvoidsSecondRequest(t *testing.T) {
	vt, hits := fakeVT(t, http.StatusOK, vtBody(5, 0, 60, 5))
	ctx := context.Background()

	first, err := vt.Lookup(ctx, hashA)
	if err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	second, err := vt.Lookup(ctx, hashA)
	if err != nil {
		t.Fatalf("second lookup: %v", err)
	}
	if first != second {
		t.Errorf("cached result differs: %+v vs %+v", first, second)
	}
	if got := atomic.LoadInt32(hits); got != 1 {
		t.Errorf("requests = %d, want 1", got)
	}

	// A different hash must not be served from the cache.
	if _, err := vt.Lookup(ctx, hashB); err != nil {
		t.Fatalf("lookup for another hash: %v", err)
	}
	if got := atomic.LoadInt32(hits); got != 2 {
		t.Errorf("requests = %d, want 2 after a different hash", got)
	}
}

func TestVT_NoKeySkipsRequest(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	t.Cleanup(srv.Close)

	vt := NewVirusTotal("", WithBaseURL(srv.URL), WithInterval(0))
	r, err := vt.Lookup(context.Background(), hashA)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if r.Verdict != Unknown || r.Detail != "no API key" {
		t.Errorf("got (%v, %q), want (Unknown, %q)", r.Verdict, r.Detail, "no API key")
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Errorf("requests = %d, want 0 without an API key", got)
	}
}

func TestVT_SendsAPIKeyHeader(t *testing.T) {
	seen := make(chan *http.Request, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r
		fmt.Fprint(w, vtBody(0, 0, 10, 0))
	}))
	t.Cleanup(srv.Close)

	vt := NewVirusTotal("test-api-key", WithBaseURL(srv.URL), WithInterval(0))
	if _, err := vt.Lookup(context.Background(), hashA); err != nil {
		t.Fatalf("Lookup: %v", err)
	}

	r := <-seen
	if got := r.Header.Get("x-apikey"); got != "test-api-key" {
		t.Errorf("header x-apikey = %q, want %q", got, "test-api-key")
	}
	if r.Method != http.MethodGet {
		t.Errorf("method = %s, want GET", r.Method)
	}
	if want := "/files/" + hashA; r.URL.Path != want {
		t.Errorf("path = %q, want %q", r.URL.Path, want)
	}
	// Privacy: only the hash goes in the URL, with no request body.
	if r.ContentLength > 0 {
		t.Errorf("request should not have a body (ContentLength=%d)", r.ContentLength)
	}
}

func TestVT_BaseURL(t *testing.T) {
	if got := NewVirusTotal("k").baseURL; got != "https://www.virustotal.com/api/v3" {
		t.Errorf("default baseURL = %q (must not change in production)", got)
	}

	// A trailing slash on the base URL must not produce "//files/".
	seen := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.URL.Path
		fmt.Fprint(w, vtBody(0, 0, 10, 0))
	}))
	t.Cleanup(srv.Close)

	vt := NewVirusTotal("k", WithBaseURL(srv.URL+"/"), WithInterval(0))
	if _, err := vt.Lookup(context.Background(), hashA); err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if got, want := <-seen, "/files/"+hashA; got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
}

func TestVT_ThrottleSpacesRequests(t *testing.T) {
	const interval = 80 * time.Millisecond
	vt := newVT(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, vtBody(0, 0, 10, 0))
	}, WithInterval(interval))

	start := time.Now()
	for _, h := range []string{hashA, hashB} {
		if _, err := vt.Lookup(context.Background(), h); err != nil {
			t.Fatalf("Lookup %s…: %v", h[:8], err)
		}
	}
	if elapsed := time.Since(start); elapsed < interval {
		t.Errorf("two lookups took %v, expected at least %v between them", elapsed, interval)
	}
}

func TestVT_ContextCancelDuringThrottle(t *testing.T) {
	vt := newVT(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, vtBody(0, 0, 10, 0))
	}, WithInterval(time.Hour))

	// The first lookup proceeds immediately (there was no previous request).
	if _, err := vt.Lookup(context.Background(), hashA); err != nil {
		t.Fatalf("first lookup: %v", err)
	}

	// The second would wait for 1h; the context timeout must interrupt it.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := vt.Lookup(ctx, hashB)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Error("expected a context error, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Lookup did not respect context cancellation")
	}
}
