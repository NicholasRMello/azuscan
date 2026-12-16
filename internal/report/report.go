// Package report formats scanner output for the terminal and JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// Entry is one report row.
type Entry struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size"`
	Verdict string `json:"verdict"`
	Detail  string `json:"detail,omitempty"`
}

// Summary accumulates counters and notable entries during a scan.
type Summary struct {
	mu         sync.Mutex
	Started    time.Time `json:"started"`
	Finished   time.Time `json:"finished"`
	TotalFiles int       `json:"total_files"`
	Clean      int       `json:"clean"`
	Suspicious int       `json:"suspicious"`
	Malicious  int       `json:"malicious"`
	Errors     int       `json:"errors"`
	// Only retain entries that need attention (suspicious/malicious/error)
	// to avoid using excessive memory on disks with millions of files.
	Flagged []Entry `json:"flagged"`
}

func NewSummary() *Summary {
	return &Summary{Started: time.Now()}
}

// Add counts an entry and retains those that need attention.
func (s *Summary) Add(e Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TotalFiles++
	switch e.Verdict {
	case "CLEAN":
		s.Clean++
	case "SUSPICIOUS":
		s.Suspicious++
		s.Flagged = append(s.Flagged, e)
	case "MALICIOUS":
		s.Malicious++
		s.Flagged = append(s.Flagged, e)
	case "ERROR":
		s.Errors++
	}
}

// PrintLive writes a real-time line for suspicious or malicious entries.
func PrintLive(w io.Writer, e Entry) {
	if e.Verdict == "MALICIOUS" || e.Verdict == "SUSPICIOUS" {
		fmt.Fprintf(w, "  [%s] %s\n          %s\n", e.Verdict, e.Path, e.Detail)
	}
}

// Finish marks the end of the scan and prints a readable summary.
func (s *Summary) Finish(w io.Writer) {
	s.mu.Lock()
	s.Finished = time.Now()
	dur := s.Finished.Sub(s.Started).Round(time.Millisecond)
	s.mu.Unlock()

	fmt.Fprintf(w, "\n── Scan summary ──────────────────────────────────\n")
	fmt.Fprintf(w, "  Files scanned       : %d\n", s.TotalFiles)
	fmt.Fprintf(w, "  Clean               : %d\n", s.Clean)
	fmt.Fprintf(w, "  Suspicious          : %d\n", s.Suspicious)
	fmt.Fprintf(w, "  Malicious           : %d\n", s.Malicious)
	fmt.Fprintf(w, "  Read errors         : %d\n", s.Errors)
	fmt.Fprintf(w, "  Duration            : %s\n", dur)
}

// WriteJSON serializes the complete summary to a file or stream.
func (s *Summary) WriteJSON(w io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}
