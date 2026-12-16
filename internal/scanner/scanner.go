// Package scanner concurrently hashes files from the walker
// and classifies them using reputation providers.
package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"

	"github.com/NicholasRMello/azuscan/internal/walker"
)

// Result represents a file that has been hashed and optionally classified.
type Result struct {
	Path    string
	Size    int64
	SHA256  string
	Verdict Verdict
	Detail  string // e.g. "45/72 engines" or "read error"
	Err     error
}

// Verdict is the final classification of a file.
type Verdict int

const (
	VerdictUnknown    Verdict = iota // not checked / no data
	VerdictClean                     // clean reputation
	VerdictSuspicious                // a few engines flagged it
	VerdictMalicious                 // above the threshold
	VerdictError                     // processing failed
)

func (v Verdict) String() string {
	switch v {
	case VerdictClean:
		return "CLEAN"
	case VerdictSuspicious:
		return "SUSPICIOUS"
	case VerdictMalicious:
		return "MALICIOUS"
	case VerdictError:
		return "ERROR"
	default:
		return "UNKNOWN"
	}
}

// hashFile calculates a file's SHA-256 hash by streaming its contents
// (it does not load the entire file into memory).
func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashStage consumes FileInfo values from in, calculates their hashes using
// `workers` goroutines in parallel, and emits Results on out.
func HashStage(ctx context.Context, in <-chan walker.FileInfo, workers int) <-chan Result {
	out := make(chan Result, 256)
	var wg sync.WaitGroup

	worker := func() {
		defer wg.Done()
		for fi := range in {
			select {
			case <-ctx.Done():
				return
			default:
			}

			sum, err := hashFile(fi.Path)
			r := Result{Path: fi.Path, Size: fi.Size}
			if err != nil {
				r.Verdict = VerdictError
				r.Err = err
				r.Detail = "read error"
			} else {
				r.SHA256 = sum
			}

			select {
			case out <- r:
			case <-ctx.Done():
				return
			}
		}
	}

	if workers < 1 {
		workers = 1
	}
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go worker()
	}

	go func() {
		wg.Wait()
		close(out)
	}()

	return out
}
