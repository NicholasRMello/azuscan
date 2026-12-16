package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NicholasRMello/azuscan/internal/walker"
)

// feed creates files with the given contents in t.TempDir() and returns a closed
// channel containing the corresponding FileInfo values, ready to feed HashStage.
func feed(t *testing.T, contents map[string]string) <-chan walker.FileInfo {
	t.Helper()
	dir := t.TempDir()
	ch := make(chan walker.FileInfo, len(contents))
	for name, content := range contents {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("WriteFile %s: %v", path, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat %s: %v", path, err)
		}
		ch <- walker.FileInfo{Path: path, Size: info.Size()}
	}
	close(ch)
	return ch
}

// drainResults drains the output channel and returns all Results.
func drainResults(out <-chan Result) []Result {
	var results []Result
	for r := range out {
		results = append(results, r)
	}
	return results
}

func TestHashStage_KnownVectors(t *testing.T) {
	vectors := map[string]struct {
		content string
		hash    string
	}{
		"empty.txt": {
			"",
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		"abc.txt": {
			"abc",
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		},
	}

	contents := make(map[string]string, len(vectors))
	for name, v := range vectors {
		contents[name] = v.content
	}

	in := feed(t, contents)
	out := HashStage(context.Background(), in, 1)
	results := drainResults(out)

	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}

	byName := make(map[string]Result, len(results))
	for _, r := range results {
		byName[filepath.Base(r.Path)] = r
	}

	for name, v := range vectors {
		r, ok := byName[name]
		if !ok {
			t.Errorf("missing result for %s", name)
			continue
		}
		if r.Verdict != VerdictUnknown {
			t.Errorf("%s: verdict=%v, want VerdictUnknown", name, r.Verdict)
		}
		if r.SHA256 != v.hash {
			t.Errorf("%s: hash=%s, want %s", name, r.SHA256, v.hash)
		}
		if r.Err != nil {
			t.Errorf("%s: Err=%v, want nil", name, r.Err)
		}
	}
}

func TestHashStage_ProcessesAllInputs(t *testing.T) {
	const n = 20
	contents := make(map[string]string, n)
	for i := 0; i < n; i++ {
		contents[fmt.Sprintf("file%03d.txt", i)] = fmt.Sprintf("content-%d", i)
	}

	in := feed(t, contents)
	out := HashStage(context.Background(), in, 2)
	results := drainResults(out)

	if len(results) != n {
		t.Errorf("got %d results, want %d", len(results), n)
	}
	// If we reached this point without hanging, the channel closed correctly.
}

func TestHashStage_ConcurrentNoLossNoDup(t *testing.T) {
	const n = 1000
	contents := make(map[string]string, n)
	for i := 0; i < n; i++ {
		contents[fmt.Sprintf("file%04d.txt", i)] = fmt.Sprintf("x%d", i)
	}

	in := feed(t, contents)
	out := HashStage(context.Background(), in, 8)
	results := drainResults(out)

	if len(results) != n {
		t.Fatalf("got %d results, want %d", len(results), n)
	}

	seen := make(map[string]int, len(results))
	for _, r := range results {
		seen[r.Path]++
	}
	for path, count := range seen {
		if count > 1 {
			t.Errorf("path %s seen %d times (duplicate)", path, count)
		}
	}
	if len(seen) != n {
		t.Errorf("got %d unique paths, want %d", len(seen), n)
	}
}

func TestHashStage_ZeroWorkersTreatedAsOne(t *testing.T) {
	in := feed(t, map[string]string{"f.txt": "hello"})
	out := HashStage(context.Background(), in, 0)
	results := drainResults(out)

	if len(results) != 1 {
		t.Fatalf("workers=0: got %d results, want 1", len(results))
	}
	if results[0].Err != nil {
		t.Errorf("workers=0: Err=%v, want nil", results[0].Err)
	}

	// Negative values must also be treated as 1.
	in2 := feed(t, map[string]string{"g.txt": "world"})
	out2 := HashStage(context.Background(), in2, -5)
	results2 := drainResults(out2)
	if len(results2) != 1 {
		t.Fatalf("workers=-5: got %d results, want 1", len(results2))
	}
}

func TestHashStage_UnreadableFileYieldsError(t *testing.T) {
	ch := make(chan walker.FileInfo, 1)
	ch <- walker.FileInfo{Path: filepath.Join(t.TempDir(), "does_not_exist.txt"), Size: 0}
	close(ch)

	out := HashStage(context.Background(), ch, 1)
	results := drainResults(out)

	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	r := results[0]
	if r.Verdict != VerdictError {
		t.Errorf("verdict=%v, want VerdictError", r.Verdict)
	}
	if r.Err == nil {
		t.Error("Err is nil, want non-nil")
	}
	if r.SHA256 != "" {
		t.Errorf("SHA256=%q, want empty for an error result", r.SHA256)
	}
	if r.Detail != "read error" {
		t.Errorf("Detail=%q, want %q", r.Detail, "read error")
	}
}

func TestHashStage_ContextCancellation(t *testing.T) {
	// Pre-cancellation: context is already canceled before starting.
	// Exercises `case <-ctx.Done()` at the beginning of the worker loop.
	t.Run("precancel", func(t *testing.T) {
		contents := make(map[string]string, 50)
		for i := 0; i < 50; i++ {
			contents[fmt.Sprintf("f%02d.txt", i)] = "x"
		}
		in := feed(t, contents)

		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel before starting.

		out := HashStage(ctx, in, 2)

		done := make(chan struct{})
		go func() {
			for range out {
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("out channel did not close within 5s with a pre-canceled context")
		}
	})

	// Cancellation during processing: more files than the output buffer (256)
	// to ensure the worker blocks while sending, exercising case <-ctx.Done().
	t.Run("mid-processing", func(t *testing.T) {
		contents := make(map[string]string, 300)
		for i := 0; i < 300; i++ {
			contents[fmt.Sprintf("file%03d.txt", i)] = "x"
		}
		in := feed(t, contents)

		ctx, cancel := context.WithCancel(context.Background())
		out := HashStage(ctx, in, 4)

		select {
		case _, ok := <-out:
			if !ok {
				t.Fatal("out closed before receiving any results")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no results received within 5s")
		}

		cancel()

		done := make(chan struct{})
		go func() {
			for range out {
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("out channel did not close within 5s after cancellation")
		}
	})
}

func TestVerdict_String(t *testing.T) {
	cases := []struct {
		v    Verdict
		want string
	}{
		{VerdictUnknown, "UNKNOWN"},
		{VerdictClean, "CLEAN"},
		{VerdictSuspicious, "SUSPICIOUS"},
		{VerdictMalicious, "MALICIOUS"},
		{VerdictError, "ERROR"},
		{Verdict(99), "UNKNOWN"},
	}
	for _, tc := range cases {
		got := tc.v.String()
		if got != tc.want {
			t.Errorf("Verdict(%d).String()=%q, want %q", int(tc.v), got, tc.want)
		}
	}
}
