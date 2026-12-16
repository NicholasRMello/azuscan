package walker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// buildTree creates a file tree under t.TempDir() from a map
// of relative paths to contents. Intermediate directories are created implicitly.
func buildTree(t *testing.T, spec map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range spec {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatalf("MkdirAll %s: %v", filepath.Dir(full), err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatalf("WriteFile %s: %v", full, err)
		}
	}
	return root
}

// collectAll drains out and errs, returning all emitted FileInfos.
// It drains errs in a separate goroutine to avoid blocking the sender.
func collectAll(t *testing.T, out <-chan FileInfo, errs <-chan error) []FileInfo {
	t.Helper()
	errcDone := make(chan struct{})
	go func() {
		for range errs {
		}
		close(errcDone)
	}()
	var results []FileInfo
	for fi := range out {
		results = append(results, fi)
	}
	<-errcDone
	return results
}

// collectWithErrors drains out and errs, returning FileInfos and errors.
func collectWithErrors(out <-chan FileInfo, errs <-chan error) ([]FileInfo, []error) {
	errsDone := make(chan struct{})
	var collectedErrs []error
	go func() {
		for e := range errs {
			collectedErrs = append(collectedErrs, e)
		}
		close(errsDone)
	}()
	var files []FileInfo
	for fi := range out {
		files = append(files, fi)
	}
	<-errsDone
	return files, collectedErrs
}

func TestWalk_EmitsAllRegularFiles(t *testing.T) {
	root := buildTree(t, map[string]string{
		"a.txt":         "hello",
		"sub/b.txt":     "world",
		"sub/deep/c.go": "package main",
	})

	out, errs := Walk(context.Background(), root, Options{})
	got := collectAll(t, out, errs)

	if len(got) != 3 {
		t.Fatalf("got %d files, want 3", len(got))
	}

	byPath := make(map[string]int64, len(got))
	for _, fi := range got {
		byPath[fi.Path] = fi.Size
	}

	want := map[string]int64{
		filepath.Join(root, "a.txt"):               5,
		filepath.Join(root, "sub", "b.txt"):        5,
		filepath.Join(root, "sub", "deep", "c.go"): 12,
	}
	for wPath, wSize := range want {
		sz, ok := byPath[wPath]
		if !ok {
			t.Errorf("missing file: %s", wPath)
			continue
		}
		if sz != wSize {
			t.Errorf("%s: size=%d, want=%d", wPath, sz, wSize)
		}
	}
}

func TestWalk_SkipsConfiguredDirs(t *testing.T) {
	root := buildTree(t, map[string]string{
		"good.txt":        "keep",
		"skipme/bad.txt":  "drop",
		"skipme/also.txt": "drop2",
		"keepme/ok.txt":   "keep2",
	})

	opts := Options{SkipDirs: []string{"skipme"}}
	out, errs := Walk(context.Background(), root, opts)
	got := collectAll(t, out, errs)

	for _, fi := range got {
		if strings.Contains(filepath.ToSlash(fi.Path), "/skipme/") {
			t.Errorf("file in skipped directory appeared: %s", fi.Path)
		}
	}
	if len(got) != 2 {
		t.Errorf("got %d files, want 2 (good.txt and keepme/ok.txt)", len(got))
	}
}

func TestWalk_RespectsMaxSize(t *testing.T) {
	small := "hi"                                         // 2 bytes
	large := "hello world this is larger than five bytes" // 40+ bytes

	root := buildTree(t, map[string]string{
		"small.txt": small,
		"large.txt": large,
	})

	// MaxSize filters larger files.
	opts := Options{MaxSize: 5}
	out, errs := Walk(context.Background(), root, opts)
	got := collectAll(t, out, errs)

	if len(got) != 1 {
		t.Errorf("MaxSize=5: got %d files, want 1 (only small.txt)", len(got))
	}
	if len(got) == 1 && !strings.HasSuffix(got[0].Path, "small.txt") {
		t.Errorf("MaxSize=5: wrong file: %s", got[0].Path)
	}

	// MaxSize == 0 does not filter by size.
	opts.MaxSize = 0
	out2, errs2 := Walk(context.Background(), root, opts)
	got2 := collectAll(t, out2, errs2)
	if len(got2) != 2 {
		t.Errorf("MaxSize=0: got %d files, want 2", len(got2))
	}
}

func TestWalk_IgnoresNonRegularFiles(t *testing.T) {
	root := buildTree(t, map[string]string{
		"file.txt":     "regular",
		"sub/file2.go": "also regular",
	})

	out, errs := Walk(context.Background(), root, Options{})
	got := collectAll(t, out, errs)

	for _, fi := range got {
		info, err := os.Stat(fi.Path)
		if err != nil {
			t.Errorf("Stat %s: %v", fi.Path, err)
			continue
		}
		if !info.Mode().IsRegular() {
			t.Errorf("non-regular file emitted: %s (mode=%v)", fi.Path, info.Mode())
		}
	}
	if len(got) != 2 {
		t.Errorf("got %d files, want 2", len(got))
	}
}

func TestWalk_ContextCancellationClosesChannels(t *testing.T) {
	// Create more files than the channel buffer (256) so the walker blocks
	// while sending, exercising the case <-ctx.Done().
	spec := make(map[string]string, 300)
	for i := 0; i < 300; i++ {
		spec[fmt.Sprintf("file%03d.txt", i)] = "x"
	}
	root := buildTree(t, spec)

	ctx, cancel := context.WithCancel(context.Background())
	out, errs := Walk(ctx, root, Options{})

	// Wait for at least one file to confirm that the walk started.
	select {
	case _, ok := <-out:
		if !ok {
			t.Fatal("out closed before receiving any files")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no files received within 5s")
	}

	// Cancel during the scan.
	cancel()

	// Drain the remainder with a timeout and verify that the channels close.
	done := make(chan struct{})
	go func() {
		for range out {
		}
		for range errs {
		}
		close(done)
	}()

	select {
	case <-done:
		// Channels closed as expected.
	case <-time.After(5 * time.Second):
		t.Error("channels did not close within 5s after context cancellation")
	}
}

func TestWalk_PermissionErrorDoesNotAbort(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod does not restrict directory listing on Windows")
	}
	if os.Getuid() == 0 {
		t.Skip("running as root: permissions are ignored by the OS")
	}

	root := buildTree(t, map[string]string{
		"before/a.txt": "a",
		"after/b.txt":  "b",
	})

	restrictedDir := filepath.Join(root, "before")
	if err := os.Chmod(restrictedDir, 0000); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { os.Chmod(restrictedDir, 0755) })

	out, errs := Walk(context.Background(), root, Options{})
	files, walkErrs := collectWithErrors(out, errs)

	// "after/b.txt" must be found even if there is an error in the "before" directory.
	found := false
	for _, fi := range files {
		if strings.HasSuffix(fi.Path, "b.txt") {
			found = true
		}
	}
	if !found {
		t.Error("scan aborted: b.txt not found despite a permission error in a separate directory")
	}
	if len(walkErrs) == 0 {
		t.Error("no error reported for the inaccessible directory")
	}
}

func TestWalk_ClosesBothChannelsOnCompletion(t *testing.T) {
	root := buildTree(t, map[string]string{
		"x.txt": "x",
	})

	out, errs := Walk(context.Background(), root, Options{})

	outClosed := make(chan struct{})
	errsClosed := make(chan struct{})

	go func() {
		for range out {
		}
		close(outClosed)
	}()
	go func() {
		for range errs {
		}
		close(errsClosed)
	}()

	select {
	case <-outClosed:
	case <-time.After(5 * time.Second):
		t.Error("out channel did not close within 5s")
	}
	select {
	case <-errsClosed:
	case <-time.After(5 * time.Second):
		t.Error("errs channel did not close within 5s")
	}
}

func TestWalk_NonExistentRoot(t *testing.T) {
	nonExistent := filepath.Join(t.TempDir(), "does_not_exist")
	out, errs := Walk(context.Background(), nonExistent, Options{})
	files, walkErrs := collectWithErrors(out, errs)

	if len(files) != 0 {
		t.Errorf("got %d files from non-existent root, want 0", len(files))
	}
	if len(walkErrs) == 0 {
		t.Error("no error reported for a nonexistent root")
	}
}

func TestIsAccessible(t *testing.T) {
	root := buildTree(t, map[string]string{"f.txt": "data"})

	if !IsAccessible(filepath.Join(root, "f.txt")) {
		t.Error("IsAccessible returned false for an existing file")
	}
	if IsAccessible(filepath.Join(root, "nonexistent.txt")) {
		t.Error("IsAccessible returned true for a nonexistent file")
	}
}

func TestDefaultSkipDirs_ContainsKnownNoise(t *testing.T) {
	dirs := DefaultSkipDirs()
	known := []string{"node_modules", ".git", "$Recycle.Bin"}

	set := make(map[string]struct{}, len(dirs))
	for _, d := range dirs {
		set[d] = struct{}{}
	}
	for _, name := range known {
		if _, ok := set[name]; !ok {
			t.Errorf("DefaultSkipDirs() does not contain %q", name)
		}
	}
}
