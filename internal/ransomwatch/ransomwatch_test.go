package ransomwatch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// testPoll is short so tests run quickly.
	testPoll = 20 * time.Millisecond
	// waitTimeout is deliberately generous; it should only be reached if something is broken.
	waitTimeout = 5 * time.Second
)

// ── helpers ─────────────────────────────────────────────────────────────────

// collector continuously consumes the event channel (Watch's emit() is
// non-blocking and would drop events if no one was reading) and accumulates
// everything in a mutex-protected slice.
type collector struct {
	mu     sync.Mutex
	events []Event
	notify chan struct{} // wakes waiters; a buffer of 1 prevents missed notifications
	done   chan struct{} // closed when the event channel closes
}

func collect(ch <-chan Event) *collector {
	c := &collector{notify: make(chan struct{}, 1), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		for ev := range ch {
			c.mu.Lock()
			c.events = append(c.events, ev)
			c.mu.Unlock()
			select {
			case c.notify <- struct{}{}:
			default:
			}
		}
	}()
	return c
}

func (c *collector) snapshot() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Event(nil), c.events...)
}

func (c *collector) find(pred func(Event) bool) (Event, bool) {
	for _, ev := range c.snapshot() {
		if pred(ev) {
			return ev, true
		}
	}
	return Event{}, false
}

// await waits up to d for an event that satisfies pred (without blind sleeps).
func (c *collector) await(pred func(Event) bool, d time.Duration) (Event, bool) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		if ev, ok := c.find(pred); ok {
			return ev, true
		}
		select {
		case <-c.notify:
		case <-timer.C:
			return c.find(pred) // One last check before giving up.
		}
	}
}

// waitFor fails if the expected event does not appear within waitTimeout.
// It checks for PRESENCE, never the event's position/order.
func (c *collector) waitFor(t *testing.T, desc string, pred func(Event) bool) Event {
	t.Helper()
	ev, ok := c.await(pred, waitTimeout)
	if !ok {
		t.Fatalf("timed out waiting for %s; events seen: %+v", desc, c.snapshot())
	}
	return ev
}

// assertNone observes for d and fails if any event satisfies pred.
func (c *collector) assertNone(t *testing.T, desc string, pred func(Event) bool, d time.Duration) {
	t.Helper()
	if ev, ok := c.await(pred, d); ok {
		t.Fatalf("did not expect %s, but got: %+v", desc, ev)
	}
}

func isKind(k EventKind) func(Event) bool {
	return func(e Event) bool { return e.Kind == k }
}

func isAny(Event) bool { return true }

func testConfig(dirs []string, threshold int) Config {
	return Config{WatchDirs: dirs, PollInterval: testPoll, MassThreshold: threshold}
}

// startWatch starts the monitor and ensures during cleanup that the goroutine
// has finished before t.TempDir() is removed (important on Windows, where an
// in-use directory cannot be deleted).
func startWatch(t *testing.T, cfg Config, hps []Honeypot) *collector {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c := collect(Watch(ctx, cfg, hps))
	t.Cleanup(func() {
		cancel()
		select {
		case <-c.done:
		case <-time.After(waitTimeout):
			t.Error("Watch did not stop after context cancellation")
		}
	})
	return c
}

func deploy(t *testing.T, dir string) []Honeypot {
	t.Helper()
	hps, err := DeployHoneypots([]string{dir})
	if err != nil {
		t.Fatalf("DeployHoneypots: %v", err)
	}
	return hps
}

func createBatch(t *testing.T, dir, prefix string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		p := filepath.Join(dir, fmt.Sprintf("%s_%02d.txt", prefix, i))
		if err := os.WriteFile(p, []byte("dados"), 0o600); err != nil {
			t.Fatalf("failed to create %s: %v", p, err)
		}
	}
}

// ── DeployHoneypots ─────────────────────────────────────────────────────────

func TestDeployHoneypots_CreatesDecoys(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)

	if len(hps) != len(honeypotNames) {
		t.Fatalf("len(hps) = %d, want %d", len(hps), len(honeypotNames))
	}
	want := map[string]bool{}
	for _, n := range honeypotNames {
		want[filepath.Join(dir, n)] = true
	}
	for _, hp := range hps {
		if !want[hp.Path] {
			t.Errorf("unexpected honeypot: %s", hp.Path)
		}
		fi, err := os.Stat(hp.Path)
		if err != nil {
			t.Errorf("honeypot does not exist on disk: %v", err)
			continue
		}
		if fi.Size() == 0 || hp.Size != fi.Size() {
			t.Errorf("%s: Size = %d, on disk %d (should be > 0 and equal)", hp.Path, hp.Size, fi.Size())
		}
		if !hp.ModTime.Equal(fi.ModTime()) {
			t.Errorf("%s: ModTime = %v, em disco %v", hp.Path, hp.ModTime, fi.ModTime())
		}
	}
}

func TestDeployHoneypots_DoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	first := deploy(t, dir)

	// Different content and a known old mtime: if deployment overwrites the file,
	// we lose one of the two.
	custom := []byte("content that was already there")
	if err := os.WriteFile(first[0].Path, custom, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, hp := range first {
		if err := os.Chtimes(hp.Path, old, old); err != nil {
			t.Fatal(err)
		}
	}

	second := deploy(t, dir)
	if len(second) != len(honeypotNames) {
		t.Fatalf("second deployment returned %d honeypots, want %d", len(second), len(honeypotNames))
	}
	for _, hp := range second {
		if !hp.ModTime.Equal(old) {
			t.Errorf("%s: ModTime = %v, want %v (file was overwritten)", hp.Path, hp.ModTime, old)
		}
	}
	got, err := os.ReadFile(first[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(custom) {
		t.Errorf("content was overwritten: %q", got)
	}
}

func TestDeployHoneypots_AllInvalidDirsErrors(t *testing.T) {
	base := t.TempDir()
	notADir := filepath.Join(base, "ordinary-file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := map[string][]string{
		"nonexistent directories": {filepath.Join(base, "does", "not", "exist"), filepath.Join(base, "also-does-not-exist")},
		"path is a file":          {notADir},
		"empty list":              {},
		"nil list":                nil,
	}
	for name, dirs := range cases {
		t.Run(name, func(t *testing.T) {
			hps, err := DeployHoneypots(dirs)
			if err == nil {
				t.Error("expected an error, got nil")
			}
			if len(hps) != 0 {
				t.Errorf("expected no honeypots, got %d", len(hps))
			}
		})
	}
}

func TestDeployHoneypots_PartialInvalidDirsOK(t *testing.T) {
	base := t.TempDir()
	valid := filepath.Join(base, "valid")
	if err := os.Mkdir(valid, 0o700); err != nil {
		t.Fatal(err)
	}
	hps, err := DeployHoneypots([]string{filepath.Join(base, "does-not-exist"), valid})
	if err != nil {
		t.Fatalf("one valid directory is sufficient, but got an error: %v", err)
	}
	if len(hps) != len(honeypotNames) {
		t.Errorf("len(hps) = %d, want %d", len(hps), len(honeypotNames))
	}
}

// ── Watch: honeypots ────────────────────────────────────────────────────────

func TestWatch_HoneypotModificationTriggers(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	c := startWatch(t, testConfig([]string{dir}, 1000), hps)

	target := hps[0].Path
	if err := os.WriteFile(target, []byte("ENCRYPTED CONTENT, much larger than the original, xxxxxxxxxxxxxxxx"), 0o600); err != nil {
		t.Fatal(err)
	}

	ev := c.waitFor(t, "HoneypotTriggered after modification", func(e Event) bool {
		return e.Kind == HoneypotTriggered && e.Path == target
	})
	if !strings.Contains(ev.Message, "MODIFIED") {
		t.Errorf("Message = %q, expected it to indicate a modification", ev.Message)
	}
}

// Covers the "ModTime changed" branch in isolation (same content, same size).
func TestWatch_HoneypotMtimeChangeTriggers(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	c := startWatch(t, testConfig([]string{dir}, 1000), hps)

	target := hps[1].Path
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(target, future, future); err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, "HoneypotTriggered for mtime change", func(e Event) bool {
		return e.Kind == HoneypotTriggered && e.Path == target
	})
}

// Covers the "Size changed" branch (restore the original mtime to isolate size).
func TestWatch_HoneypotSizeChangeTriggers(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	c := startWatch(t, testConfig([]string{dir}, 1000), hps)

	target := hps[2].Path
	if err := os.WriteFile(target, []byte("content much larger than the original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(target, hps[2].ModTime, hps[2].ModTime); err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, "HoneypotTriggered for size change", func(e Event) bool {
		return e.Kind == HoneypotTriggered && e.Path == target
	})
}

func TestWatch_HoneypotDeletionTriggers(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	c := startWatch(t, testConfig([]string{dir}, 1000), hps)

	target := hps[0].Path
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}

	ev := c.waitFor(t, "HoneypotTriggered after deletion", func(e Event) bool {
		return e.Kind == HoneypotTriggered && e.Path == target
	})
	if !strings.Contains(ev.Message, "DELETED") {
		t.Errorf("Message = %q, expected it to indicate a deletion", ev.Message)
	}
}

func TestWatch_UntouchedHoneypotsStayQuiet(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	c := startWatch(t, testConfig([]string{dir}, 3), hps)

	// ~10 polling cycles without touching anything: no alerts should occur.
	c.assertNone(t, "any event (nothing changed)", isAny, 10*testPoll)
}

// ── Watch: mass modification ────────────────────────────────────────────────

func TestWatch_MassModificationTriggers(t *testing.T) {
	dir := t.TempDir()
	c := startWatch(t, testConfig([]string{dir}, 3), nil)

	// Watch seeds the baseline in its own goroutine: files created right after
	// the call may end up IN the baseline and never count as modifications.
	// To avoid depending on this race (or on sleeps), each attempt creates a NEW
	// batch of 40 files; one cycle only needs to see >= 3 of them.
	deadline := time.Now().Add(waitTimeout)
	for attempt := 0; time.Now().Before(deadline); attempt++ {
		createBatch(t, dir, fmt.Sprintf("batch%d", attempt), 40)
		if _, ok := c.await(isKind(MassModification), 10*testPoll); ok {
			return
		}
	}
	t.Fatalf("MassModification was not emitted; events seen: %+v", c.snapshot())
}

// Threshold boundary: exactly MassThreshold files in a cycle DOES trigger
// (">=" criterion). Use a longer poll interval so a small batch fits in one
// cycle and space attempts (2.5 cycles) so separate batches do not add up.
func TestWatch_MassModificationAtExactThreshold(t *testing.T) {
	const (
		poll      = 100 * time.Millisecond
		threshold = 5
	)
	dir := t.TempDir()
	cfg := Config{WatchDirs: []string{dir}, PollInterval: poll, MassThreshold: threshold}
	c := startWatch(t, cfg, nil)

	deadline := time.Now().Add(waitTimeout)
	for attempt := 0; time.Now().Before(deadline); attempt++ {
		createBatch(t, dir, fmt.Sprintf("exact%d", attempt), threshold)
		if _, ok := c.await(isKind(MassModification), poll*5/2); ok {
			return
		}
	}
	t.Fatalf("exactly %d files in one cycle should trigger MassModification; events: %+v",
		threshold, c.snapshot())
}

func TestWatch_BelowThresholdNoMassEvent(t *testing.T) {
	dir := t.TempDir()
	c := startWatch(t, testConfig([]string{dir}, 10), nil)

	createBatch(t, dir, "few", 3) // 3 < 10, even if they all appear in the same cycle.
	c.assertNone(t, "MassModification below threshold", isKind(MassModification), 10*testPoll)
}

func TestWatch_PreExistingFilesAreBaseline(t *testing.T) {
	dir := t.TempDir()
	createBatch(t, dir, "old", 10) // Created BEFORE Watch: do not count.
	c := startWatch(t, testConfig([]string{dir}, 3), nil)

	c.assertNone(t, "MassModification for pre-existing files", isKind(MassModification), 10*testPoll)
}

// ── Watch: suspicious extensions ────────────────────────────────────────────

func TestWatch_SuspiciousExtensionTriggers(t *testing.T) {
	dir := t.TempDir()
	c := startWatch(t, testConfig([]string{dir}, 1000), nil)

	bad := filepath.Join(dir, "report.docx.locked")
	if err := os.WriteFile(bad, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	ev := c.waitFor(t, "SuspiciousExtension", func(e Event) bool {
		return e.Kind == SuspiciousExtension && e.Path == bad
	})
	if !strings.Contains(ev.Message, ".locked") {
		t.Errorf("Message = %q, expected it to mention the .locked extension", ev.Message)
	}
}

func TestWatch_NormalExtensionsAreNotSuspicious(t *testing.T) {
	dir := t.TempDir()
	c := startWatch(t, testConfig([]string{dir}, 1000), nil)

	for _, name := range []string{"note.txt", "photo.jpg", "spreadsheet.xlsx", "no-extension"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.assertNone(t, "SuspiciousExtension for ordinary files", isKind(SuspiciousExtension), 10*testPoll)
}

// ── Watch: lifecycle ────────────────────────────────────────────────────────

func TestWatch_ContextCancellationClosesChannel(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	events := Watch(ctx, testConfig([]string{dir}, 1000), nil)
	cancel()

	// The channel closes only when the Watch goroutine returns (deferred close),
	// so "channel closed" proves that it has stopped.
	timeout := time.After(waitTimeout)
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("event channel was not closed after context cancellation")
		}
	}
}

// ── DefaultConfig and EventKind ─────────────────────────────────────────────

func TestDefaultConfig(t *testing.T) {
	dirs := []string{"a", "b"}
	cfg := DefaultConfig(dirs)
	if len(cfg.WatchDirs) != 2 || cfg.WatchDirs[0] != "a" || cfg.WatchDirs[1] != "b" {
		t.Errorf("WatchDirs = %v, want %v", cfg.WatchDirs, dirs)
	}
	if cfg.PollInterval != 2*time.Second {
		t.Errorf("PollInterval = %v, want 2s", cfg.PollInterval)
	}
	if cfg.MassThreshold != 25 {
		t.Errorf("MassThreshold = %d, want 25", cfg.MassThreshold)
	}
}

func TestEventKind_String(t *testing.T) {
	cases := []struct {
		kind EventKind
		want string
	}{
		{HoneypotTriggered, "HONEYPOT"},
		{MassModification, "MASS_MODIFICATION"},
		{SuspiciousExtension, "SUSPICIOUS_EXTENSION"},
		{EventKind(99), "UNKNOWN"},
	}
	for _, tc := range cases {
		if got := tc.kind.String(); got != tc.want {
			t.Errorf("EventKind(%d).String() = %q, want %q", int(tc.kind), got, tc.want)
		}
	}
}
