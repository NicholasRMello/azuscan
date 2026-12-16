package ransomwatch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Sprint 05 — ransomwatch hardening.
// Each test below reproduces an issue found in Sprint 04.

// replaceFile atomically replaces file contents (temporary file + rename),
// avoiding the intermediate "truncated" state of a direct WriteFile.
func replaceFile(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func countWhere(c *collector, pred func(Event) bool) int {
	n := 0
	for _, e := range c.snapshot() {
		if pred(e) {
			n++
		}
	}
	return n
}

// ── Finding 1: baseline race ────────────────────────────────────────────────

// Files created immediately after Watch() returns must count as modifications.
// Use several independent trials, with NO retry within each one: if the baseline
// is seeded asynchronously, some trials will miss the event.
func TestWatch_FilesCreatedRightAfterWatchAreDetected(t *testing.T) {
	for trial := 0; trial < 40; trial++ {
		dir := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		c := collect(Watch(ctx, testConfig([]string{dir}, 3), nil))

		createBatch(t, dir, "immediately-after", 10) // Immediately, without waiting.

		_, ok := c.await(isKind(MassModification), 20*testPoll)
		cancel()
		<-c.done
		if !ok {
			t.Fatalf("trial %d: 10 files created immediately after Watch() were not detected "+
				"(baseline seeded too late)", trial)
		}
	}
}

// ── Findings 2 and 3: invalid configuration ─────────────────────────────────

func TestWatch_NonPositivePollIntervalDoesNotPanic(t *testing.T) {
	for _, poll := range []time.Duration{0, -time.Second} {
		t.Run(poll.String(), func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			cfg := Config{WatchDirs: []string{dir}, PollInterval: poll, MassThreshold: 5}
			c := collect(Watch(ctx, cfg, nil))

			// Let the goroutine run briefly; if it is going to panic, it will do so here.
			time.Sleep(100 * time.Millisecond)
			cancel()
			select {
			case <-c.done:
			case <-time.After(waitTimeout):
				t.Fatal("Watch did not stop after context cancellation")
			}
		})
	}
}

func TestWatch_NonPositiveThresholdDoesNotFlood(t *testing.T) {
	for _, thr := range []int{0, -5} {
		t.Run(fmt.Sprintf("threshold=%d", thr), func(t *testing.T) {
			dir := t.TempDir()
			c := startWatch(t, testConfig([]string{dir}, thr), nil)
			// Idle directory: there must be NO mass-modification alerts.
			c.assertNone(t, "MassModification without any changes", isKind(MassModification), 10*testPoll)
		})
	}
}

// ── Finding 4: repeated alerts ──────────────────────────────────────────────

func TestWatch_HoneypotAlertFiresOncePerChange(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	c := startWatch(t, testConfig([]string{dir}, 1000), hps)
	target := hps[0].Path
	forTarget := func(e Event) bool { return e.Kind == HoneypotTriggered && e.Path == target }

	// First change: exactly one alert, even after waiting through several cycles.
	replaceFile(t, target, "first change, content quite different from the original")
	c.waitFor(t, "alert for the first change", forTarget)
	c.assertNone(t, "second alert for the SAME change", func(e Event) bool {
		return forTarget(e) && countWhere(c, forTarget) > 1
	}, 10*testPoll)

	// Second (new) change: it must alert again.
	replaceFile(t, target, "second change, even more content to change the size again")
	deadline := time.Now().Add(waitTimeout)
	for countWhere(c, forTarget) < 2 && time.Now().Before(deadline) {
		c.await(func(Event) bool { return countWhere(c, forTarget) >= 2 }, 5*testPoll)
	}
	if got := countWhere(c, forTarget); got != 2 {
		t.Fatalf("alerts after two changes = %d, want 2", got)
	}
}

func TestWatch_HoneypotDeletionAlertsOnce(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	c := startWatch(t, testConfig([]string{dir}, 1000), hps)

	if err := os.Remove(hps[0].Path); err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, "deletion alert", isKind(HoneypotTriggered))
	c.await(func(Event) bool { return false }, 10*testPoll) // observa ~10 ciclos
	if got := countWhere(c, isKind(HoneypotTriggered)); got != 1 {
		t.Errorf("alerts for ONE deleted honeypot = %d, want 1", got)
	}
}

func TestWatch_SuspiciousExtensionAlertsOncePerFile(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "old.locked") // Already existed BEFORE the monitor.
	if err := os.WriteFile(oldPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := startWatch(t, testConfig([]string{dir}, 1000), nil)

	c.waitFor(t, "alert for pre-existing .locked file", isKind(SuspiciousExtension))
	newPath := filepath.Join(dir, "new.locked")
	if err := os.WriteFile(newPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, "alert for new .locked file", func(e Event) bool {
		return e.Kind == SuspiciousExtension && e.Path == newPath
	})
	c.await(func(Event) bool { return false }, 10*testPoll)

	for _, p := range []string{oldPath, newPath} {
		p := p
		if got := countWhere(c, func(e Event) bool { return e.Kind == SuspiciousExtension && e.Path == p }); got != 1 {
			t.Errorf("alerts for %s = %d, want 1", filepath.Base(p), got)
		}
	}
}

// ── Finding 5: uppercase extension ──────────────────────────────────────────

func TestWatch_SuspiciousExtensionIsCaseInsensitive(t *testing.T) {
	for _, name := range []string{"a.LOCKED", "b.Wcry", "c.Encrypted"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			c := startWatch(t, testConfig([]string{dir}, 1000), nil)
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, ok := c.await(func(e Event) bool {
				return e.Kind == SuspiciousExtension && e.Path == p
			}, 2*time.Second); !ok {
				t.Fatalf("extension %q was not detected", name)
			}
		})
	}
}

// ── Internal tests (depend on private signatures) ───────────────────────────

// If the channel is full, the alert is dropped but must NOT be marked as
// "already reported": it needs to be retried on the next cycle.
func TestCheckHoneypots_DroppedAlertIsRetried(t *testing.T) {
	dir := t.TempDir()
	hps := deploy(t, dir)
	states := newHoneypotStates(hps[:1])
	if err := os.Remove(hps[0].Path); err != nil {
		t.Fatal(err)
	}

	events := make(chan Event, 1)
	events <- Event{Kind: MassModification} // Fill the buffer so the next emit is dropped.

	checkHoneypots(states, events) // Dropped alert.
	<-events                       // Consumer "wakes up" and drains the channel.

	checkHoneypots(states, events) // Must retry.
	select {
	case ev := <-events:
		if ev.Kind != HoneypotTriggered || ev.Path != hps[0].Path {
			t.Errorf("unexpected retried event: %+v", ev)
		}
	default:
		t.Fatal("dropped alert was never retried")
	}
}

func TestSeedBaseline_StopsOnCanceledContext(t *testing.T) {
	dir := t.TempDir()
	createBatch(t, dir, "f", 20)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	baseline := map[string]time.Time{}
	seedBaseline(ctx, []string{dir}, baseline)
	if len(baseline) != 0 {
		t.Errorf("baseline with an already-canceled context should be empty, got %d entries", len(baseline))
	}
}
