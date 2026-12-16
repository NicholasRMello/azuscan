// Package ransomwatch implements lightweight user-mode ransomware detection
// (without a kernel driver):
//
//  1. Honeypots: creates decoy files in watched folders. Ransomware that scans
//     and encrypts files in bulk is likely to touch them; a modified or deleted
//     honeypot is a strong signal.
//  2. Activity monitor: polling detects a spike in file modifications over a
//     short interval — a typical pattern of mass encryption.
//
// HONEST LIMITATION: without a kernel hook, this is DETECTION, not PREVENTION.
// By the time an alert fires, some files may already be affected.
// Its value is in stopping the damage early (stopping the process / alerting the user).
package ransomwatch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Event is an alert emitted by the monitor.
type Event struct {
	Time    time.Time
	Kind    EventKind
	Message string
	Path    string // related file or directory, if applicable
}

type EventKind int

const (
	HoneypotTriggered EventKind = iota
	MassModification
	SuspiciousExtension
)

func (k EventKind) String() string {
	switch k {
	case HoneypotTriggered:
		return "HONEYPOT"
	case MassModification:
		return "MASS_MODIFICATION"
	case SuspiciousExtension:
		return "SUSPICIOUS_EXTENSION"
	default:
		return "UNKNOWN"
	}
}

// honeypotNames: names likely to appear early in an alphabetical scan
// (ransomware often processes files in order). A space or "0" prefix helps.
var honeypotNames = []string{
	"0_AAA_do_not_delete.docx",
	"0_important_backup.xlsx",
	"~$financial.docx",
}

// Honeypot stores the state of a decoy file.
type Honeypot struct {
	Path    string
	ModTime time.Time
	Size    int64
}

// DeployHoneypots creates decoy files in the given directories.
// It returns the honeypots to be monitored afterward.
func DeployHoneypots(dirs []string) ([]Honeypot, error) {
	var hps []Honeypot
	content := []byte("This file is an azuscan security sensor. Do not modify or delete.\n")

	for _, dir := range dirs {
		for _, name := range honeypotNames {
			p := filepath.Join(dir, name)
			// Do not overwrite existing files (preserves ModTime between runs).
			if _, err := os.Stat(p); err == nil {
				if hp, ok := snapshot(p); ok {
					hps = append(hps, hp)
				}
				continue
			}
			if err := os.WriteFile(p, content, 0o600); err != nil {
				// Directory is not writable; skip this honeypot.
				continue
			}
			if hp, ok := snapshot(p); ok {
				hps = append(hps, hp)
			}
		}
	}
	if len(hps) == 0 {
		return nil, fmt.Errorf("no honeypots could be created in the provided directories")
	}
	return hps, nil
}

func snapshot(path string) (Honeypot, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return Honeypot{}, false
	}
	return Honeypot{Path: path, ModTime: fi.ModTime(), Size: fi.Size()}, true
}

// suspiciousExts: extensions frequently appended by ransomware families.
var suspiciousExts = map[string]struct{}{
	".encrypted": {}, ".locked": {}, ".crypt": {}, ".crypted": {},
	".enc": {}, ".locky": {}, ".wcry": {}, ".wncry": {}, ".cerber": {},
	".zepto": {}, ".odin": {}, ".aaa": {}, ".ezz": {}, ".exx": {},
}

const (
	defaultPollInterval  = 2 * time.Second
	defaultMassThreshold = 25
)

// Config configures the monitor.
type Config struct {
	WatchDirs    []string      // directories to watch
	PollInterval time.Duration // time between checks (e.g. 2s)
	// MassThreshold: number of files modified within one polling window
	// that triggers a mass-modification alert.
	MassThreshold int
}

// DefaultConfig returns reasonable defaults.
func DefaultConfig(dirs []string) Config {
	return Config{
		WatchDirs:     dirs,
		PollInterval:  defaultPollInterval,
		MassThreshold: defaultMassThreshold,
	}
}

// normalized replaces invalid values (<= 0) with defaults. Otherwise,
// PollInterval <= 0 crashes the program (time.NewTicker panics), and
// MassThreshold <= 0 triggers a mass alert every cycle, even if nothing changed.
func (c Config) normalized() Config {
	if c.PollInterval <= 0 {
		c.PollInterval = defaultPollInterval
	}
	if c.MassThreshold <= 0 {
		c.MassThreshold = defaultMassThreshold
	}
	return c
}

// honeypotState tracks a honeypot during monitoring.
// The snapshot is updated after each delivered alert, so each change generates
// ONE alert (and a new change generates another).
type honeypotState struct {
	Honeypot
	gone bool // whether the disappearance has already been reported
}

func newHoneypotStates(hps []Honeypot) []*honeypotState {
	states := make([]*honeypotState, len(hps))
	for i, hp := range hps {
		states[i] = &honeypotState{Honeypot: hp}
	}
	return states
}

// Watch runs the monitoring loop until the context is canceled.
// It emits Events on the returned channel and combines honeypot checks,
// suspicious-extension detection, and mass-modification counting.
//
// The initial state (baseline) is read BEFORE Watch returns: any file created
// or changed after the call counts as activity. In very large directories,
// however, the call takes as long as a full scan.
//
// Each honeypot change and each file with a suspicious extension is reported
// only once. Invalid cfg values (<= 0) are replaced with defaults.
func Watch(ctx context.Context, cfg Config, honeypots []Honeypot) <-chan Event {
	cfg = cfg.normalized()
	events := make(chan Event, 32)

	baseline := make(map[string]time.Time)
	seedBaseline(ctx, cfg.WatchDirs, baseline)
	hps := newHoneypotStates(honeypots)
	reported := make(map[string]struct{}) // suspicious extensions already reported

	go func() {
		defer close(events)
		ticker := time.NewTicker(cfg.PollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				checkHoneypots(hps, events)
				checkMassActivity(ctx, cfg, baseline, reported, events)
			}
		}
	}()

	return events
}

func checkHoneypots(hps []*honeypotState, events chan<- Event) {
	for _, hp := range hps {
		fi, err := os.Stat(hp.Path)
		if err != nil {
			// Mark as reported only if the alert was delivered;
			// if the channel was full, retry on the next cycle.
			if !hp.gone && emit(events, Event{
				Time: time.Now(), Kind: HoneypotTriggered, Path: hp.Path,
				Message: "honeypot was DELETED — strong sign of ransomware",
			}) {
				hp.gone = true
			}
			continue
		}
		hp.gone = false // It reappeared; compare it with the snapshot again.
		if !fi.ModTime().Equal(hp.ModTime) || fi.Size() != hp.Size {
			if emit(events, Event{
				Time: time.Now(), Kind: HoneypotTriggered, Path: hp.Path,
				Message: "honeypot was MODIFIED — strong sign of ransomware",
			}) {
				hp.ModTime, hp.Size = fi.ModTime(), fi.Size()
			}
		}
	}
}

func seedBaseline(ctx context.Context, dirs []string, baseline map[string]time.Time) {
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if ctx.Err() != nil {
				return filepath.SkipAll
			}
			if err != nil || d.IsDir() {
				return nil
			}
			if fi, e := d.Info(); e == nil {
				baseline[p] = fi.ModTime()
			}
			return nil
		})
	}
}

func checkMassActivity(ctx context.Context, cfg Config, baseline map[string]time.Time,
	reported map[string]struct{}, events chan<- Event) {
	modified := 0
	for _, dir := range cfg.WatchDirs {
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if ctx.Err() != nil {
				return filepath.SkipAll
			}
			if err != nil || d.IsDir() {
				return nil
			}
			// Suspicious extension (case-insensitive) — one alert per file.
			ext := filepath.Ext(p)
			if _, bad := suspiciousExts[strings.ToLower(ext)]; bad {
				if _, done := reported[p]; !done {
					if emit(events, Event{
						Time: time.Now(), Kind: SuspiciousExtension, Path: p,
						Message: "file has an extension typical of ransomware: " + ext,
					}) {
						reported[p] = struct{}{}
					}
				}
			}

			fi, e := d.Info()
			if e != nil {
				return nil
			}
			prev, seen := baseline[p]
			if !seen || !fi.ModTime().Equal(prev) {
				modified++
				baseline[p] = fi.ModTime()
			}
			return nil
		})
	}

	if ctx.Err() != nil {
		return // Scan interrupted; the count is incomplete.
	}
	if modified >= cfg.MassThreshold {
		emit(events, Event{
			Time: time.Now(), Kind: MassModification,
			Message: fmt.Sprintf("%d files modified in %s — possible mass encryption",
				modified, cfg.PollInterval),
		})
	}
}

// emit attempts to deliver an event without blocking. It returns false if the
// channel was full and the event was dropped.
func emit(events chan<- Event, e Event) bool {
	select {
	case events <- e:
		return true
	default: // Do not block if the consumer is slow.
		return false
	}
}
