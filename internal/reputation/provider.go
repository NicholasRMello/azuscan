// Package reputation defines the hash reputation provider interface
// and implementations: a local hash list and the VirusTotal client.
package reputation

import (
	"bufio"
	"context"
	"os"
	"strings"
	"sync"
)

// Verdict mirrors scanner.Verdict but is declared here to avoid
// a circular dependency. The scanner translates between the two.
type Verdict int

const (
	Unknown Verdict = iota
	Clean
	Suspicious
	Malicious
)

// Report is the result of a reputation lookup.
type Report struct {
	Verdict Verdict
	Detail  string // human-readable text: "52/70 engines", "match in local list", etc.
}

// Provider is any source capable of classifying a SHA-256 hash.
// Implementations: LocalList, VirusTotal.
type Provider interface {
	// Lookup classifies a hash. It must respect the context (cancellation/timeout).
	Lookup(ctx context.Context, sha256 string) (Report, error)
	// Name identifies the provider in logs and reports.
	Name() string
}

// ── LocalList: list of known malicious hashes, loaded from a file ──
// File format: one lowercase hexadecimal SHA-256 hash per line.
// Lines starting with # are comments. Everything after a space is ignored
// (allowing "hash  threat-name").

type LocalList struct {
	mu     sync.RWMutex
	hashes map[string]struct{}
}

// NewLocalList loads hashes from a file. If path is empty,
// it returns an empty list (valid, but it will not match anything).
func NewLocalList(path string) (*LocalList, error) {
	l := &LocalList{hashes: make(map[string]struct{})}
	if path == "" {
		return l, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Keep only the first field (the hash).
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			line = line[:i]
		}
		l.hashes[strings.ToLower(line)] = struct{}{}
	}
	return l, sc.Err()
}

func (l *LocalList) Name() string { return "local-list" }

func (l *LocalList) Lookup(_ context.Context, sha string) (Report, error) {
	l.mu.RLock()
	_, found := l.hashes[strings.ToLower(sha)]
	l.mu.RUnlock()
	if found {
		return Report{Verdict: Malicious, Detail: "match in local threat list"}, nil
	}
	return Report{Verdict: Unknown}, nil
}

// Count returns the number of loaded hashes.
func (l *LocalList) Count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.hashes)
}
