package reputation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	hashA = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	hashB = "07bfeec470c7a5bc22aa7cf0ed2f885fc74ecdede7efbb7626e1f721ff741c78"
	hashC = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// writeList writes the content to a temporary file and returns its path.
func writeList(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hashes.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write test list: %v", err)
	}
	return path
}

func TestLocalList_LoadsAndCounts(t *testing.T) {
	content := strings.Join([]string{
		"# top comment",
		"",
		hashA + "  eicar-test",
		"   # indented comment",
		hashB + "\ttab-separated-name",
		"",
		hashC,
	}, "\n")

	l, err := NewLocalList(writeList(t, content))
	if err != nil {
		t.Fatalf("NewLocalList: unexpected error: %v", err)
	}
	if got, want := l.Count(), 3; got != want {
		t.Errorf("Count() = %d, want %d", got, want)
	}
}

func TestLocalList_LookupHitAndMiss(t *testing.T) {
	l, err := NewLocalList(writeList(t, hashA+"  eicar\n"))
	if err != nil {
		t.Fatalf("NewLocalList: %v", err)
	}
	ctx := context.Background()

	hit, err := l.Lookup(ctx, hashA)
	if err != nil {
		t.Fatalf("Lookup (hit): %v", err)
	}
	if hit.Verdict != Malicious {
		t.Errorf("hit: Verdict = %v, want Malicious", hit.Verdict)
	}
	if hit.Detail == "" {
		t.Error("hit: Detail is empty, expected a match description")
	}

	miss, err := l.Lookup(ctx, hashB)
	if err != nil {
		t.Fatalf("Lookup (miss): %v", err)
	}
	if miss.Verdict != Unknown {
		t.Errorf("miss: Verdict = %v, want Unknown", miss.Verdict)
	}
}

func TestLocalList_CaseInsensitive(t *testing.T) {
	// Lowercase list, uppercase lookup.
	l, err := NewLocalList(writeList(t, hashA+"\n"))
	if err != nil {
		t.Fatalf("NewLocalList: %v", err)
	}
	r, _ := l.Lookup(context.Background(), strings.ToUpper(hashA))
	if r.Verdict != Malicious {
		t.Errorf("uppercase lookup: Verdict = %v, want Malicious", r.Verdict)
	}

	// Uppercase list, lowercase lookup.
	l, err = NewLocalList(writeList(t, strings.ToUpper(hashB)+"\n"))
	if err != nil {
		t.Fatalf("NewLocalList: %v", err)
	}
	r, _ = l.Lookup(context.Background(), hashB)
	if r.Verdict != Malicious {
		t.Errorf("uppercase list: Verdict = %v, want Malicious", r.Verdict)
	}
}

func TestLocalList_EmptyPathIsValid(t *testing.T) {
	l, err := NewLocalList("")
	if err != nil {
		t.Fatalf("NewLocalList(\"\"): unexpected error: %v", err)
	}
	if l == nil {
		t.Fatal("NewLocalList(\"\") returned nil")
	}
	if l.Count() != 0 {
		t.Errorf("Count() = %d, want 0", l.Count())
	}
	r, err := l.Lookup(context.Background(), hashA)
	if err != nil || r.Verdict != Unknown {
		t.Errorf("Lookup on empty list = (%v, %v), want (Unknown, nil)", r.Verdict, err)
	}
}

func TestLocalList_MissingFileErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does_not_exist.txt")
	l, err := NewLocalList(missing)
	if err == nil {
		t.Fatal("expected an error for a nonexistent file, got nil")
	}
	if l != nil {
		t.Errorf("expected a nil list on error, got %+v", l)
	}
}

// Files created on Windows use CRLF; the hash must not retain "\r".
func TestLocalList_HandlesCRLF(t *testing.T) {
	content := "# list\r\n" + hashA + "  eicar\r\n" + hashB + "\r\n"
	l, err := NewLocalList(writeList(t, content))
	if err != nil {
		t.Fatalf("NewLocalList: %v", err)
	}
	if l.Count() != 2 {
		t.Fatalf("Count() = %d, want 2", l.Count())
	}
	for _, h := range []string{hashA, hashB} {
		if r, _ := l.Lookup(context.Background(), h); r.Verdict != Malicious {
			t.Errorf("hash %s…: Verdict = %v, want Malicious", h[:8], r.Verdict)
		}
	}
}

func TestLocalList_Name(t *testing.T) {
	l, _ := NewLocalList("")
	if l.Name() != "local-list" {
		t.Errorf("Name() = %q, want %q", l.Name(), "local-list")
	}
}
