package crossinglog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLinesRotationAndPruning(t *testing.T) {
	dir := t.TempDir()
	l := New(dir)
	p := filepath.Join(dir, current)
	if err := l.Add(Out, "accepted", []byte(`{"type":"accepted"}`), ""); err != nil {
		t.Fatal(err)
	}
	if err := l.Add(In, "unknown", []byte("secret \xff words"), "invalid"); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(p)
	raw, _ := os.ReadFile(p)
	if info.Mode().Perm() != 0o600 || strings.Contains(string(raw), "secret") {
		t.Fatal(info.Mode(), string(raw))
	}
	var first line
	if err := json.Unmarshal([]byte(strings.SplitN(string(raw), "\n", 2)[0]), &first); err != nil || *first.Frame != `{"type":"accepted"}` || first.Bytes != 19 || len(first.SHA256) != 64 || first.Refusal != nil {
		t.Fatalf("%+v %v", first, err)
	}

	yesterday := time.Now().Add(-24 * time.Hour)
	os.Chtimes(p, yesterday, yesterday)
	old := filepath.Join(dir, prefix+time.Now().Add(-100*24*time.Hour).UTC().Format(time.DateOnly)+suffix)
	kept := filepath.Join(dir, prefix+time.Now().Add(-80*24*time.Hour).UTC().Format(time.DateOnly)+suffix)
	os.WriteFile(old, nil, 0o600)
	os.WriteFile(kept, nil, 0o600)
	if err := l.Add(Out, "progress", []byte(`{}`), ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); strings.Count(string(b), "\n") != 1 {
		t.Fatal("not rotated")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, prefix+yesterday.UTC().Format(time.DateOnly)+suffix)); string(b) != string(raw) {
		t.Fatal("the old lines are gone")
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("a file past 90 days is kept")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatal("a file inside 90 days is gone")
	}
}

func TestARepeatIsWrittenOnce(t *testing.T) {
	dir := t.TempDir()
	l := New(dir)
	for _, f := range []string{"a", "a", "b", "a"} {
		if err := l.AddOnce(In, "task", []byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, current)); strings.Count(string(b), "\n") != 2 {
		t.Fatal(string(b))
	}
}

// fullDisk writes half of what it gets.
type fullDisk struct{ *os.File }

func (f fullDisk) Write(b []byte) (int, error) {
	n, _ := f.File.Write(b[:len(b)/2])
	return n, errors.New("no space left")
}

func TestHalfALineIsTakenBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), current)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := appendLine(f, []byte("one\n")); err != nil {
		t.Fatal(err)
	}
	if appendLine(fullDisk{f}, []byte("two, lost\n")) == nil {
		t.Fatal("no error")
	}
	if err := appendLine(f, []byte("two\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one\ntwo\n" {
		t.Fatalf("%q", b)
	}
}
