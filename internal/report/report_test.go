package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteAndPrune(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, Report{TaskID: "old"}); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "reports", "old.json")
	past := time.Now().Add(-Keep - time.Hour)
	os.Chtimes(old, past, past)
	if err := Write(dir, Report{TaskID: "new", Report: "r"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("an old report is kept")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "reports", "new.json")); strings.Contains(string(b), "questions") {
		t.Fatal("a report without a question names them")
	}
	d, _ := os.Stat(filepath.Join(dir, "reports"))
	f, err := os.Stat(filepath.Join(dir, "reports", "new.json"))
	if err != nil || f.Mode().Perm() != 0o600 || d.Mode().Perm() != 0o700 {
		t.Fatal(err, f, d)
	}
}
