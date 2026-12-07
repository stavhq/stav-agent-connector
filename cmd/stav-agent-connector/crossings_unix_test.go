//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
)

// The compare only reads: it runs while the service holds the state directory's lock.
func TestCompareRunsWhileTheLockIsHeld(t *testing.T) {
	dir, flags := enrolledState(t)
	t0 := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	var now time.Time
	l := crossinglog.NewWithClock(dir.Path, func() time.Time { return now })
	for i, text := range []string{`{"type":"accepted","n":1}`, `{"type":"accepted","n":2}`} {
		now = t0.Add(time.Duration(i) * time.Hour)
		if err := l.Add(crossinglog.Out, "accepted", []byte(text), ""); err != nil {
			t.Fatal(err)
		}
	}
	csv := filepath.Join(t.TempDir(), "piece.csv")
	os.WriteFile(csv, []byte("# stav crossing log 1; agent="+agentID+"; from=2026-11-01T00:00:00Z; to=2026-12-01T00:00:00Z\r\n"+
		"created_at,direction,frame_type,task_id,bytes,sha256,bits,refusal_code\r\n"), 0o600)
	f, err := os.Open(dir.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(append([]string{"crossings", "compare", csv}, flags...), &out, &errb) }()
	select {
	case code := <-done:
		if code != exitOK || !strings.Contains(out.String(), "Nothing to compare") {
			t.Fatal(code, out.String(), errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the compare waits for the lock")
	}
}
