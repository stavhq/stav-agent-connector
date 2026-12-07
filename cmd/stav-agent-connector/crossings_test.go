package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
)

func sumOf(b string) string {
	s := sha256.Sum256([]byte(b))
	return hex.EncodeToString(s[:])
}

func TestCrossingsCompare(t *testing.T) {
	dir, flags := enrolledState(t)
	t0 := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	type fr struct {
		at        time.Duration
		direction string
		typ       string
		text      string
	}
	var fs []fr
	for i := range 6 {
		at := time.Duration(i) * 10 * time.Minute
		id := fmt.Sprintf("%032x", i)
		fs = append(fs,
			fr{at, crossinglog.In, "task", `{"type":"task","task_id":"` + id + `","definition":"1","template":{}}`},
			fr{at + time.Second, crossinglog.Out, "accepted", `{"type":"accepted","task_id":"` + id + `"}`},
			fr{at + 3*time.Minute, crossinglog.Out, "result", `{"type":"result","task_id":"` + id + `","outcome":"done"}`})
	}
	// The connector's own log, written by its own writer.
	var now time.Time
	l := crossinglog.NewWithClock(dir.Path, func() time.Time { return now })
	for _, f := range fs {
		now = t0.Add(f.at)
		if err := l.Add(f.direction, f.typ, []byte(f.text), ""); err != nil {
			t.Fatal(err)
		}
	}
	// The broker's export, as the portal sends it.
	exportOf := func(agent string, extra ...fr) string {
		var b strings.Builder
		fmt.Fprintf(&b, "# stav crossing log 1; agent=%s; from=2026-11-01T00:00:00Z; to=2026-12-01T00:00:00Z\r\n", agent)
		b.WriteString("created_at,direction,frame_type,task_id,bytes,sha256,bits,refusal_code\r\n")
		for _, f := range append(append([]fr(nil), fs...), extra...) {
			fmt.Fprintf(&b, "%s,%s,%s,,%d,%s,0,\r\n", t0.Add(f.at+250*time.Millisecond).Format("2006-01-02T15:04:05.000000Z07:00"),
				f.direction, f.typ, len(f.text), sumOf(f.text))
		}
		return b.String()
	}
	tmp := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(args ...string) (int, string, string) {
		var o, e bytes.Buffer
		code := realMain(append(args, flags...), &o, &e)
		return code, o.String(), e.String()
	}

	same := file("same.csv", exportOf(agentID))
	if code, out, errb := run("crossings", "compare", same); code != exitOK || !strings.Contains(out, "No difference.") ||
		!strings.Contains(out, "12 lines from this connector, 12 rows from the broker") {
		t.Fatal(code, out, errb)
	}

	forged := fr{25 * time.Minute, crossinglog.Out, "progress\x1b[2J", `{"type":"progress","forged":true}`}
	away := fr{26 * time.Minute, crossinglog.In, "task", `{"type":"task","task_id":"ff"}`}
	differ := file("differ.csv", exportOf(agentID, forged, away))
	code, out, errb := run("crossings", "compare", differ)
	if code != exitDiffer || !strings.Contains(out, sumOf(forged.text)) || !strings.Contains(out, sumOf(away.text)) ||
		!strings.Contains(out, "1 difference.") || !strings.Contains(out, "while the agent was away") || strings.Contains(out, "\x1b") {
		t.Fatal(code, out, errb)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, sumOf(forged.text)) && !strings.Contains(line, "2026-11-02T09:25:00.25Z  out") {
			t.Fatal(line)
		}
	}

	// The pieces are wrong.
	other := file("other.csv", exportOf("00000000-0000-4000-8000-000000000009"))
	if code, _, errb := run("crossings", "compare", same, other); code != exitUsage || !strings.Contains(errb, "agent") {
		t.Fatal(code, errb)
	}
	if code, _, errb := run("crossings", "compare", file("format.csv", "created_at,direction\r\n")); code != exitUsage || !strings.Contains(errb, "first line") {
		t.Fatal(code, errb)
	}
	later := file("later.csv", strings.ReplaceAll(exportOf(agentID), "2026-1", "2025-1"))
	if code, _, errb := run("crossings", "compare", later); code != exitUsage || !strings.Contains(errb, "no time in common") {
		t.Fatal(code, errb)
	}
	// Usage.
	for _, args := range [][]string{{"crossings"}, {"crossings", "compare"}, {"crossings", "diff", same}} {
		if code, _, _ := run(args...); code != exitUsage {
			t.Fatal(args, code)
		}
	}
	// The logs could not be read.
	if code, _, _ := run("crossings", "compare", filepath.Join(tmp, "missing.csv")); code != exitError {
		t.Fatal(code)
	}
	f, err := os.OpenFile(filepath.Join(dir.Path, "crossings-2026-11-01.jsonl"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("not a line\n")
	f.Close()
	if code, _, errb := run("crossings", "compare", same); code != exitError || !strings.Contains(errb, "not a crossing line") {
		t.Fatal(code, errb)
	}
}
