//go:build unix

package launcher

import (
	"strings"
	"testing"
)

func TestCellText(t *testing.T) {
	cases := map[string]struct {
		text string
		safe bool
	}{
		"":                      {" ", true},
		"a":                     {"a", true},
		"👩‍👩‍👧":                 {"👩‍👩‍👧", true}, // ZWJ stays
		"a‮":                    {"", false},
		"a⁦":                    {"", false},
		"‏":                     {"", false},
		"؜":                     {"", false},
		" ":                     {"", false},
		"\x1b":                  {"", false},
		"\n":                    {"", false},
		"\t":                    {"", false},
		"\u0085":                {"", false},
		"\x7f":                  {"", false},
		"\xff":                  {"�", true},
		strings.Repeat("é", 5): {"�", true}, // 10 code points
		strings.Repeat("́", 8):  {strings.Repeat("́", 8), true},
		strings.Repeat("👍", 9):  {"�", true}, // 36 bytes
	}
	for in, want := range cases {
		text, safe := cellText(in)
		if text != want.text || safe != want.safe {
			t.Errorf("cellText(%q) = %q, %v; want %q, %v", in, text, safe, want.text, want.safe)
		}
	}
}

// runs and batch: a snapshot leaves blank cells out, an update holds only what changed, style
// splits a run, and every frame fits.
func TestRunsAndBatch(t *testing.T) {
	cols, rows := 10, 2
	grid := make([]cell, cols*rows)
	for i := range grid {
		grid[i] = blank
	}
	grid[0] = cell{t: "a", w: 1, fg: 1, bg: -1, b: true}
	grid[1] = cell{t: "b", w: 1, fg: 1, bg: -1, b: true}
	grid[2] = cell{t: "日", w: 2, fg: -1, bg: -1}
	grid[3] = cell{}
	grid[4] = cell{t: "c", w: 1, fg: -1, bg: -1}
	snap := runs(grid, nil, cols, rows)
	if len(snap) != 3 || snap[0].X != 0 || len(snap[0].T) != 2 || *snap[0].Fg != 1 || snap[1].X != 2 || snap[1].W != 2 || snap[2].X != 4 {
		t.Fatalf("snapshot runs %+v", snap)
	}
	prev := append([]cell(nil), grid...)
	grid[1+cols] = cell{t: "z", w: 1, fg: -1, bg: 3}
	upd := runs(grid, prev, cols, rows)
	if len(upd) != 1 || upd[0].Y != 1 || upd[0].X != 1 || *upd[0].Bg != 3 || upd[0].Fg != nil {
		t.Fatalf("update runs %+v", upd)
	}
	b := batch(upd, cursor{X: 2, Y: 1, V: true}, false, cols, rows)
	if len(b) != 1 || string(b[0][4:]) != `{"t":"upd","runs":[{"y":1,"x":1,"w":1,"bg":3,"t":["z"]}],"cur":{"x":2,"y":1,"v":true}}` {
		t.Fatalf("frame %q", b)
	}
}

// The largest screen full of the longest cells still goes out in frames of at most 48 KiB.
func TestBatchFitsTheLargestScreen(t *testing.T) {
	cols, rows := maxCols, maxRows
	grid := make([]cell, cols*rows)
	worst := strings.Repeat(`"\`, 16) // 32 bytes that all need escaping
	for i := range grid {
		grid[i] = cell{t: worst, w: 1, fg: int16(i % 256), bg: int16((i + 1) % 256), b: i%2 == 0, u: true, r: true}
	}
	b := batch(runs(grid, nil, cols, rows), cursor{}, true, cols, rows)
	if len(b) == 0 {
		t.Fatal("no frames")
	}
	for _, f := range b {
		if len(f) > maxFrame {
			t.Fatalf("a frame of %d bytes", len(f))
		}
	}
}
