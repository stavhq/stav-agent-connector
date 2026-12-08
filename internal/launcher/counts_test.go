//go:build unix

package launcher

import (
	"testing"
	"time"
)

// TestCountsAreCapped: REP with a huge count (a fuzz find) stops at one screen of cells, a small
// count still repeats, and CHT, CBT and ECH with a huge count are quick too.
func TestCountsAreCapped(t *testing.T) {
	const cols, rows = 40, 10
	for _, c := range []struct {
		in       string
		min, max int // how many cells hold "0"
	}{
		{"0\x9b\x9b170717070000b", cols * (rows - 1), cols * rows}, // the last prints scrolled
		{"0\x1b[1000000000b", cols * (rows - 1), cols * rows},
		{"0\x1b[3b", 4, 4},
		{"0\x1b[1;1H\x1b[1000000000X", 0, 0},
		{"\x1b[1000000000I0", 1, 1},
		{"\x1b[1;40H\x1b[1000000000Z0", 1, 1},
	} {
		scr := newScreen(cols, rows)
		go func() {
			b := make([]byte, 4096)
			for {
				if _, err := scr.e.Read(b); err != nil {
					return
				}
			}
		}()
		start := time.Now()
		if !scr.feed([]byte(c.in)) {
			t.Fatalf("%q: the emulator panicked", c.in)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%q took %v", c.in, d)
		}
		grid := make([]cell, cols*rows)
		if _, ok := scr.capture(grid); !ok {
			t.Fatalf("%q: no capture", c.in)
		}
		scr.close()
		n := 0
		for _, g := range grid {
			if g.t == "0" {
				n++
			}
		}
		if n < c.min || n > c.max {
			t.Fatalf("%q: %d cells hold 0, want %d..%d", c.in, n, c.min, c.max)
		}
	}
}
