//go:build unix

package launcher

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzEmulatorFeed feeds anything into the emulator, as the harness could. Every answer that gets
// out is an allowed one, and every frame built from the screen fits, parses and holds only cells
// that pass the cell rules.
func FuzzEmulatorFeed(f *testing.F) {
	for _, q := range startupQueries {
		f.Add([]byte(q))
	}
	f.Add([]byte("\x1b[1;31mred\x1b[0m 日本語 👩‍👩‍👧 é ‮\x1b]8;;http://x\x07link\x1b]8;;\x07"))
	f.Add([]byte(strings.Repeat("\x1b[c\x1b[6n", 200)))
	f.Add([]byte("\x1b[?1049h\x1b[2J\x1b[38;2;1;2;3mtc\x1b[?25l\x1b[24;80H\x1b[6n\x1b[?2048h"))
	f.Add([]byte("\x1bP" + string(make([]byte, 64)) + "\x1b\\\x1b_G\x1b\\\x1b]52;c;?\x07\x05\x9b6n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		const cols, rows = 40, 10
		scr := newScreen(cols, rows)
		var replies [][]byte // collected while the emulator writes: the drain must never wait
		drained := make(chan struct{})
		go func() {
			defer close(drained)
			buf := make([]byte, 4096)
			for {
				n, err := scr.e.Read(buf)
				if n > 0 {
					if r, ok := allowReply(buf[:n]); ok {
						replies = append(replies, r.b)
					}
				}
				if err != nil {
					return
				}
			}
		}()
		if !scr.feed(data) {
			t.Fatalf("the emulator panicked on %q", data)
		}
		grid := make([]cell, cols*rows)
		cur, ok := scr.capture(grid)
		scr.close()
		<-drained
		for _, r := range replies {
			if !wholeReplies.Match(r) {
				t.Fatalf("reply %q", r)
			}
		}
		if !ok || scr.broken.Load() {
			// In use the harness goes on and the screen stops for the rest of the run: a bug to fix.
			t.Fatalf("the emulator panicked on %q", data)
		}
		if cur.X < 0 || cur.X >= cols || cur.Y < 0 || cur.Y >= rows {
			t.Fatalf("cursor %+v", cur)
		}
		for _, frames := range [][][]byte{
			batch(runs(grid, nil, cols, rows), cur, true, cols, rows),
			batch(runs(grid, make([]cell, cols*rows), cols, rows), cur, false, cols, rows),
		} {
			if frames == nil {
				t.Fatal("no frames")
			}
			for _, fr := range frames {
				if len(fr) > maxFrame || int(binary.BigEndian.Uint32(fr)) != len(fr)-4 {
					t.Fatalf("frame of %d bytes", len(fr))
				}
				var body struct {
					Runs []struct {
						Y, X, W int
						Fg, Bg  *int
						T       []string
					}
				}
				if err := json.Unmarshal(fr[4:], &body); err != nil {
					t.Fatal(err)
				}
				for _, r := range body.Runs {
					if r.W != 1 && r.W != 2 || r.Y < 0 || r.Y >= rows || r.X < 0 || r.X+r.W*len(r.T) > cols {
						t.Fatalf("run %+v", r)
					}
					for _, c := range []*int{r.Fg, r.Bg} {
						if c != nil && (*c < 0 || *c > 255) {
							t.Fatalf("colour %d", *c)
						}
					}
					for _, s := range r.T {
						if s == "" || len(s) > maxCellBytes || utf8.RuneCountInString(s) > maxCellRunes || !utf8.ValidString(s) {
							t.Fatalf("cell %q", s)
						}
						for _, c := range s {
							if unsafeRune(c) {
								t.Fatalf("cell %q", s)
							}
						}
					}
				}
			}
		}
	})
}
