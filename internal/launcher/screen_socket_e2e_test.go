//go:build unix

package launcher

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	connscreen "github.com/stavhq/stav-agent-connector/internal/screen"
)

// toScreen converts the launcher's cells to the connector's.
func toScreen(grid []cell) []connscreen.Cell {
	out := make([]connscreen.Cell, len(grid))
	for i, c := range grid {
		out[i] = connscreen.Cell{T: c.t, W: c.w, Fg: c.fg, Bg: c.bg, B: c.b, U: c.u, R: c.r}
	}
	return out
}

// matches reports whether the connector's screen is the emulator's, cell for cell and cursor too.
func matches(scr *connscreen.Snapshot, grid []cell, cur cursor, cols, rows int) bool {
	if scr == nil || scr.Cols != cols || scr.Rows != rows || len(scr.Cells) != len(grid) {
		return false
	}
	if scr.Cur != (connscreen.Cursor{X: cur.X, Y: cur.Y, V: cur.V}) {
		return false
	}
	want := toScreen(grid)
	for i := range want {
		if scr.Cells[i] != want[i] {
			return false
		}
	}
	return true
}

// AC-9b clause 6, the socket half: the real launcher writes to the real connector listener, and
// the connector's screen is the emulator's grid, cell for cell, for output written before the
// launcher connected (a mid-run attach) and after. The connector writes nothing on the socket.
func TestScreenSocketEndToEnd(t *testing.T) {
	path := socketPath(t)
	ln, err := connscreen.Listen(connscreen.Options{Path: path, HarnessUID: uint32(os.Getuid()), Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- ln.Serve(ctx) }()
	defer func() { cancel(); <-served }()
	end := ln.Run("run-e2e")
	src := ln.Source()

	cols, rows := 40, 10
	scr := newScreen(cols, rows)
	go func() { // the emulator's answers are not read in this test: drop them
		b := make([]byte, 4096)
		for {
			if _, err := scr.e.Read(b); err != nil {
				return
			}
		}
	}()
	// Output before the launcher connects.
	scr.feed([]byte("\x1b[1;31mred bold\x1b[0m plain \x1b[4munder\x1b[0m\r\n" +
		"wide: 日本語 \x1b[7mrev\x1b[0m emoji 👍 family 👨\u200d👩\u200d👧\r\n" +
		"\x1b[38;5;200mindexed\x1b[48;5;17m bg\x1b[0m e\u0301 <\"\\>\r\n" +
		"\x1b]52;c;aGVsbG8=\x07\x1b]0;title\x07after osc"))

	snd := newSender(path, "run-e2e", quiet, nil).start()
	stop, done := make(chan struct{}), make(chan struct{})
	go screenLoop(scr, snd, stop, done)
	defer func() { close(stop); <-done; snd.close(time.Second); scr.close() }()

	grid := make([]cell, cols*rows)
	same := func() bool {
		cur, ok := scr.capture(grid)
		return ok && matches(src.Latest(), grid, cur, cols, rows)
	}
	waitFor(t, 5*time.Second, "the connector to show the emulator's screen", same)
	if s := src.Latest(); s.Cells[0].T != "r" || s.Cells[0].Fg != 1 || !s.Cells[0].B {
		t.Fatalf("first cell %+v", s.Cells[0])
	}

	// Later output arrives as updates and the screen follows; the wide last column too.
	scr.feed([]byte("\x1b[5;1H\x1b[2Kupdated line\x1b[10;40H日\x1b[11;1H\u0915\u094d\u0937\x1b[3;3H\x1b[?25l"))
	waitFor(t, 5*time.Second, "the update", same)
	if src.Latest().Cur.V {
		t.Fatal("the hidden cursor shows")
	}

	// The connector writes nothing: a raw connection that says hello reads EOF at once.
	raw, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Write(helloFrame("run-e2e")); err != nil {
		t.Fatal(err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := raw.Read(make([]byte, 64)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("the connector wrote: %d bytes, %v", n, err)
	}

	// Run end clears the screen.
	end()
	if src.Latest() != nil {
		t.Fatal("a screen after the run ended")
	}
}
