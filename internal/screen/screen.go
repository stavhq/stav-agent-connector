// Package screen is the connector's side of the launcher socket (WATCH.md § The launcher socket):
// it listens on a local Unix socket, takes the screen frames that `run-harness` writes, checks every
// cell, and keeps the latest screen in memory for the people who watch (package watch).
//
// Everything read from the socket is untrusted: any process that runs as the harness's user can
// write to it. The connector writes nothing on the socket, so no such process can learn when a
// person watches. Nothing here goes to the Agent Broker, the crossing log, a report or a log line:
// log lines carry event names, codes and numbers, never screen text.
//
// Packages link, frames, task and answer must never import this package (R-13); a test checks it.
package screen

import (
	"bytes"
	"encoding/json"
	"sync"
)

// Cell is one cell of the screen after the cell character rule: the text of one grapheme and its
// style. A wide cell (W 2) is followed by its right half, a Cell with W 0 and no text.
type Cell struct {
	T       string
	W       uint8 // 1 or 2; 0 is the right half of a wide cell
	Fg, Bg  int16 // 0..255, or -1 for the default colour
	B, U, R bool  // bold, underline, reverse
}

func (c Cell) sameStyle(o Cell) bool {
	return c.W == o.W && c.Fg == o.Fg && c.Bg == o.Bg && c.B == o.B && c.U == o.U && c.R == o.R
}

// Blank is the empty cell: a space, one wide, no style.
var Blank = Cell{T: " ", W: 1, Fg: -1, Bg: -1}

// Cursor is where the cursor is, and whether it shows.
type Cursor struct {
	X int  `json:"x"`
	Y int  `json:"y"`
	V bool `json:"v"`
}

// Snapshot is the whole screen at one moment. Cells has Cols*Rows cells, row by row. A Snapshot
// that a Source handed out is never changed: it is shared by every viewer.
type Snapshot struct {
	Cols, Rows int
	Cells      []Cell
	Cur        Cursor
	Conn       uint64 // which launcher connection drew it; a new one starts from blank cells
	Gen        uint64 // goes up with every change
}

// Run is cells of one row, side by side, with one style and one width, as it goes in a frame.
type Run struct {
	Y  int      `json:"y"`
	X  int      `json:"x"`
	W  uint8    `json:"w"`
	Fg *int16   `json:"fg,omitempty"`
	Bg *int16   `json:"bg,omitempty"`
	B  bool     `json:"b,omitempty"`
	U  bool     `json:"u,omitempty"`
	R  bool     `json:"r,omitempty"`
	T  []string `json:"t"`
}

// maxRunLen is the most cells in one run.
const maxRunLen = 64

func newRun(y, x int, c Cell) Run {
	r := Run{Y: y, X: x, W: c.W, B: c.B, U: c.U, R: c.R}
	if c.Fg >= 0 {
		fg := c.Fg
		r.Fg = &fg
	}
	if c.Bg >= 0 {
		bg := c.Bg
		r.Bg = &bg
	}
	return r
}

// Diff returns the runs of cur that differ from prev. With prev nil, or of another size, it is a
// snapshot: every cell that is not Blank.
func Diff(prev, cur *Snapshot) []Run {
	if prev != nil && (prev.Cols != cur.Cols || prev.Rows != cur.Rows || len(prev.Cells) != len(cur.Cells)) {
		prev = nil
	}
	var out []Run
	for y := 0; y < cur.Rows; y++ {
		open := -1 // index in out of the run that may go on
		var style Cell
		next := -1 // the column it would go on at
		for x := 0; x < cur.Cols; {
			i := y*cur.Cols + x
			c := cur.Cells[i]
			if c.W == 0 {
				x++
				continue
			}
			changed := prev == nil && c != Blank || prev != nil && (c != prev.Cells[i] ||
				c.W == 2 && x+1 < cur.Cols && cur.Cells[i+1] != prev.Cells[i+1])
			if !changed {
				open = -1
				x += int(c.W)
				continue
			}
			if open < 0 || next != x || !style.sameStyle(c) || len(out[open].T) >= maxRunLen {
				out = append(out, newRun(y, x, c))
				open, style = len(out)-1, c
			}
			out[open].T = append(out[open].T, c.T)
			x += int(c.W)
			next = x
		}
	}
	return out
}

// frame is an inner `screen` frame (WATCH.md § The screen).
type frame struct {
	T    string            `json:"t"`
	Snap bool              `json:"snap,omitempty"`
	Cols int               `json:"cols,omitempty"`
	Rows int               `json:"rows,omitempty"`
	Runs []json.RawMessage `json:"runs"`
	Cur  *Cursor           `json:"cur,omitempty"`
}

// frameSlack is room for a frame's own keys: "t", "snap", "cols", "rows", "cur" and the brackets.
const frameSlack = 256

// Encode is JSON without HTML escapes and without the newline.
func Encode(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err) // text, numbers and booleans only
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// split cuts a run into runs that each encode to at most max bytes. A run of one cell always fits:
// a cell is at most 32 bytes, each at most 6 when escaped.
func split(r Run, max int) [][]byte {
	raw := Encode(r)
	if len(raw) <= max || len(r.T) == 1 {
		return [][]byte{raw}
	}
	half := len(r.T) / 2
	a, b := r, r
	a.T, b.T = r.T[:half], r.T[half:]
	b.X = r.X + half*int(r.W)
	return append(split(a, max), split(b, max)...)
}

// Frames encodes a batch of runs as the inner `screen` frames of WATCH.md § The screen, each at most
// max bytes as encoded (no HTML escapes). The first frame carries snap, cols and rows when snap is
// true; the cursor goes in the last. A batch with no runs is one frame. It never fails for runs that
// came through the parser: a run is split, never refused, when it would not fit. max must be at
// least 4 KiB.
func Frames(runs []Run, snap bool, cols, rows int, cur Cursor, max int) [][]byte {
	room := max - frameSlack
	var out [][]byte
	var pending []json.RawMessage
	size := 0
	flush := func(last bool) {
		f := frame{T: "screen", Runs: pending}
		if f.Runs == nil {
			f.Runs = []json.RawMessage{}
		}
		if snap && len(out) == 0 {
			f.Snap, f.Cols, f.Rows = true, cols, rows
		}
		if last {
			c := cur
			f.Cur = &c
		}
		out = append(out, Encode(f))
		pending, size = nil, 0
	}
	for _, r := range runs {
		for _, raw := range split(r, room) {
			if size > 0 && size+len(raw)+1 > room {
				flush(false)
			}
			pending = append(pending, raw)
			size += len(raw) + 1
		}
	}
	flush(true)
	return out
}

// None is the inner frame sent when no launcher is connected.
var None = []byte(`{"t":"screen_none"}`)

// Source is the latest screen. It is safe for many readers.
type Source struct {
	mu      sync.Mutex
	snap    *Snapshot // nil while no launcher is connected
	changed chan struct{}
}

// NewSource returns a Source with no launcher connected.
func NewSource() *Source { return &Source{changed: make(chan struct{})} }

// Latest returns the screen now, which the caller must not change; nil when no launcher is
// connected.
func (s *Source) Latest() *Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snap
}

// Changed returns a channel that is closed at the next change: other cells or cursor, a launcher
// that connects or goes away.
func (s *Source) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

// Set makes snap the screen, unless it shows the same as the one before. The Source keeps snap: the
// caller must not change it afterwards. Gen is set here.
func (s *Source) Set(snap *Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.snap; old != nil && old.Conn == snap.Conn && old.Cols == snap.Cols && old.Rows == snap.Rows &&
		old.Cur == snap.Cur && cellsEqual(old.Cells, snap.Cells) {
		return
	}
	if s.snap != nil {
		snap.Gen = s.snap.Gen + 1
	} else {
		snap.Gen = 1
	}
	s.snap = snap
	s.signal()
}

// Clear says no launcher is connected.
func (s *Source) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap == nil {
		return
	}
	s.snap = nil
	s.signal()
}

func (s *Source) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func cellsEqual(a, b []Cell) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
