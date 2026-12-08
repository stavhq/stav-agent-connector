//go:build unix

package launcher

import (
	"image/color"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"charm.land/cvt"
	uv "github.com/charmbracelet/ultraviolet"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/ansi/parser"
)

// A cell holds at most this much text; more becomes U+FFFD.
const (
	maxCellBytes  = 32
	maxCellRunes  = 8
	replacementCh = "�"
)

// cell is one cell of the screen as it is sent: the text of one grapheme and its style.
type cell struct {
	t       string
	w       uint8 // 1 or 2; 0 is the right half of a wide cell
	fg, bg  int16 // 0..255, or -1 for the default colour
	b, u, r bool
}

// sameStyle reports whether two cells can share a run.
func (c cell) sameStyle(o cell) bool {
	return c.w == o.w && c.fg == o.fg && c.bg == o.bg && c.b == o.b && c.u == o.u && c.r == o.r
}

var blank = cell{t: " ", w: 1, fg: -1, bg: -1}

// cursor is where the cursor is, and whether it shows.
type cursor struct {
	X int  `json:"x"`
	Y int  `json:"y"`
	V bool `json:"v"`
}

// screen is the emulator and its lock. The PTY read loop writes into it; the socket side copies
// the cells out under the same lock and never holds it while it encodes or sends.
type screen struct {
	mu         sync.Mutex
	e          *cvt.Emulator
	cols, rows int
	broken     atomic.Bool // the emulator panicked: the PTY is still read, the screen no longer drawn
}

func newScreen(cols, rows int) *screen {
	e := cvt.NewEmulator(cols, rows)
	e.SetScrollbackSize(0)
	capCounts(e, cols, rows)
	return &screen{e: e, cols: cols, rows: rows}
}

// capCounts caps the counts the emulator would loop over, so a 20-byte sequence with a count near
// 2^31 cannot hold it for seconds: REP (CSI n b, print the last character n times) at one screen of
// cells, and CHT (CSI n I) and CBT (CSI n Z, move n tab stops) and ECH (CSI n X, erase n cells) at
// one row. Above those counts the screen comes out the same; a long REP only moves the cursor
// further. Each handler runs before the emulator's own one, lowers the count in place and lets it
// go on.
func capCounts(e *cvt.Emulator, cols, rows int) {
	for cmd, max := range map[int]int{'b': cols * rows, 'I': cols, 'Z': cols, 'X': cols} {
		e.RegisterCsiHandler(cmd, func(params ansi.Params) bool {
			if n, _, ok := params.Param(0, 1); ok && n > max {
				params[0] = ansi.Param(int(params[0])&^parser.ParamMask | max)
			}
			return false
		})
	}
}

// feed writes what the harness printed into the emulator. It returns false when the emulator
// panicked; from then on the bytes are only read and dropped, so a display bug cannot stop the
// harness.
func (s *screen) feed(p []byte) (ok bool) {
	if s.broken.Load() {
		return false
	}
	defer func() {
		if recover() != nil {
			s.broken.Store(true)
			ok = false
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.e.Write(p)
	return true
}

// capture copies the cells and the cursor. grid has cols*rows cells, row by row.
func (s *screen) capture(grid []cell) (cur cursor, ok bool) {
	if s.broken.Load() {
		return cursor{}, false
	}
	defer func() {
		if recover() != nil {
			s.broken.Store(true)
			ok = false
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	for y := 0; y < s.rows; y++ {
		row := grid[y*s.cols : (y+1)*s.cols]
		for x := 0; x < s.cols; {
			c := s.e.CellAt(x, y)
			if c == nil || c.Width <= 0 { // nothing, or a right half with no left half
				row[x] = blank
				x++
				continue
			}
			v := cell{w: 1, fg: colour(c.Style.Fg), bg: colour(c.Style.Bg),
				b: c.Style.Attrs&uv.AttrBold != 0,
				u: c.Style.Underline != uv.UnderlineStyleNone,
				r: c.Style.Attrs&uv.AttrReverse != 0}
			if c.Width == 2 && x+1 < s.cols {
				v.w = 2
			}
			text, safe := cellText(c.Content)
			if !safe {
				// The whole cell becomes spaces of its width.
				v.t, v.w = " ", 1
				row[x] = v
				if c.Width == 2 && x+1 < s.cols {
					row[x+1] = v
				}
				x += int(max(c.Width, 1))
				continue
			}
			v.t = text
			row[x] = v
			if v.w == 2 {
				row[x+1] = cell{w: 0}
				x += 2
				continue
			}
			x++
		}
	}
	p := s.e.CursorPosition()
	cur = cursor{X: min(max(p.X, 0), s.cols-1), Y: min(max(p.Y, 0), s.rows-1), V: !s.e.CursorHidden()}
	return cur, true
}

// close ends the emulator, which ends the reply drain.
func (s *screen) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.e.Close()
}

// cellText applies the cell character rule (the terminalText() set of the Stav CLI, where line
// feed and tab are unsafe too, because a cell holds one grapheme). safe is false when the text
// holds any of those code points.
func cellText(s string) (text string, safe bool) {
	if s == "" {
		return " ", true
	}
	s = strings.ToValidUTF8(s, replacementCh)
	for _, r := range s {
		if unsafeRune(r) {
			return "", false
		}
	}
	if len(s) > maxCellBytes || utf8.RuneCountInString(s) > maxCellRunes {
		return replacementCh, true
	}
	return s, true
}

// unsafeRune: C0 and C1 controls, DEL, the Arabic letter mark, the left-to-right and
// right-to-left marks, the line and paragraph separators, and the bidi embeddings, overrides and
// isolates.
func unsafeRune(r rune) bool {
	switch {
	case r <= 0x1f, r >= 0x7f && r <= 0x9f:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r == 0x2028, r == 0x2029:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// colour maps a cell colour to 0..255, or -1 for the default. Truecolour becomes the nearest of
// the 256.
func colour(c color.Color) int16 {
	switch v := c.(type) {
	case nil:
		return -1
	case ansi.BasicColor:
		return int16(v)
	case ansi.IndexedColor:
		return int16(v)
	default:
		return int16(ansi.Convert256(c))
	}
}
