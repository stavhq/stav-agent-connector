package screen

import (
	"math"
	"unicode/utf8"

	"github.com/clipperhouse/uax29/v2/graphemes"
)

// The launcher socket's frames (WATCH.md § The launcher socket). Each is a 4-byte big-endian
// length, then that many bytes of JSON: a hello, then "snap" and "upd" frames. A batch ends at the
// frame that has "cur"; only then is the screen published.
const (
	maxFrame   = 48 << 10 // with its 4-byte length
	maxBody    = maxFrame - 4
	minCols    = 20
	maxCols    = 200
	minRows    = 5
	maxRows    = 60
	maxCellLen = 32 // bytes
	maxCellCPs = 8  // code points
	// newestProtocol is the newest launcher protocol this connector reads. The set it knows is
	// 1..newestProtocol.
	newestProtocol = 1
)

const replacement = "�"

// Codes for a refused or closed launcher connection. They go in log lines; nothing else does.
const (
	codeWrongUser     = "wrong_user"
	codePeerUnknown   = "peer_unknown"
	codeWrongRun      = "wrong_run"
	codeNoRun         = "no_run"
	codeProtocolNewer = "protocol_newer"
	codeBadFrame      = "bad_frame"
	codeTooLarge      = "too_large"
	codeTimeout       = "timeout"
)

// parseHello reads the first frame. It returns the protocol and the run id, or a code.
func parseHello(body []byte) (p int64, run string, code string) {
	v, ok := parseJSON(body)
	if !ok || v.kind != kObject {
		return 0, "", codeBadFrame
	}
	if t, ok := field(&v, "t"); !ok || t != "hello" {
		return 0, "", codeBadFrame
	}
	pv, ok := v.get("p")
	if !ok {
		return 0, "", codeBadFrame
	}
	p, ok = asInt(pv, math.MinInt64, math.MaxInt64)
	if !ok {
		if isDigits(pv) { // a whole number too large to read is newer than any we know
			return 0, "", codeProtocolNewer
		}
		return 0, "", codeBadFrame
	}
	if p > newestProtocol {
		return 0, "", codeProtocolNewer
	}
	if p < 1 {
		return 0, "", codeBadFrame
	}
	rv, ok := v.get("run")
	if !ok {
		return 0, "", codeBadFrame
	}
	if run, ok = asText(rv); !ok || run == "" {
		return 0, "", codeBadFrame
	}
	return p, run, ""
}

func isDigits(v *value) bool {
	if v.kind != kNumber || len(v.raw) == 0 {
		return false
	}
	for _, c := range v.raw {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// field returns a string field of an object.
func field(v *value, key string) (string, bool) {
	f, ok := v.get(key)
	if !ok {
		return "", false
	}
	return asText(f)
}

// parser applies the frames that follow the hello to a private grid.
type parser struct {
	cols, rows int
	grid       []Cell // nil before the first snap
	cur        Cursor
}

// frame applies one frame. publish is true at the end of a batch: the grid is then whole and may
// be shown. code is set when the connection must close.
func (p *parser) frame(body []byte) (publish bool, code string) {
	v, ok := parseJSON(body)
	if !ok || v.kind != kObject {
		return false, codeBadFrame
	}
	t, ok := field(&v, "t")
	if !ok {
		return false, codeBadFrame
	}
	switch t {
	case "snap":
		cols, ok1 := intField(&v, "cols", minCols, maxCols)
		rows, ok2 := intField(&v, "rows", minRows, maxRows)
		if !ok1 || !ok2 {
			return false, codeBadFrame
		}
		p.cols, p.rows = int(cols), int(rows)
		p.grid = make([]Cell, p.cols*p.rows)
		for i := range p.grid {
			p.grid[i] = Blank
		}
	case "upd":
		if p.grid == nil {
			return false, codeBadFrame
		}
	default:
		return false, codeBadFrame
	}
	runs, ok := v.get("runs")
	if !ok || runs.kind != kArray {
		return false, codeBadFrame
	}
	for i := range runs.arr {
		if !p.apply(&runs.arr[i]) {
			return false, codeBadFrame
		}
	}
	cv, ok := v.get("cur")
	if !ok {
		return false, ""
	}
	cur, ok := p.cursor(cv)
	if !ok {
		return false, codeBadFrame
	}
	p.cur = cur
	return true, ""
}

func intField(v *value, key string, lo, hi int64) (int64, bool) {
	f, ok := v.get(key)
	if !ok {
		return 0, false
	}
	return asInt(f, lo, hi)
}

// cursor reads "cur": x and y whole numbers, clamped to the grid, and v a boolean. No other key.
func (p *parser) cursor(v *value) (Cursor, bool) {
	if v.kind != kObject || !onlyKeys(v, "x", "y", "v") || len(v.keys) != 3 {
		return Cursor{}, false
	}
	x, ok1 := intField(v, "x", math.MinInt64, math.MaxInt64)
	y, ok2 := intField(v, "y", math.MinInt64, math.MaxInt64)
	vis, _ := v.get("v")
	if !ok1 || !ok2 || vis.kind != kBool {
		return Cursor{}, false
	}
	return Cursor{
		X: int(min(max(x, 0), int64(p.cols-1))),
		Y: int(min(max(y, 0), int64(p.rows-1))),
		V: vis.b,
	}, true
}

// onlyKeys reports whether every key of v is one of keys.
func onlyKeys(v *value, keys ...string) bool {
	for _, k := range v.keys {
		found := false
		for _, want := range keys {
			if k == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// apply checks one run and writes its cells into the grid. False closes the connection.
func (p *parser) apply(v *value) bool {
	if v.kind != kObject || !onlyKeys(v, "y", "x", "w", "fg", "bg", "b", "u", "r", "t") {
		return false
	}
	y, ok1 := intField(v, "y", 0, int64(p.rows-1))
	x, ok2 := intField(v, "x", 0, int64(p.cols-1))
	w, ok3 := intField(v, "w", 1, 2)
	if !ok1 || !ok2 || !ok3 {
		return false
	}
	style := Cell{W: uint8(w), Fg: -1, Bg: -1}
	var ok bool
	if style.Fg, ok = colourField(v, "fg"); !ok {
		return false
	}
	if style.Bg, ok = colourField(v, "bg"); !ok {
		return false
	}
	if style.B, ok = boolField(v, "b"); !ok {
		return false
	}
	if style.U, ok = boolField(v, "u"); !ok {
		return false
	}
	if style.R, ok = boolField(v, "r"); !ok {
		return false
	}
	tv, found := v.get("t")
	if !found || tv.kind != kArray || len(tv.arr) == 0 || len(tv.arr) > maxRunLen {
		return false
	}
	n := len(tv.arr)
	if w == 1 && int(x)+n > p.cols || w == 2 && int(x)+2*n > p.cols+1 {
		return false
	}
	for i := range tv.arr {
		if tv.arr[i].kind != kString {
			return false
		}
	}
	for i := range tv.arr {
		text, valid := decodeString(tv.arr[i].raw)
		p.put(int(y), int(x)+i*int(w), style, text, valid)
	}
	return true
}

// colourField reads fg or bg: absent is the default colour (-1), else a whole number 0..255.
func colourField(v *value, key string) (int16, bool) {
	f, ok := v.get(key)
	if !ok {
		return -1, true
	}
	n, ok := asInt(f, 0, 255)
	return int16(n), ok
}

// boolField reads b, u or r: absent is false, else true or false.
func boolField(v *value, key string) (bool, bool) {
	f, ok := v.get(key)
	if !ok {
		return false, true
	}
	return f.b, f.kind == kBool
}

// put writes one cell at (y, x) after the cell character rule and the wide-cell rules.
func (p *parser) put(y, x int, style Cell, text string, valid bool) {
	c := style
	if style.W == 2 && x == p.cols-1 { // the right half would fall past the last column
		c.T, c.W = " ", 1
		p.set(y, x, c)
		return
	}
	t, safe := cellRule(text, valid)
	if !safe { // the whole cell becomes spaces of its width, with its style
		c.T, c.W = " ", 1
		for i := 0; i < int(style.W); i++ {
			p.set(y, x+i, c)
		}
		return
	}
	c.T = t
	p.set(y, x, c)
}

// set writes c at (y, x). A wide cell also takes the column to its right. Writing over one half of
// a wide cell turns its other half into Blank.
func (p *parser) set(y, x int, c Cell) {
	row := p.grid[y*p.cols : (y+1)*p.cols]
	p.free(row, x)
	if c.W == 2 {
		p.free(row, x+1)
		row[x], row[x+1] = c, Cell{}
		return
	}
	row[x] = c
}

// free takes column x out of any wide cell it is part of.
func (p *parser) free(row []Cell, x int) {
	switch row[x].W {
	case 0: // a right half: its left half goes
		if x > 0 {
			row[x-1] = Blank
		}
		row[x] = Blank
	case 2: // a left half: its right half goes
		if x+1 < len(row) {
			row[x+1] = Blank
		}
		row[x] = Blank
	}
}

// snapshot copies the grid for a Source.
func (p *parser) snapshot(conn uint64) *Snapshot {
	return &Snapshot{Cols: p.cols, Rows: p.rows, Cells: append([]Cell(nil), p.grid...), Cur: p.cur, Conn: conn}
}

// cellRule is the cell character rule. safe is false when the cell must become spaces: the text
// is not valid UTF-8, or holds a code point of the set (C0, C1, DEL, U+061C, U+200E, U+200F,
// U+2028, U+2029, U+202A–U+202E, U+2066–U+2069). Else the text is one grapheme of at most 32
// bytes and 8 code points, or U+FFFD; "" is a space.
func cellRule(text string, valid bool) (out string, safe bool) {
	if !valid || !utf8.ValidString(text) {
		return "", false
	}
	for _, r := range text {
		if unsafeRune(r) {
			return "", false
		}
	}
	if text == "" {
		return " ", true
	}
	if len(text) > maxCellLen || utf8.RuneCountInString(text) > maxCellCPs {
		return replacement, true
	}
	// The same segmenter as the launcher's emulator, so a cell it drew is one grapheme here too.
	if g := graphemes.FromString(text); !g.Next() || len(g.Value()) != len(text) {
		return replacement, true
	}
	return text, true
}

// unsafeRune is the set of the cell character rule (the same as the launcher's).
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

// cellOK reports whether a published cell passes every rule: tests and the fuzz target use it.
func cellOK(row []Cell, x int) bool {
	c := row[x]
	switch c.W {
	case 0:
		return c == Cell{} && x > 0 && row[x-1].W == 2
	case 1, 2:
		if c.W == 2 && (x+1 >= len(row) || row[x+1] != Cell{}) {
			return false
		}
		if c.Fg < -1 || c.Fg > 255 || c.Bg < -1 || c.Bg > 255 {
			return false
		}
		t, safe := cellRule(c.T, true)
		return safe && t == c.T
	}
	return false
}
