package vectorgen

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/stavhq/stav-agent-connector/internal/screen"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// The screen (WATCH.md § The launcher socket and § The screen). Two parts:
//
//   - parse: the bodies of launcher socket frames (hello first, no length prefix) and the screen the
//     connector keeps after its rules, or the code it closes the connection with. The expected
//     cells are written by hand below; the generator fails when the parser disagrees.
//   - batches: a screen before and after, and the exact inner `screen` frames a viewer gets for it.
//     The generator checks that the frames, read back, draw the screen after.

type screenBody struct {
	Body       string `json:"body,omitempty"`
	BodyBase64 string `json:"body_base64,omitempty"` // when the body is not valid UTF-8
}

type screenCell struct {
	Y  int    `json:"y"`
	X  int    `json:"x"`
	T  string `json:"t"`
	W  uint8  `json:"w"`
	Fg *int16 `json:"fg,omitempty"`
	Bg *int16 `json:"bg,omitempty"`
	B  bool   `json:"b,omitempty"`
	U  bool   `json:"u,omitempty"`
	R  bool   `json:"r,omitempty"`
}

// screenGrid is a whole screen: every cell that is not blank (a space of width 1, no colour, no
// bold, underline or reverse), row by row. The right half of a wide cell is not listed.
type screenGrid struct {
	Cols   int           `json:"cols"`
	Rows   int           `json:"rows"`
	Cursor screen.Cursor `json:"cursor"`
	Cells  []screenCell  `json:"cells"`
}

type screenParse struct {
	Name   string       `json:"name"`
	About  string       `json:"about"`
	Frames []screenBody `json:"frames"`
	Closes string       `json:"closes"` // "": the connection stays open
	Screen *screenGrid  `json:"screen"` // the last screen published; null: none
}

type screenBatch struct {
	Name   string      `json:"name"`
	About  string      `json:"about"`
	Max    int         `json:"max"` // the most bytes in one inner frame
	Snap   bool        `json:"snap"`
	Before *screenGrid `json:"before"` // null for a snapshot
	Inner  []string    `json:"inner"`
	After  *screenGrid `json:"after"` // null: no launcher is connected
}

type screenFile struct {
	About   string        `json:"about"`
	Parse   []screenParse `json:"parse"`
	Batches []screenBatch `json:"batches"`
}

const hello = `{"t":"hello","p":1,"run":"0123456789abcdef0123456789abcdef"}`

// snap is a snap frame of 20x5 with these runs and the cursor at the top left.
func snap(runs string) string {
	return `{"t":"snap","cols":20,"rows":5,"runs":[` + runs + `],"cur":{"x":0,"y":0,"v":true}}`
}

func colour(n int16) *int16 { return &n }

// cells builds hand-written cells of one row, from x on, all with style st.
func cells(y, x int, st screenCell, texts ...string) []screenCell {
	var out []screenCell
	for _, t := range texts {
		c := st
		c.Y, c.X, c.T = y, x, t
		if c.W == 0 {
			c.W = 1
		}
		out = append(out, c)
		x += int(c.W)
	}
	return out
}

var fg2 = screenCell{Fg: colour(2)}

// small is a 20x5 screen with the cursor at the top left.
func small(c ...[]screenCell) *screenGrid {
	g := &screenGrid{Cols: 20, Rows: 5, Cursor: screen.Cursor{V: true}, Cells: []screenCell{}}
	for _, part := range c {
		g.Cells = append(g.Cells, part...)
	}
	return g
}

func spaces(n int) []string { return strings.Split(strings.Repeat(" ", n), "") }

type parseCase struct {
	name, about string
	frames      []string
	closes      string
	want        *screenGrid
}

func parseCases() []parseCase {
	osc52 := "\x1b]52;c;aGVsbG8=\x07"
	var split []string
	for _, r := range osc52 {
		split = append(split, string(r))
	}
	runs := func(t []string, style string) string {
		b, _ := json.Marshal(t)
		return `{"y":0,"x":0,"w":1` + style + `,"t":` + string(b) + `}`
	}
	splitWant := append([]string{" "}, append(split[1:len(split)-1], " ")...)

	full := func() (string, *screenGrid) {
		var rs []string
		g := small()
		for y := 0; y < 5; y++ {
			var row []string
			for x := 0; x < 20; x++ {
				row = append(row, string(`<"\`[(x+y)%3]))
			}
			b, _ := json.Marshal(row)
			rs = append(rs, fmt.Sprintf(`{"y":%d,"x":0,"w":1,"t":%s}`, y, b))
			g.Cells = append(g.Cells, cells(y, 0, screenCell{}, row...)...)
		}
		return strings.Join(rs, ","), g
	}
	fullRuns, fullWant := full()

	cs := []parseCase{
		{"plain", "Cells with a style keep their text and style.",
			[]string{snap(`{"y":0,"x":0,"w":1,"fg":1,"bg":255,"b":true,"u":true,"r":true,"t":["o","k"]}`)}, "",
			small(cells(0, 0, screenCell{Fg: colour(1), Bg: colour(255), B: true, U: true, R: true}, "o", "k"))},
		{"osc52_in_one_cell", "OSC 52 (set the clipboard) in one cell: it holds ESC and BEL, so it becomes a space with its style.",
			[]string{snap(runs([]string{osc52}, `,"fg":2`))}, "", small(cells(0, 0, fg2, " "))},
		{"osc52_one_cell_each", "OSC 52 spread over cells: ESC and BEL become spaces, the rest is plain text that does nothing.",
			[]string{snap(runs(split, `,"fg":2`))}, "", small(cells(0, 0, fg2, splitWant...))},
		{"osc8_link", "OSC 8 (a link) becomes a space.",
			[]string{snap(runs([]string{"\x1b]8;;https://example.com/\x1b\\"}, `,"fg":2`))}, "", small(cells(0, 0, fg2, " "))},
		{"osc0_and_osc2_title", "OSC 0 and OSC 2 (the window title) become spaces.",
			[]string{snap(runs([]string{"\x1b]0;title\x07", "\x1b]2;title\x1b\\"}, `,"fg":2`))}, "", small(cells(0, 0, fg2, " ", " "))},
		{"dcs", "DCS, with ESC P and with the C1 byte, becomes a space.",
			[]string{snap(runs([]string{"\x1bP$q m\x1b\\", "\u0090q\u009c"}, `,"fg":2`))}, "", small(cells(0, 0, fg2, " ", " "))},
		{"da_and_dsr", "Device attribute and status queries become spaces.",
			[]string{snap(runs([]string{"\x1b[c", "\x1b[>c", "\x1b[6n", "\x1b[5n"}, `,"fg":2`))}, "", small(cells(0, 0, fg2, spaces(4)...))},
		{"bidi_marks", "Bidi marks and embeddings become spaces, also next to letters.",
			[]string{snap(runs([]string{"\u200e", "\u200f", "\u061c", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "a\u202eb"}, `,"fg":2`))}, "",
			small(cells(0, 0, fg2, spaces(9)...))},
		{"isolates_and_separators", "Bidi isolates and the line and paragraph separators become spaces.",
			[]string{snap(runs([]string{"\u2066", "\u2067", "\u2068", "\u2069", "\u2028", "\u2029"}, `,"fg":2`))}, "", small(cells(0, 0, fg2, spaces(6)...))},
		{"c1_and_del", "C1 controls and DEL become spaces.",
			[]string{snap(runs([]string{"\u0085", "\u009b", "\u009d", "\x7f", "\t", "\n"}, `,"fg":2`))}, "", small(cells(0, 0, fg2, spaces(6)...))},
		{"zwj_family", "An emoji ZWJ sequence is one grapheme: it is the same after the rule.",
			[]string{snap(`{"y":0,"x":0,"w":2,"t":["👨\u200d👩\u200d👧"]}`)}, "", small(cells(0, 0, screenCell{W: 2}, "👨\u200d👩\u200d👧"))},
		{"zwj_between_letters", "a ZWJ b is two graphemes in one cell: it becomes U+FFFD.",
			[]string{snap(runs([]string{"a\u200db"}, ""))}, "", small(cells(0, 0, screenCell{}, "�"))},
		{"zalgo", "A letter with 8 combining marks is 9 code points: U+FFFD. With 7 it is 8 and stays.",
			[]string{snap(runs([]string{"e" + strings.Repeat("\u0301", 8), "e" + strings.Repeat("\u0301", 7)}, ""))}, "",
			small(cells(0, 0, screenCell{}, "�", "e"+strings.Repeat("\u0301", 7)))},
		{"devanagari_conjunct", "A conjunct (KA, VIRAMA, SSA) is one grapheme, as the launcher's emulator draws it: it stays.",
			[]string{snap(runs([]string{"\u0915\u094d\u0937"}, ""))}, "", small(cells(0, 0, screenCell{}, "\u0915\u094d\u0937"))},
		{"lone_combining_mark", "A combining mark alone is one grapheme: it stays.",
			[]string{snap(runs([]string{"\u0301"}, ""))}, "", small(cells(0, 0, screenCell{}, "\u0301"))},
		{"hangul_filler", "U+115F stays: it is not in the set.",
			[]string{snap(runs([]string{"\u115f"}, ""))}, "", small(cells(0, 0, screenCell{}, "\u115f"))},
		{"empty_text", "An empty cell is a space.",
			[]string{snap(runs([]string{""}, `,"fg":2`))}, "", small(cells(0, 0, fg2, " "))},
		{"lone_surrogate", "An escaped lone surrogate is not text: the cell becomes a space.",
			[]string{snap(`{"y":0,"x":0,"w":1,"fg":2,"t":["\ud800"]}`)}, "", small(cells(0, 0, fg2, " "))},
		{"invalid_utf8", "Bytes that are not UTF-8 in a cell: the cell becomes a space.",
			[]string{snap(`{"y":0,"x":0,"w":1,"fg":2,"t":["a` + "\xff" + `"]}`)}, "", small(cells(0, 0, fg2, " "))},
		{"unsafe_wide_cell", "A wide cell that breaks the rule becomes two spaces of width 1 with its style.",
			[]string{snap(`{"y":0,"x":0,"w":2,"fg":2,"t":["\u001b"]}`)}, "", small(cells(0, 0, fg2, " ", " "))},
		{"wide_cell_in_last_column", "A wide cell in the last column would end past it: one space of width 1 with its style.",
			[]string{snap(`{"y":1,"x":19,"w":2,"fg":3,"t":["日"]}`)}, "", small(cells(1, 19, screenCell{Fg: colour(3)}, " "))},
		{"wide_cell_half_overwritten", "Writing over one half of a wide cell turns its other half into a blank cell.",
			[]string{snap(`{"y":0,"x":2,"w":2,"t":["日","本"]},{"y":0,"x":3,"w":1,"t":["x"]},{"y":0,"x":5,"w":1,"t":["y"]}`)}, "",
			small(cells(0, 3, screenCell{}, "x"), cells(0, 5, screenCell{}, "y"))},
		{"full_screen_of_quotes", `A screen full of <, " and \.`, []string{snap(fullRuns)}, "", fullWant},
		{"cursor_clamped", "The cursor is moved onto the grid.",
			[]string{`{"t":"snap","cols":20,"rows":5,"runs":[],"cur":{"x":500,"y":-3,"v":false}}`}, "",
			&screenGrid{Cols: 20, Rows: 5, Cursor: screen.Cursor{X: 19, Y: 0, V: false}, Cells: []screenCell{}}},
		{"batch_over_two_frames", "A snap without cur goes on in the next frame; the screen shows at the frame with cur.",
			[]string{`{"t":"snap","cols":20,"rows":5,"runs":[{"y":0,"x":0,"w":1,"t":["a"]}]}`, `{"t":"upd","runs":[{"y":0,"x":1,"w":1,"t":["b"]}],"cur":{"x":2,"y":0,"v":true}}`}, "",
			&screenGrid{Cols: 20, Rows: 5, Cursor: screen.Cursor{X: 2, V: true}, Cells: cells(0, 0, screenCell{}, "a", "b")}},
		{"batch_not_finished", "A batch without cur is never shown.",
			[]string{`{"t":"snap","cols":20,"rows":5,"runs":[{"y":0,"x":0,"w":1,"t":["a"]}]}`}, "", nil},
		{"new_size", "A snap of another size starts again from blank cells.",
			[]string{snap(runs([]string{"a"}, "")), `{"t":"snap","cols":30,"rows":6,"runs":[{"y":5,"x":29,"w":1,"t":["b"]}],"cur":{"x":0,"y":0,"v":true}}`}, "",
			&screenGrid{Cols: 30, Rows: 6, Cursor: screen.Cursor{V: true}, Cells: cells(5, 29, screenCell{}, "b")}},
		{"unknown_key_skipped", "An unknown key at the top of a frame is skipped.",
			[]string{`{"t":"snap","cols":20,"rows":5,"later":{"x":[1]},"runs":[],"cur":{"x":0,"y":0,"v":true}}`}, "", small()},
	}
	for _, bad := range []struct{ name, about, frame string }{
		{"fg_text", `fg "1;5" is not a number`, snap(`{"y":0,"x":0,"w":1,"fg":"1;5","t":["a"]}`)},
		{"fg_256", "fg 256 is out of range", snap(`{"y":0,"x":0,"w":1,"fg":256,"t":["a"]}`)},
		{"fg_negative", "fg -1 is out of range", snap(`{"y":0,"x":0,"w":1,"fg":-1,"t":["a"]}`)},
		{"fg_fraction", "fg 3.5 is not whole", snap(`{"y":0,"x":0,"w":1,"fg":3.5,"t":["a"]}`)},
		{"fg_exponent", "fg 1e2 has an exponent", snap(`{"y":0,"x":0,"w":1,"fg":1e2,"t":["a"]}`)},
		{"fg_null", "fg null", snap(`{"y":0,"x":0,"w":1,"fg":null,"t":["a"]}`)},
		{"bg_string", `bg "red"`, snap(`{"y":0,"x":0,"w":1,"bg":"red","t":["a"]}`)},
		{"bold_number", "b 1 is not a boolean", snap(`{"y":0,"x":0,"w":1,"b":1,"t":["a"]}`)},
		{"w_three", "w 3", snap(`{"y":0,"x":0,"w":3,"t":["a"]}`)},
		{"run_past_the_row", "a run that ends past the last column", snap(`{"y":0,"x":18,"w":1,"t":["a","b","c"]}`)},
		{"row_off_the_grid", "y 5 on a grid of 5 rows", snap(`{"y":5,"x":0,"w":1,"t":["a"]}`)},
		{"empty_run", "a run with no cells", snap(`{"y":0,"x":0,"w":1,"t":[]}`)},
		{"cell_not_text", "a cell that is a number", snap(`{"y":0,"x":0,"w":1,"t":[1]}`)},
		{"size_too_small", "19 columns", `{"t":"snap","cols":19,"rows":5,"runs":[],"cur":{"x":0,"y":0,"v":true}}`},
		{"cursor_without_v", "cur without v", `{"t":"snap","cols":20,"rows":5,"runs":[],"cur":{"x":0,"y":0}}`},
		{"unknown_type", "an unknown t", `{"t":"paste","runs":[]}`},
	} {
		cs = append(cs, parseCase{"refused_" + bad.name, "Refused, " + bad.about + ": the connection closes and nothing is shown.",
			[]string{bad.frame}, "bad_frame", nil})
	}
	cs = append(cs,
		parseCase{"refused_update_before_snap", "An upd before the first snap closes the connection.",
			[]string{`{"t":"upd","runs":[],"cur":{"x":0,"y":0,"v":true}}`}, "bad_frame", nil},
		parseCase{"refused_after_a_screen", "A bad frame after a screen was shown: the connection closes, the shown screen was whole.",
			[]string{snap(runs([]string{"a"}, "")), `{"t":"upd","runs":[{"y":0,"x":1,"w":1,"t":["b"]},{"y":0,"x":0,"w":1,"fg":256,"t":["c"]}],"cur":{"x":0,"y":0,"v":true}}`},
			"bad_frame", small(cells(0, 0, screenCell{}, "a"))},
	)
	for i := range cs {
		cs[i].frames = append([]string{hello}, cs[i].frames...)
	}
	cs = append(cs,
		parseCase{"hello_newer_protocol", "A hello with a protocol newer than the connector knows is refused.",
			[]string{`{"t":"hello","p":2,"run":"0123456789abcdef0123456789abcdef"}`, snap("")}, "protocol_newer", nil},
		parseCase{"hello_protocol_not_whole", "p 1.0 is not a whole number.",
			[]string{`{"t":"hello","p":1.0,"run":"0123456789abcdef0123456789abcdef"}`, snap("")}, "bad_frame", nil},
	)
	return cs
}

// grid writes a screen in the vectors' form.
func grid(s *screen.Snapshot) *screenGrid {
	if s == nil {
		return nil
	}
	g := &screenGrid{Cols: s.Cols, Rows: s.Rows, Cursor: s.Cur, Cells: []screenCell{}}
	for i, c := range s.Cells {
		if c == screen.Blank || c.W == 0 {
			continue
		}
		sc := screenCell{Y: i / s.Cols, X: i % s.Cols, T: c.T, W: c.W, B: c.B, U: c.U, R: c.R}
		if c.Fg >= 0 {
			sc.Fg = colour(c.Fg)
		}
		if c.Bg >= 0 {
			sc.Bg = colour(c.Bg)
		}
		g.Cells = append(g.Cells, sc)
	}
	return g
}

func bodies(frames []string) [][]byte {
	out := make([][]byte, len(frames))
	for i, f := range frames {
		out[i] = []byte(f)
	}
	return out
}

func screenParses() ([]screenParse, error) {
	var out []screenParse
	for _, c := range parseCases() {
		last, code := screen.Replay(bodies(c.frames))
		got := grid(last)
		if code != c.closes || !sameJSON(got, c.want) {
			return nil, fmt.Errorf("screens %s: the parser gives %q %s, by hand %q %s", c.name, code, mustJSON(got), c.closes, mustJSON(c.want))
		}
		p := screenParse{Name: c.name, About: c.about, Closes: c.closes, Screen: c.want}
		for _, f := range c.frames {
			if utf8.ValidString(f) {
				p.Frames = append(p.Frames, screenBody{Body: f})
			} else {
				p.Frames = append(p.Frames, screenBody{BodyBase64: base64.StdEncoding.EncodeToString([]byte(f))})
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func sameJSON(a, b any) bool { return mustJSON(a) == mustJSON(b) }

// replay draws a screen from launcher bodies; it must stay open and show something.
func replay(frames []string) (*screen.Snapshot, error) {
	s, code := screen.Replay(bodies(append([]string{hello}, frames...)))
	if code != "" || s == nil {
		return nil, fmt.Errorf("replay: %q", code)
	}
	return s, nil
}

// back turns inner `screen` frames into launcher frames, to check that they draw the screen after.
func back(inner [][]byte) ([]string, error) {
	var out []string
	for _, raw := range inner {
		var f map[string]json.RawMessage
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, err
		}
		if string(f["t"]) != `"screen"` {
			return nil, fmt.Errorf("not a screen frame: %s", raw)
		}
		if _, ok := f["snap"]; ok {
			f["t"] = json.RawMessage(`"snap"`)
			delete(f, "snap")
		} else {
			f["t"] = json.RawMessage(`"upd"`)
		}
		b, err := json.Marshal(f)
		if err != nil {
			return nil, err
		}
		out = append(out, string(b))
	}
	return out, nil
}

func screenBatches() ([]screenBatch, error) {
	base := []string{snap(`{"y":0,"x":0,"w":1,"fg":1,"b":true,"t":["$"," ","l","s"]},` +
		`{"y":1,"x":0,"w":2,"t":["日","本"]},{"y":1,"x":4,"w":1,"t":["<","\"","\\","&"]},` +
		`{"y":4,"x":19,"w":1,"bg":4,"r":true,"t":["█"]}`)}
	changed := append(append([]string{}, base...),
		`{"t":"upd","runs":[{"y":0,"x":4,"w":1,"t":["-","l"]},{"y":1,"x":2,"w":1,"u":true,"t":["x"]}],"cur":{"x":6,"y":0,"v":true}}`)
	moved := append(append([]string{}, base...), `{"t":"upd","runs":[],"cur":{"x":3,"y":2,"v":false}}`)
	var big []string
	for y := 0; y < 24; y++ {
		row := make([]string, 0, 80)
		for x := 0; x < 80; x++ {
			row = append(row, string(`<"\`[(x+y)%3]))
		}
		for x := 0; x < 80; x += 64 {
			b, _ := json.Marshal(row[x:min(x+64, 80)])
			big = append(big, fmt.Sprintf(`{"y":%d,"x":%d,"w":1,"fg":%d,"t":%s}`, y, x, y%8, b))
		}
	}
	bigSnap := []string{`{"t":"snap","cols":80,"rows":24,"runs":[` + strings.Join(big, ",") + `],"cur":{"x":0,"y":23,"v":true}}`}

	maxFrame := watchwire.MaxInner - 4096
	type spec struct {
		name, about    string
		max            int
		before, after  []string // launcher frames; before nil: a snapshot
		afterIsNothing bool
	}
	var out []screenBatch
	for _, s := range []spec{
		{"snapshot", "A viewer that turns the screen on gets the whole screen in one frame.", maxFrame, nil, base, false},
		{"update", "Then only the cells that changed, and the cursor.", maxFrame, base, changed, false},
		{"update_cursor_only", "Only the cursor moved: one frame with no runs.", maxFrame, base, moved, false},
		{"snapshot_in_several_frames", "A large screen with frames of at most 4,096 bytes: the first has snap, the last the cursor.", 4096, nil, bigSnap, false},
		{"no_launcher", "No launcher is connected.", maxFrame, nil, nil, true},
	} {
		b := screenBatch{Name: s.name, About: s.about, Max: s.max, Snap: s.before == nil && !s.afterIsNothing}
		if s.afterIsNothing {
			b.Inner = []string{string(screen.None)}
			out = append(out, b)
			continue
		}
		after, err := replay(s.after)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		var prev *screen.Snapshot
		if s.before != nil {
			if prev, err = replay(s.before); err != nil {
				return nil, fmt.Errorf("%s: %w", s.name, err)
			}
			b.Before = grid(prev)
		}
		inner := screen.Frames(screen.Diff(prev, after), b.Snap, after.Cols, after.Rows, after.Cur, s.max)
		for _, f := range inner {
			if len(f) > s.max {
				return nil, fmt.Errorf("%s: a frame of %d bytes", s.name, len(f))
			}
			b.Inner = append(b.Inner, string(f))
		}
		b.After = grid(after)
		// The frames, read back as launcher frames on top of the screen before, draw the screen after.
		again, err := back(inner)
		if err != nil {
			return nil, err
		}
		start := []string{}
		if s.before != nil {
			start = s.before
		}
		drawn, err := replay(append(append([]string{}, start...), again...))
		if err != nil || !sameJSON(grid(drawn), b.After) {
			return nil, fmt.Errorf("%s: the frames do not draw the screen after (%v)", s.name, err)
		}
		out = append(out, b)
	}
	if n := len(out[3].Inner); n < 3 {
		return nil, fmt.Errorf("snapshot_in_several_frames: %d frames", n)
	}
	return out, nil
}

func screens() (screenFile, error) {
	f := screenFile{About: "The harness's terminal screen. parse: launcher socket frame bodies (hello first, without the 4-byte length) " +
		"and the screen the connector keeps after its rules, or the code it closes with. batches: the inner screen frames a viewer gets " +
		"for a screen before and after. A grid lists every cell that is not a blank (a space of width 1 with no style); " +
		"the right half of a wide cell is not listed."}
	var err error
	if f.Parse, err = screenParses(); err != nil {
		return f, err
	}
	f.Batches, err = screenBatches()
	return f, err
}
