package screen

import (
	"fmt"
	"strings"
	"testing"
)

// The cell character rule, with the vectors of the P4c plan.
func TestCellRule(t *testing.T) {
	zalgo := "e" + strings.Repeat("́", 8) // 9 code points, one grapheme
	cases := []struct {
		name, in, out string
		valid, safe   bool
	}{
		{"plain", "a", "a", true, true},
		{"empty is a space", "", " ", true, true},
		{"less than", "<", "<", true, true},
		{"quote", `"`, `"`, true, true},
		{"backslash", `\`, `\`, true, true},
		{"OSC 52", "\x1b]52;c;?\x07", "", true, false},
		{"OSC 8", "\x1b]8;;https://example.com\x1b\\", "", true, false},
		{"OSC 0", "\x1b]0;title\x07", "", true, false},
		{"OSC 2", "\x1b]2;title\x1b\\", "", true, false},
		{"DCS", "\x1bP+q544e\x1b\\", "", true, false},
		{"DA", "\x1b[c", "", true, false},
		{"DSR", "\x1b[6n", "", true, false},
		{"C1 CSI", "\u009b", "", true, false},
		{"C1 NEL", "\u0085", "", true, false},
		{"DEL", "\x7f", "", true, false},
		{"newline", "\n", "", true, false},
		{"tab", "\t", "", true, false},
		{"LRM", "‎", "", true, false},
		{"RLM", "‏", "", true, false},
		{"ALM", "a؜", "", true, false},
		{"line separator", " ", "", true, false},
		{"paragraph separator", " ", "", true, false},
		{"RLO", "a‮", "", true, false},
		{"LRE", "‪", "", true, false},
		{"isolate LRI", "⁦", "", true, false},
		{"isolate PDI", "⁩", "", true, false},
		{"ZWJ family stays", "👨‍👩‍👧‍👦", "👨‍👩‍👧‍👦", true, true},
		// "a‍b" is two graphemes: "a‍" and "b".
		{"a ZWJ b", "a‍b", replacement, true, true},
		{"Zalgo", zalgo, replacement, true, true},
		{"Devanagari conjunct", "\u0915\u094d\u0937", "\u0915\u094d\u0937", true, true},
		{"8 code points", "e" + strings.Repeat("́", 7), "e" + strings.Repeat("́", 7), true, true},
		{"lone combining mark", "́", "́", true, true},
		{"U+115F", "ᅟ", "ᅟ", true, true},
		{"two letters", "ab", replacement, true, true},
		{"33 bytes", strings.Repeat("́", 11), replacement, true, true},
		{"flag", "🇳🇴", "🇳🇴", true, true},
		{"wide", "日", "日", true, true},
		{"replacement char", replacement, replacement, true, true},
		{"invalid UTF-8", "\xff", "", false, false},
		{"invalid bytes with valid set", "a\xc0", "", true, false},
	}
	for _, c := range cases {
		out, safe := cellRule(c.in, c.valid)
		if out != c.out || safe != c.safe {
			t.Errorf("%s: cellRule(%q) = %q, %v; want %q, %v", c.name, c.in, out, safe, c.out, c.safe)
		}
	}
}

// frameOf builds a frame body by hand, so tests can write what a launcher never would.
func snapBody(cols, rows int, runs string, cur string) string {
	b := fmt.Sprintf(`{"t":"snap","cols":%d,"rows":%d,"runs":[%s]`, cols, rows, runs)
	if cur != "" {
		b += `,"cur":` + cur
	}
	return b + "}"
}

func updBody(runs string, cur string) string {
	b := `{"t":"upd","runs":[` + runs + `]`
	if cur != "" {
		b += `,"cur":` + cur
	}
	return b + "}"
}

const okCur = `{"x":0,"y":0,"v":true}`

func mustFrame(t *testing.T, p *parser, body string) bool {
	t.Helper()
	pub, code := p.frame([]byte(body))
	if code != "" {
		t.Fatalf("frame %s: code %s", body, code)
	}
	return pub
}

func checkGrid(t *testing.T, p *parser) {
	t.Helper()
	if len(p.grid) != p.cols*p.rows {
		t.Fatalf("grid has %d cells, want %d", len(p.grid), p.cols*p.rows)
	}
	for y := 0; y < p.rows; y++ {
		row := p.grid[y*p.cols : (y+1)*p.cols]
		for x := range row {
			if !cellOK(row, x) {
				t.Fatalf("cell (%d,%d) %+v breaks a rule", x, y, row[x])
			}
		}
	}
}

func TestParserBatches(t *testing.T) {
	var p parser
	if pub, code := p.frame([]byte(updBody(``, okCur))); pub || code != codeBadFrame {
		t.Fatalf("upd before snap: %v %q", pub, code)
	}
	p = parser{}
	if mustFrame(t, &p, snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["a","b"]}`, "")) {
		t.Fatal("a snap without cur published")
	}
	if mustFrame(t, &p, updBody(`{"y":1,"x":2,"w":1,"fg":3,"b":true,"t":["c"]}`, "")) {
		t.Fatal("an upd without cur published")
	}
	if !mustFrame(t, &p, updBody(``, `{"x":500,"y":-3,"v":false}`)) {
		t.Fatal("the end of the batch did not publish")
	}
	s := p.snapshot(7)
	if s.Cols != 20 || s.Rows != 5 || s.Conn != 7 || s.Cur != (Cursor{X: 19, Y: 0, V: false}) {
		t.Fatalf("snapshot %+v", s)
	}
	if s.Cells[0].T != "a" || s.Cells[1].T != "b" || s.Cells[2] != Blank ||
		s.Cells[22] != (Cell{T: "c", W: 1, Fg: 3, Bg: -1, B: true}) {
		t.Fatalf("cells %+v %+v %+v", s.Cells[0], s.Cells[1], s.Cells[22])
	}
	// The snapshot is a copy: the next batch does not change it.
	mustFrame(t, &p, updBody(`{"y":0,"x":0,"w":1,"t":["z"]}`, okCur))
	if s.Cells[0].T != "a" {
		t.Fatal("a published snapshot changed")
	}
	// A snap with another size starts a new blank grid.
	mustFrame(t, &p, snapBody(30, 6, ``, okCur))
	if p.cols != 30 || p.rows != 6 || p.grid[0] != Blank {
		t.Fatalf("new size %dx%d %+v", p.cols, p.rows, p.grid[0])
	}
	checkGrid(t, &p)
}

func TestParserRefuses(t *testing.T) {
	run := func(fields string) string { return snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["a"]`+fields+`}`, okCur) }
	cases := map[string]string{
		"not JSON":           `{"t":"snap"`,
		"not an object":      `[]`,
		"unknown t":          `{"t":"bell","runs":[]}`,
		"t not a string":     `{"t":1,"runs":[]}`,
		"no runs":            `{"t":"snap","cols":20,"rows":5,"cur":` + okCur + `}`,
		"runs not a list":    `{"t":"snap","cols":20,"rows":5,"runs":{},"cur":` + okCur + `}`,
		"cols too small":     snapBody(19, 5, ``, okCur),
		"cols too large":     snapBody(201, 5, ``, okCur),
		"rows too small":     snapBody(20, 4, ``, okCur),
		"rows too large":     snapBody(20, 61, ``, okCur),
		"cols a fraction":    `{"t":"snap","cols":20.0,"rows":5,"runs":[]}`,
		"duplicate key":      `{"t":"snap","t":"snap","cols":20,"rows":5,"runs":[]}`,
		"fg 1;5":             run(`,"fg":"1;5"`),
		"fg 256":             run(`,"fg":256`),
		"fg -1":              run(`,"fg":-1`),
		"fg 3.5":             run(`,"fg":3.5`),
		"fg 1e2":             run(`,"fg":1e2`),
		"fg null":            run(`,"fg":null`),
		"fg a string":        run(`,"fg":"3"`),
		"bg null":            run(`,"bg":null`),
		"b a string":         run(`,"b":"true"`),
		"u null":             run(`,"u":null`),
		"r 1":                run(`,"r":1`),
		"unknown run key":    run(`,"blink":true`),
		"y out":              snapBody(20, 5, `{"y":5,"x":0,"w":1,"t":["a"]}`, okCur),
		"y negative":         snapBody(20, 5, `{"y":-1,"x":0,"w":1,"t":["a"]}`, okCur),
		"x out":              snapBody(20, 5, `{"y":0,"x":20,"w":1,"t":["a"]}`, okCur),
		"w 0":                snapBody(20, 5, `{"y":0,"x":0,"w":0,"t":["a"]}`, okCur),
		"w 3":                snapBody(20, 5, `{"y":0,"x":0,"w":3,"t":["a"]}`, okCur),
		"w missing":          snapBody(20, 5, `{"y":0,"x":0,"t":["a"]}`, okCur),
		"run past the end":   snapBody(20, 5, `{"y":0,"x":19,"w":1,"t":["a","b"]}`, okCur),
		"wide past the end":  snapBody(20, 5, `{"y":0,"x":18,"w":2,"t":["a","b"]}`, okCur),
		"t empty":            snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":[]}`, okCur),
		"t missing":          snapBody(20, 5, `{"y":0,"x":0,"w":1}`, okCur),
		"t not strings":      snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":[1]}`, okCur),
		"t null":             snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":[null]}`, okCur),
		"t 65 cells":         snapBody(200, 5, `{"y":0,"x":0,"w":1,"t":[`+strings.Repeat(`"a",`, 64)+`"a"]}`, okCur),
		"cur no v":           snapBody(20, 5, ``, `{"x":0,"y":0}`),
		"cur v null":         snapBody(20, 5, ``, `{"x":0,"y":0,"v":null}`),
		"cur v 1":            snapBody(20, 5, ``, `{"x":0,"y":0,"v":1}`),
		"cur x fraction":     snapBody(20, 5, ``, `{"x":1.0,"y":0,"v":true}`),
		"cur x huge":         snapBody(20, 5, ``, `{"x":`+strings.Repeat("9", 5000)+`,"y":0,"v":true}`),
		"cur extra key":      snapBody(20, 5, ``, `{"x":0,"y":0,"v":true,"blink":true}`),
		"cur null":           snapBody(20, 5, ``, `null`),
		"raw control in str": snapBody(20, 5, "{\"y\":0,\"x\":0,\"w\":1,\"t\":[\"\x1b\"]}", okCur),
		"bad escape":         snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["\q"]}`, okCur),
		"trailing bytes":     snapBody(20, 5, ``, okCur) + ` x`,
		"65 keys":            `{"t":"snap","cols":20,"rows":5,"runs":[]` + manyKeys(62) + `}`,
		"too deep":           `{"t":"snap","cols":20,"rows":5,"runs":[],"x":[[[[[[[[[]]]]]]]]]}`,
	}
	for name, body := range cases {
		var p parser
		pub, code := p.frame([]byte(body))
		if pub || code != codeBadFrame {
			t.Errorf("%s: publish %v, code %q", name, pub, code)
		}
	}
	// What is allowed: an unknown top-level key, the colour bounds, false booleans.
	var p parser
	if !mustFrame(t, &p, `{"t":"snap","future":{"a":[1]},"cols":20,"rows":5,"runs":[{"y":0,"x":0,"w":1,"fg":0,"bg":255,"b":false,"t":["a"]}],"cur":`+okCur+`}`) {
		t.Fatal("no publish")
	}
	if p.grid[0] != (Cell{T: "a", W: 1, Fg: 0, Bg: 255}) {
		t.Fatalf("cell %+v", p.grid[0])
	}
}

func TestParseHello(t *testing.T) {
	cases := []struct {
		body, run, code string
	}{
		{`{"t":"hello","p":1,"run":"r-1"}`, "r-1", ""},
		{`{"t":"hello","p":1,"run":"r-1","later":true}`, "r-1", ""},
		{`{"t":"hello","p":2,"run":"r-1"}`, "", codeProtocolNewer},
		{`{"t":"hello","p":99999999999999999999999,"run":"r-1"}`, "", codeProtocolNewer},
		{`{"t":"hello","p":0,"run":"r-1"}`, "", codeBadFrame},
		{`{"t":"hello","p":-1,"run":"r-1"}`, "", codeBadFrame},
		{`{"t":"hello","p":1.0,"run":"r-1"}`, "", codeBadFrame},
		{`{"t":"hello","p":"1","run":"r-1"}`, "", codeBadFrame},
		{`{"t":"hello","run":"r-1"}`, "", codeBadFrame},
		{`{"t":"hello","p":1}`, "", codeBadFrame},
		{`{"t":"hello","p":1,"run":""}`, "", codeBadFrame},
		{`{"t":"hello","p":1,"run":7}`, "", codeBadFrame},
		{`{"t":"snap","p":1,"run":"r-1"}`, "", codeBadFrame},
		{`{"t":"hello","p":1,"run":"\ud800"}`, "", codeBadFrame},
		{`not json`, "", codeBadFrame},
	}
	for _, c := range cases {
		_, run, code := parseHello([]byte(c.body))
		if run != c.run || code != c.code {
			t.Errorf("parseHello(%s) = %q, %q; want %q, %q", c.body, run, code, c.run, c.code)
		}
	}
}

// The wide-cell rules: the last column, and writing over one half of a wide cell.
func TestParserWideCells(t *testing.T) {
	var p parser
	mustFrame(t, &p, snapBody(20, 5, `{"y":0,"x":19,"w":2,"fg":4,"t":["日"]},{"y":1,"x":17,"w":2,"t":["日","本"]}`, okCur))
	if p.grid[19] != (Cell{T: " ", W: 1, Fg: 4, Bg: -1}) {
		t.Fatalf("w=2 in the last column: %+v", p.grid[19])
	}
	if r := p.grid[20:40]; r[17].T != "日" || r[18] != (Cell{}) || r[19] != (Cell{T: " ", W: 1, Fg: -1, Bg: -1}) {
		t.Fatalf("row 1 end %+v", r[17:])
	}
	checkGrid(t, &p)

	p = parser{}
	mustFrame(t, &p, snapBody(20, 5, `{"y":0,"x":2,"w":2,"t":["日"]},{"y":0,"x":6,"w":2,"t":["本"]}`, okCur))
	mustFrame(t, &p, updBody(`{"y":0,"x":3,"w":1,"t":["a"]},{"y":0,"x":6,"w":1,"t":["b"]}`, okCur))
	if p.grid[2] != Blank || p.grid[3].T != "a" || p.grid[6].T != "b" || p.grid[7] != Blank {
		t.Fatalf("halves %+v", p.grid[:8])
	}
	checkGrid(t, &p)

	// A wide cell over the right half of another, and over the left half of a third.
	p = parser{}
	mustFrame(t, &p, snapBody(20, 5, `{"y":0,"x":0,"w":2,"t":["日","本","語"]}`, okCur))
	mustFrame(t, &p, updBody(`{"y":0,"x":1,"w":2,"t":["中"]}`, okCur))
	if p.grid[0] != Blank || p.grid[1].T != "中" || p.grid[2] != (Cell{}) || p.grid[3] != Blank || p.grid[4].T != "語" {
		t.Fatalf("overlap %+v", p.grid[:6])
	}
	checkGrid(t, &p)

	// An unsafe wide cell becomes two spaces with its style; so does invalid UTF-8 and a lone
	// surrogate.
	p = parser{}
	mustFrame(t, &p, snapBody(20, 5, `{"y":0,"x":0,"w":2,"r":true,"t":["‮","\ud800"]},{"y":1,"x":0,"w":1,"t":["`+"\xff"+`"]}`, okCur))
	sp := Cell{T: " ", W: 1, Fg: -1, Bg: -1, R: true}
	if p.grid[0] != sp || p.grid[1] != sp || p.grid[2] != sp || p.grid[3] != sp || p.grid[20] != Blank {
		t.Fatalf("unsafe wide %+v / %+v", p.grid[:4], p.grid[20])
	}
	checkGrid(t, &p)
}

// The plan's vectors, through the whole frame path: control sequences become spaces, the ZWJ
// family stays.
func TestParserVectors(t *testing.T) {
	cells := []struct{ json, want string }{
		{`"\u001b]52;c;?\u0007"`, " "},
		{`"\u001b]8;;https://example.com\u001b\\"`, " "},
		{`"\u001b]0;t\u0007"`, " "},
		{`"\u001bP+q\u001b\\"`, " "},
		{`"\u001b[c"`, " "},
		{`"\u001b[6n"`, " "},
		{`"‮"`, " "},
		{`"⁦"`, " "},
		{`"\u0085"`, " "},
		{`"👨‍👩‍👧‍👦"`, "👨‍👩‍👧‍👦"},
		{`"a‍b"`, replacement},
		{`"é́́́́́́́"`, replacement},
		{`"́"`, "́"},
		{`"ᅟ"`, "ᅟ"},
		{`"<"`, "<"},
		{`"\""`, `"`},
		{`"\\"`, `\`},
		{`""`, " "},
	}
	var list []string
	for _, c := range cells {
		list = append(list, c.json)
	}
	var p parser
	mustFrame(t, &p, snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":[`+strings.Join(list, ",")+`]}`, okCur))
	for i, c := range cells {
		if p.grid[i].T != c.want || p.grid[i].W != 1 {
			t.Errorf("cell %d %s: %+v, want %q", i, c.json, p.grid[i], c.want)
		}
	}
	checkGrid(t, &p)
}

// A full 200x60 screen of the characters JSON escapes, as the launcher splits it over frames.
func TestParserFullScreenOfEscapes(t *testing.T) {
	cols, rows := 200, 60
	chars := []string{`"<"`, `"\""`, `"\\"`}
	var bodies []string
	var runs []string
	size := 0
	flush := func(first, last bool) {
		cur := ""
		if last {
			cur = okCur
		}
		if first {
			bodies = append(bodies, snapBody(cols, rows, strings.Join(runs, ","), cur))
		} else {
			bodies = append(bodies, updBody(strings.Join(runs, ","), cur))
		}
		runs, size = nil, 0
	}
	for y := 0; y < rows; y++ {
		for x := 0; x < cols; x += 50 {
			var ts []string
			for i := 0; i < 50; i++ {
				ts = append(ts, chars[(x+i+y)%3])
			}
			r := fmt.Sprintf(`{"y":%d,"x":%d,"w":1,"t":[%s]}`, y, x, strings.Join(ts, ","))
			if size+len(r) > maxBody-1024 {
				flush(len(bodies) == 0, false)
			}
			runs = append(runs, r)
			size += len(r) + 1
		}
	}
	flush(len(bodies) == 0, true)
	if len(bodies) < 2 {
		t.Fatalf("expected the screen to need several frames, got %d", len(bodies))
	}
	var p parser
	for i, b := range bodies {
		if len(b) > maxBody {
			t.Fatalf("frame %d is %d bytes", i, len(b))
		}
		if pub := mustFrame(t, &p, b); pub != (i == len(bodies)-1) {
			t.Fatalf("frame %d published %v", i, pub)
		}
	}
	want := []string{"<", `"`, `\`}
	for y := 0; y < rows; y++ {
		for x := 0; x < cols; x++ {
			if got := p.grid[y*cols+x].T; got != want[(x+y)%3] {
				t.Fatalf("(%d,%d) = %q", x, y, got)
			}
		}
	}
}

func TestMeter(t *testing.T) {
	var m meter
	t0 := testTime
	for i := 0; i < maxFramesPerSecond; i++ {
		if w := m.take(t0, 10); w != 0 {
			t.Fatalf("frame %d waits %v", i, w)
		}
	}
	if w := m.take(t0, 10); w != window {
		t.Fatalf("frame 21 waits %v", w)
	}
	if w := m.take(t0.Add(window), 10); w != 0 {
		t.Fatalf("after a second: %v", w)
	}
	var b meter
	for i := 0; i < 10; i++ {
		if w := b.take(t0, maxFrame); w != 0 {
			t.Fatalf("big frame %d waits %v", i, w)
		}
	}
	if w := b.take(t0.Add(window/2), maxFrame); w != window/2 {
		t.Fatalf("over 512 KiB waits %v", w)
	}
}

func manyKeys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `,"k%d":0`, i)
	}
	return b.String()
}
