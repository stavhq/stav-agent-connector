//go:build unix

package watch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/screen"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// --- screens for the tests ---

// graphemes are cells that are hard to encode: one valid grapheme each, as large as a cell may be,
// or a character JSON escapes, or one an HTML escape would change.
var graphemes = []struct {
	t string
	w uint8
}{
	{`"`, 1},
	{"👨🏽‍👩🏽‍👧🏽", 2}, // 8 code points, 30 bytes
	{`\`, 1},
	{"é̂̃̄̅̆̇", 1}, // 8 code points
	{`<`, 1},
	{"界", 2},
	{"&", 1},
}

// makeSnap draws a screen. The style changes every styleEvery cells. The right half of a wide cell
// has the style of its left half: the test viewer draws it so.
func makeSnap(cols, rows, seed int, conn uint64, styleEvery int) *screen.Snapshot {
	cells := make([]screen.Cell, cols*rows)
	for y := range rows {
		for x := 0; x < cols; {
			i := y*cols + x
			k := seed + i
			g := graphemes[k%len(graphemes)]
			if g.w == 2 && x == cols-1 {
				g = graphemes[0]
			}
			st := k / styleEvery
			c := screen.Cell{T: g.t, W: g.w, Fg: int16(st%257 - 1), Bg: int16((st*7)%257 - 1), B: st&1 == 1, U: st&2 == 2, R: st&4 == 4}
			cells[i] = c
			if g.w == 2 {
				c.T, c.W = "", 0
				cells[i+1] = c
			}
			x += int(g.w)
		}
	}
	return &screen.Snapshot{Cols: cols, Rows: rows, Cells: cells, Conn: conn,
		Cur: screen.Cursor{X: seed % cols, Y: seed % rows, V: seed%2 == 0}}
}

func screenKey(cols, rows int, cells []screen.Cell, cur screen.Cursor) [32]byte {
	h := sha256.New()
	var b []byte
	b = binary.AppendUvarint(b, uint64(cols))
	b = binary.AppendUvarint(b, uint64(rows))
	for _, c := range cells {
		b = append(b, c.T...)
		b = append(b, 0, c.W, byte(c.Fg), byte(c.Fg>>8), byte(c.Bg), byte(c.Bg>>8))
		for _, on := range []bool{c.B, c.U, c.R} {
			if on {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		}
	}
	b = append(b, byte(cur.X), byte(cur.Y))
	if cur.V {
		b = append(b, 1)
	}
	h.Write(b)
	return [32]byte(h.Sum(nil))
}

func snapKey(s *screen.Snapshot) [32]byte { return screenKey(s.Cols, s.Rows, s.Cells, s.Cur) }

// --- the test viewer's grid: a plain cell grid, no terminal emulator ---

type grid struct {
	cols, rows int
	cells      []screen.Cell // nil: nothing to draw, or screen_none
	none       bool
	cur        screen.Cursor
	inBatch    bool
	batches    int // whole batches drawn, screen_none included
	snaps      int
}

type screenFrame struct {
	T    string         `json:"t"`
	Snap bool           `json:"snap"`
	Cols int            `json:"cols"`
	Rows int            `json:"rows"`
	Runs []screen.Run   `json:"runs"`
	Cur  *screen.Cursor `json:"cur"`
}

// draw applies one inner frame. It is true at the end of a batch.
func (g *grid) draw(b []byte) (bool, error) {
	var f screenFrame
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return false, err
	}
	switch f.T {
	case "screen_none":
		*g = grid{none: true, batches: g.batches + 1, snaps: g.snaps}
		return true, nil
	case "screen":
	default:
		return false, fmt.Errorf("a frame %q", f.T)
	}
	if f.Snap {
		if f.Cols < 1 || f.Rows < 1 {
			return false, fmt.Errorf("size %dx%d", f.Cols, f.Rows)
		}
		g.cols, g.rows, g.none, g.snaps = f.Cols, f.Rows, false, g.snaps+1
		g.cells = make([]screen.Cell, f.Cols*f.Rows)
		for i := range g.cells {
			g.cells[i] = screen.Blank
		}
	} else if f.Cols != 0 || f.Rows != 0 {
		return false, fmt.Errorf("a size in an update")
	}
	if g.cells == nil {
		return false, nil // the rest of a batch that was stopped
	}
	g.inBatch = true
	for _, r := range f.Runs {
		if r.Y < 0 || r.Y >= g.rows || r.X < 0 || r.W < 1 || r.W > 2 || len(r.T) < 1 || len(r.T) > 64 || r.X+len(r.T)*int(r.W) > g.cols {
			return false, fmt.Errorf("a bad run %+v", r)
		}
		c := screen.Cell{W: r.W, Fg: -1, Bg: -1, B: r.B, U: r.U, R: r.R}
		if r.Fg != nil {
			c.Fg = *r.Fg
		}
		if r.Bg != nil {
			c.Bg = *r.Bg
		}
		for k, t := range r.T {
			i := r.Y*g.cols + r.X + k*int(r.W)
			c.T = t
			g.cells[i] = c
			if r.W == 2 {
				half := c
				half.T, half.W = "", 0
				g.cells[i+1] = half
			}
		}
	}
	if f.Cur == nil {
		return false, nil
	}
	g.cur, g.inBatch = *f.Cur, false
	g.batches++
	return true, nil
}

func (g *grid) key() [32]byte { return screenKey(g.cols, g.rows, g.cells, g.cur) }

func (g *grid) shows(s *screen.Snapshot) bool {
	if s == nil {
		return g.none
	}
	return !g.none && !g.inBatch && g.cells != nil && g.key() == snapKey(s)
}

// --- the limits on a clock: the writer's choice, frame by frame, with the real numbers ---

// sessions makes both ends of a channel's encryption.
func sessions(t *testing.T) (connector, viewer *watchwire.Session) {
	t.Helper()
	ck, vk := watchwire.NewKey(), watchwire.NewKey()
	names := watchwire.Names{Kind: watchwire.KindWatch, AgentID: agentID, TeamID: teamID, UserID: userID, DeviceID: devID}
	a, err := watchwire.Side{Initiator: true, Static: vk, Peer: ck.Public, Names: names}.Start()
	if err != nil {
		t.Fatal(err)
	}
	b, err := watchwire.Side{Static: ck, Peer: vk.Public, Names: names}.Start()
	if err != nil {
		t.Fatal(err)
	}
	for from, to := a, b; a.Session() == nil || b.Session() == nil; from, to = to, from {
		m, err := from.Write()
		if err != nil {
			t.Fatal(err)
		}
		if err := to.Read(m); err != nil {
			t.Fatal(err)
		}
	}
	return b.Session(), a.Session()
}

type sent struct {
	at time.Time
	n  int
}

// rateOK says whether the bytes in the last second, with this one, keep to a token bucket of one
// second: rate + the burst + one frame that may take it below zero.
func rateOK(log *[]sent, now time.Time, n int, rate int64, frame int) bool {
	*log = append(*log, sent{now, n})
	for len(*log) > 0 && !(*log)[0].at.After(now.Add(-time.Second)) {
		*log = (*log)[1:]
	}
	total := 0
	for _, s := range *log {
		total += s.n
	}
	return int64(total) <= 2*rate+int64(frame)
}

// The real limits, on a clock that only the test moves: 16 viewers of a screen that changes all the
// time, one of them acknowledging 1 KB a second. No viewer has more than the window
// unacknowledged, no viewer and no connection goes over its rate, a viewer gets one snapshot a
// second at most, every batch draws a screen that was there, and the slow viewer still finishes
// batches after its window was full.
func TestScreenLimitsOnAClock(t *testing.T) {
	lim := defaultScreenLimits
	// What one viewer can have waiting at the relay: the screen window, and the step
	// window (feed, 1 MiB) and one step. The relay closes a viewer with `slow` over 2 MiB.
	if lim.window+(1<<20)+watchwire.MaxInner > 2<<20-(64<<10) {
		t.Fatal("a viewer could reach the relay's slow limit")
	}

	src := screen.NewSource()
	h := &hub{Options: Options{Screen: src, Log: slog.New(slog.DiscardHandler)}}
	h.defaults()
	c := &conn{h: h, channels: map[uint32]*channel{}, wake: make(chan struct{}, 1)}
	type side struct {
		ch           *channel
		sess         *watchwire.Session
		g            grid
		got, acked   int64
		log          []sent
		lastSnap     time.Time
		windowFull   bool
		batchesAfter int
	}
	sides := map[uint32]*side{}
	for id := uint32(1); id <= maxChannels; id++ {
		mine, theirs := sessions(t)
		ch := &channel{c: c, id: id, stop: make(chan string, 1), session: mine}
		ch.sv.opened()
		ch.sv.turnOn()
		c.channels[id] = ch
		sides[id] = &side{ch: ch, sess: theirs}
	}
	slow := sides[7]

	seen := map[[32]byte]bool{}
	var connLog []sent
	start := time.Unix(1_800_000_000, 0)
	nextSet, nextAck, seed := start, start, 0
	for now := start; now.Before(start.Add(240 * time.Second)); now = now.Add(5 * time.Millisecond) {
		if !now.Before(nextSet) {
			seed++
			s := makeSnap(80, 24, seed, 1, 1) // every cell its own style: the most runs
			seen[snapKey(s)] = true
			src.Set(s)
			nextSet = now.Add(100 * time.Millisecond)
		}
		if !now.Before(nextAck) { // 1 KB a second
			slow.acked = min(slow.got, slow.acked+100)
			if ok, _ := slow.ch.sv.ack(slow.acked); !ok {
				t.Fatal("an acknowledgement of what was sent was refused")
			}
			nextAck = now.Add(100 * time.Millisecond)
		}
		for {
			id, sealed, _ := c.nextScreen(now)
			if sealed == nil {
				break
			}
			v := sides[id]
			if len(sealed) > watchwire.MaxFrame {
				t.Fatal("a sealed frame of", len(sealed))
			}
			plain, err := v.sess.Open(sealed)
			if err != nil || len(plain) > lim.frame {
				t.Fatal("a frame of", len(plain), err)
			}
			if v.got+int64(len(plain))-v.acked > lim.window {
				t.Fatalf("viewer %d: %d unacknowledged with this frame", id, v.got+int64(len(plain))-v.acked)
			}
			v.got += int64(len(plain))
			if !rateOK(&v.log, now, len(plain), lim.viewerRate, lim.frame) {
				t.Fatalf("viewer %d over its rate", id)
			}
			if !rateOK(&connLog, now, len(plain), lim.connRate, lim.frame) {
				t.Fatal("the connection over its rate")
			}
			if bytes.Contains(plain, []byte(`"snap":true`)) {
				if !v.lastSnap.IsZero() && now.Sub(v.lastSnap) < time.Second {
					t.Fatalf("viewer %d: two snapshots in %v", id, now.Sub(v.lastSnap))
				}
				v.lastSnap = now
			}
			if v != slow && v != sides[1] { // drawing all 16 is slow under -race; two are enough
				if v.got-v.acked > int64(lim.frame) {
					t.Fatal("a fast viewer has more than a frame unacknowledged")
				}
				v.acked = v.got
				v.ch.sv.ack(v.got)
				continue
			}
			done, err := v.g.draw(plain)
			if err != nil {
				t.Fatal(err)
			}
			if done {
				if !seen[v.g.key()] {
					t.Fatalf("viewer %d drew a screen that never was", id)
				}
				if v.windowFull {
					v.batchesAfter++
				}
			}
			if v.got-v.acked+int64(lim.frame) > lim.window { // no room for a new batch
				v.windowFull = true
			}
			if v != slow {
				v.acked = v.got
				v.ch.sv.ack(v.got)
			}
		}
	}
	if !slow.windowFull || slow.batchesAfter < 1 {
		t.Fatalf("the slow viewer: window full %v, %d batches after", slow.windowFull, slow.batchesAfter)
	}
	if sides[1].g.batches < 20 {
		t.Errorf("a fast viewer drew only %d batches", sides[1].g.batches)
	}
	t.Logf("slow viewer: %d batches, %d after its window was full; a fast one: %d", slow.g.batches, slow.batchesAfter, sides[1].g.batches)
}

// --- views on the fake relay ---

// screenViewer reads its view in its own goroutine and draws the screen.
type screenViewer struct {
	v      *viewer
	ackAll bool  // else 1 KB a second
	window int64 // the connector's window: note when it is full

	say sync.Mutex // one encrypted message at a time, in order

	mu         sync.Mutex
	g          grid
	got, acked int64
	maxUnacked int64
	full       int       // whole batches drawn when the window was first full; -1 before
	asked      time.Time // when the first question came
	steps      []string
	closed     string
	errs       []string
	stop       chan struct{}
}

func (s *screenViewer) send(frame any) {
	s.say.Lock()
	defer s.say.Unlock()
	s.v.say(frame)
}

func watchScreen(t *testing.T, v *viewer, ackAll bool) *screenViewer {
	s := &screenViewer{v: v, ackAll: ackAll, full: -1, window: 1 << 62, stop: make(chan struct{})}
	done := make(chan struct{})
	go func() { s.run(); close(done) }()
	t.Cleanup(func() { close(s.stop); <-done })
	return s
}

func (s *screenViewer) fail(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
}

func (s *screenViewer) run() {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			if !s.ackAll {
				s.mu.Lock()
				n := min(s.got, s.acked+100)
				more := n > s.acked
				s.acked = n
				s.mu.Unlock()
				if more {
					s.send(map[string]any{"t": "screen_read", "n": n})
				}
			}
			continue
		case f := <-s.v.in:
			if f.kind == watchwire.HeadClose {
				s.mu.Lock()
				s.closed = "close:" + string(f.data)
				s.mu.Unlock()
				return
			}
			if f.kind != watchwire.HeadData {
				s.fail("kind %d", f.kind)
				continue
			}
			plain, err := s.v.sess.Open(f.data)
			if err != nil {
				s.fail("did not decrypt")
				return
			}
			if n := s.take(plain); n > 0 {
				s.send(map[string]any{"t": "screen_read", "n": n})
			}
		}
	}
}

// take draws a frame. It returns what to acknowledge now, or 0.
func (s *screenViewer) take(plain []byte) int64 {
	var head struct{ T, Text string }
	json.Unmarshal(plain, &head)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch head.T {
	case "screen", "screen_none":
		s.got += int64(len(plain))
		s.maxUnacked = max(s.maxUnacked, s.got-s.acked)
		if _, err := s.g.draw(plain); err != nil {
			s.errs = append(s.errs, err.Error())
		}
		if s.full < 0 && s.got-s.acked >= s.window {
			s.full = s.g.batches
		}
		if s.ackAll {
			s.acked = s.got
			return s.got
		}
	case "ask":
		if s.asked.IsZero() {
			s.asked = time.Now()
		}
	case "step":
		s.steps = append(s.steps, head.Text)
	}
	return 0
}

// until waits for a state of the viewer.
func (s *screenViewer) until(t *testing.T, what string, d time.Duration, ok func(*screenViewer) bool) {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		good, errs, closed := ok(s), s.errs, s.closed
		s.mu.Unlock()
		if len(errs) > 0 || closed != "" {
			t.Fatalf("%s: %v %s", what, errs, closed)
		}
		if good {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: not in %v", what, d)
		}
	}
}

// screenFrames reads the frames of one batch on the test goroutine.
func (v *viewer) batch(g *grid) {
	v.t.Helper()
	for {
		f := v.next()
		if f.kind != watchwire.HeadData {
			v.t.Fatalf("kind %d %q", f.kind, f.data)
		}
		if len(f.data) > watchwire.MaxFrame {
			v.t.Fatal("a message of", len(f.data))
		}
		b, err := v.sess.Open(f.data)
		if err != nil {
			v.t.Fatal("did not decrypt")
		}
		if len(b) > watchwire.MaxInner-4096 {
			v.t.Fatal("a screen frame of", len(b))
		}
		done, err := g.draw(b)
		if err != nil {
			v.t.Fatal(err, string(b))
		}
		if done {
			return
		}
	}
}

// --- tests ---

// Before the view is open, the screen frames are skipped: they neither start the screen nor close
// the channel.
func TestScreenBeforeOpen(t *testing.T) {
	src := screen.NewSource()
	src.Set(makeSnap(20, 5, 1, 1, 3))
	r := newRig(t, func(o *Options) { o.Screen = src })
	p, c := r.pair(nil, false)
	v, n := r.number(c, p)
	v.say(map[string]any{"t": "screen_on"})
	v.say(map[string]any{"t": "screen_read", "n": 999999}) // more than was sent: after open, a close
	v.say(map[string]any{"t": "screen_off", "x": 1})
	v.quiet()
	v.say(p.answer("webauthn.get", origin, passkey.WatchChallenge(v.sess.Hash, n), 5))
	v.opened()
	v.quiet() // the screen_on before open did not count
	r.add("x")
	v.step("x")
	v.say(map[string]any{"t": "screen_on"})
	var g grid
	v.batch(&g)
	if !g.shows(src.Latest()) || g.snaps != 1 {
		t.Fatal("the snapshot is not the screen")
	}
}

// screen_on gives a snapshot, then updates; screen_off stops them; screen_none when there is no
// launcher; a new launcher connection gives a new snapshot.
func TestScreenOnOff(t *testing.T) {
	src := screen.NewSource()
	r := newRig(t, func(o *Options) { o.Screen = src })
	p, c := r.pair(nil, false)
	v, _, _ := r.view(c, p)
	var g grid

	v.say(map[string]any{"t": "screen_on"})
	v.batch(&g)
	if !g.none {
		t.Fatal("no screen_none without a launcher")
	}

	one := makeSnap(30, 6, 1, 1, 4)
	one.Cells[0] = screen.Cell{T: canary, W: 1, Fg: -1, Bg: -1} // a canary on the screen, never in the log
	if one.Cells[1].W == 0 {                                    // it was the left half of a wide cell
		one.Cells[1] = screen.Blank
	}
	src.Set(one)
	v.batch(&g)
	if !g.shows(one) || g.snaps != 1 {
		t.Fatal("the snapshot is not the screen")
	}
	v.say(map[string]any{"t": "screen_read", "n": 1})

	two := makeSnap(30, 6, 1, 1, 4)
	two.Cells = append([]screen.Cell(nil), one.Cells...)
	two.Cells[7] = screen.Cell{T: "y", W: 1, Fg: 3, Bg: -1, U: true}
	two.Cur = screen.Cursor{X: 29, Y: 5, V: true}
	src.Set(two)
	v.batch(&g)
	if !g.shows(two) || g.snaps != 1 {
		t.Fatal("the update did not draw the screen")
	}

	v.say(map[string]any{"t": "screen_off"})
	time.Sleep(100 * time.Millisecond)
	src.Set(makeSnap(30, 6, 2, 1, 4))
	v.quiet()

	v.say(map[string]any{"t": "screen_on"}) // a snapshot again, a second after the last one
	start := time.Now()
	v.batch(&g)
	if !g.shows(src.Latest()) || g.snaps != 2 {
		t.Fatal("no snapshot at screen_on")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("waited", time.Since(start))
	}

	again := makeSnap(30, 6, 2, 2, 4) // the same cells from another launcher connection
	src.Set(again)
	v.batch(&g)
	if !g.shows(again) || g.snaps != 3 {
		t.Fatal("no snapshot for a new connection")
	}
	src.Set(makeSnap(40, 8, 3, 2, 4)) // another size
	v.batch(&g)
	if !g.shows(src.Latest()) || g.snaps != 4 {
		t.Fatal("no snapshot for a new size")
	}

	src.Clear()
	v.batch(&g)
	if !g.none {
		t.Fatal("no screen_none after the launcher went")
	}

	// A lower count is skipped; one above what was sent ends the view.
	v.say(map[string]any{"t": "screen_read", "n": 0})
	r.add("still")
	v.step("still")
	v.say(map[string]any{"t": "screen_read", "n": 1 << 30})
	if code := v.closed(); code != "protocol" {
		t.Fatal(code)
	}
	v, _, _ = r.view(c, p)
	v.step("still") // the steps so far come to a new view
	v.say(map[string]any{"t": "screen_read", "n": "1"})
	if code := v.closed(); code != "protocol" {
		t.Fatal(code)
	}
}

// Without a screen, screen_on gets screen_none and nothing else.
func TestScreenNone(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	v, _, _ := r.view(c, p)
	v.say(map[string]any{"t": "screen_on"})
	if f := v.hear(); f["t"] != "screen_none" || len(f) != 1 {
		t.Fatal(f)
	}
	v.quiet()
}

// A whole screen of the worst cells there are: every frame seals under MaxInner, and the view stays
// open.
func TestScreenWorstCells(t *testing.T) {
	src := screen.NewSource()
	worst := makeSnap(200, 60, 0, 1, 1)
	src.Set(worst)
	r := newRig(t, func(o *Options) {
		o.Screen = src
		o.screenLimits = screenLimits{window: 64 << 20, viewerRate: 64 << 20, connRate: 64 << 20, snapEvery: time.Second, frame: watchwire.MaxInner - 4096}
	})
	p, c := r.pair(nil, false)
	v, _, _ := r.view(c, p)
	v.say(map[string]any{"t": "screen_on"})
	var g grid
	v.batch(&g)
	if !g.shows(worst) {
		t.Fatal("the screen came changed")
	}
	r.add("after")
	v.step("after")
}

// 16 viewers during a screen that changes as fast as it can, one of them acknowledging 1 KB a second,
// through a relay that reads at 1 MiB/s: a question reaches every viewer within a second, no viewer
// has more than its window unacknowledged, the rates hold, every viewer draws the
// last screen, and the slow one still finishes batches. The window and the frame are made smaller
// here so a slow viewer's window fills within the test; TestScreenLimitsOnAClock has the real ones.
func TestScreenFlood(t *testing.T) {
	src := screen.NewSource()
	lim := screenLimits{window: 4 << 10, viewerRate: 32 << 10, connRate: 256 << 10, snapEvery: time.Second, frame: 1024}
	r := newRig(t, func(o *Options) { o.Screen = src; o.screenLimits = lim })
	r.rate.Store(1 << 20)
	p, c := r.pair(nil, true)
	var views []*screenViewer
	for i := range maxChannels {
		v, _, _ := r.view(c, p)
		s := watchScreen(t, v, i != 0)
		s.mu.Lock()
		s.window = lim.window - int64(lim.frame) + 1 // full: no room for a new batch
		s.mu.Unlock()
		s.send(map[string]any{"t": "screen_on"})
		views = append(views, s)
	}
	slow := views[0]

	var mu sync.Mutex
	seen := map[[32]byte]bool{}
	stop := make(chan struct{})
	flooded := make(chan struct{})
	go func() {
		defer close(flooded)
		half := time.Now().Add(2 * time.Second)
		for seed := 1; ; seed++ {
			select {
			case <-stop:
				return
			default:
			}
			conn := uint64(1)
			if time.Now().After(half) { // a new launcher connection: a snapshot for everyone
				conn = 2
			}
			s := makeSnap(20, 5, seed, conn, 5)
			mu.Lock()
			seen[snapKey(s)] = true
			mu.Unlock()
			src.Set(s)
		}
	}()
	began := time.Now()
	time.Sleep(1500 * time.Millisecond)
	task := r.begin()
	asked := time.Now()
	put(task, "flood?")
	time.Sleep(2500 * time.Millisecond)
	close(stop)
	<-flooded

	for i, s := range views {
		s.until(t, fmt.Sprintf("viewer %d: the question", i), time.Second, func(s *screenViewer) bool { return !s.asked.IsZero() })
		s.mu.Lock()
		if d := s.asked.Sub(asked); d > time.Second {
			t.Errorf("viewer %d: the question took %v", i, d)
		}
		if s.maxUnacked > lim.window {
			t.Errorf("viewer %d: %d unacknowledged", i, s.maxUnacked)
		}
		got := s.got
		s.mu.Unlock()
		elapsed := time.Since(began) // after the count: what came later only makes the bound larger
		if limit := int64(elapsed.Seconds()*float64(lim.viewerRate)) + lim.viewerRate + int64(lim.frame); got > limit {
			t.Errorf("viewer %d: %d bytes in %v", i, got, elapsed)
		}
	}
	total := int64(0)
	for _, s := range views {
		s.mu.Lock()
		total += s.got
		s.mu.Unlock()
	}
	elapsed := time.Since(began)
	if limit := int64(elapsed.Seconds()*float64(lim.connRate)) + lim.connRate + int64(lim.frame); total > limit {
		t.Errorf("%d bytes in %v for all viewers", total, elapsed)
	}

	last := src.Latest()
	for i, s := range views[1:] {
		s.until(t, fmt.Sprintf("viewer %d: the last screen", i+1), 10*time.Second, func(s *screenViewer) bool { return s.g.shows(last) })
	}
	// The slow one finishes the batch it was on when its window was full, and then draws the last screen.
	slow.until(t, "the slow viewer: the last screen", 30*time.Second, func(s *screenViewer) bool { return s.g.shows(last) })
	slow.mu.Lock()
	if slow.full < 0 || slow.g.batches <= slow.full+1 || slow.g.snaps < 2 {
		t.Errorf("the slow viewer: window full at batch %d, %d batches, %d snapshots", slow.full, slow.g.batches, slow.g.snaps)
	}
	slow.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	for i, s := range views {
		s.mu.Lock()
		if !seen[s.g.key()] {
			t.Errorf("viewer %d drew a screen that never was", i)
		}
		s.mu.Unlock()
	}
	task.End()
}

// 1,000 screen_on and screen_off a second: the rates hold, and steps and questions still come at once.
func TestScreenToggles(t *testing.T) {
	src := screen.NewSource()
	r := newRig(t, func(o *Options) { o.Screen = src })
	p, c := r.pair(nil, true)
	v, _, _ := r.view(c, p)
	s := watchScreen(t, v, true)
	stop := make(chan struct{})
	flooded := make(chan struct{})
	go func() {
		defer close(flooded)
		for seed := 1; ; seed++ {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			src.Set(makeSnap(80, 24, seed, 1, 1))
		}
	}()
	began := time.Now()
	var task *ask.Task
	var asked time.Time
	for i := range 1000 {
		if i == 300 {
			r.add("during")
			task, asked = r.begin(), time.Now()
			put(task, "toggles?")
		}
		s.send(map[string]any{"t": "screen_on"})
		s.send(map[string]any{"t": "screen_off"})
		time.Sleep(time.Millisecond)
	}
	s.until(t, "the step and the question", time.Second, func(s *screenViewer) bool {
		return !s.asked.IsZero() && len(s.steps) > 0
	})
	s.mu.Lock()
	elapsed := time.Since(began) // under the lock: no frame is counted after it
	if d := s.asked.Sub(asked); d > time.Second {
		t.Errorf("the question took %v", d)
	}
	lim := defaultScreenLimits
	if limit := int64(elapsed.Seconds()*float64(lim.viewerRate)) + lim.viewerRate + int64(lim.frame); s.got > limit {
		t.Errorf("%d bytes in %v", s.got, elapsed)
	}
	t.Logf("%d screen bytes in %v of toggles", s.got, elapsed)
	s.mu.Unlock()
	close(stop)
	<-flooded

	s.send(map[string]any{"t": "screen_on"})
	last := src.Latest()
	s.until(t, "the screen after the toggles", 10*time.Second, func(s *screenViewer) bool { return s.g.shows(last) })
	task.End()
}

// The window is a hard limit: a frame goes only when all of it fits, so a viewer that acknowledges
// nothing never has more than the window unacknowledged, not the window and one frame.
func TestScreenWindowNeverOverflows(t *testing.T) {
	lim := screenLimits{window: 100 << 10, viewerRate: 64 << 20, connRate: 64 << 20, snapEvery: time.Second,
		frame: watchwire.MaxInner - 4096}
	var sv screenview
	sv.opened()
	sv.turnOn()
	now := time.Unix(1_800_000_000, 0)
	latest := makeSnap(200, 60, 0, 1, 1) // a snapshot of many frames
	for i := 0; ; i++ {
		ok, _ := sv.ready(now, latest, lim)
		if !ok {
			break
		}
		f := sv.take(now, latest, lim)
		if sv.sent-sv.acked > lim.window {
			t.Fatalf("frame %d of %d bytes: %d unacknowledged, over the window of %d", i, len(f), sv.sent-sv.acked, lim.window)
		}
		now = now.Add(time.Millisecond)
	}
	if sv.sent == 0 || len(sv.batch) == 0 {
		t.Fatalf("sent %d, %d frames left: the test did not fill the window", sv.sent, len(sv.batch))
	}
	// An acknowledgement makes room again, and the batch goes on.
	sv.ack(sv.sent)
	if ok, _ := sv.ready(now, latest, lim); !ok {
		t.Fatal("no frame after the acknowledgement")
	}
}
