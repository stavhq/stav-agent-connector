//go:build unix

package launcher

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// conns keeps the frames of each connection apart.
type conns struct {
	mu     sync.Mutex
	frames [][]map[string]any
}

func (c *conns) serve(conn net.Conn, closeAfter int) {
	defer conn.Close()
	c.mu.Lock()
	i := len(c.frames)
	c.frames = append(c.frames, nil)
	c.mu.Unlock()
	r := bufio.NewReader(conn)
	for n := 0; closeAfter == 0 || i > 0 || n < closeAfter; n++ {
		var size [4]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(size[:]))
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		var m map[string]any
		json.Unmarshal(body, &m)
		c.mu.Lock()
		c.frames[i] = append(c.frames[i], m)
		c.mu.Unlock()
	}
}

func (c *conns) get() [][]map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]map[string]any, len(c.frames))
	for i := range c.frames {
		out[i] = append([]map[string]any(nil), c.frames[i]...)
	}
	return out
}

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited %v for %s", d, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func types(fs []map[string]any) string {
	var out []string
	for _, f := range fs {
		out = append(out, f["t"].(string))
	}
	return strings.Join(out, ",")
}

// A connection gets a hello and a snapshot; a lost one is dialled again and gets both again; a
// change goes out as an update; a snapshot comes again on the timer.
func TestScreenStream(t *testing.T) {
	path := socketPath(t)
	var c conns
	peer(t, path, func(conn net.Conn) { c.serve(conn, 2) }) // the first connection ends after two frames
	scr := newScreen(20, 5)
	go func() {
		b := make([]byte, 4096)
		for {
			if _, err := scr.e.Read(b); err != nil {
				return
			}
		}
	}()
	scr.feed([]byte("first"))
	snd := newSender(path, "run-9", quiet, nil).start()
	stop, done := make(chan struct{}), make(chan struct{})
	go screenLoop(scr, snd, stop, done)
	defer func() { close(stop); <-done; snd.close(time.Second); scr.close() }()

	waitFor(t, 5*time.Second, "a second connection with a snapshot", func() bool {
		f := c.get()
		return len(f) >= 2 && len(f[1]) >= 2
	})
	f := c.get()
	if types(f[0]) != "hello,snap" || types(f[1][:2]) != "hello,snap" || f[1][0]["run"] != "run-9" {
		t.Fatalf("frames %v / %v", types(f[0]), types(f[1]))
	}
	snapAt := time.Now()
	scr.feed([]byte(" second"))
	waitFor(t, time.Second, "an update", func() bool { return strings.Contains(types(c.get()[1]), "upd") })
	for _, fr := range c.get()[1] {
		if fr["t"] == "upd" {
			raw, _ := json.Marshal(fr)
			if !strings.Contains(string(raw), `"s","e","c","o","n","d"`) || strings.Contains(string(raw), `"f","i","r","s","t"`) {
				t.Fatalf("update %s", raw)
			}
		}
	}
	waitFor(t, 3*time.Second, "a snapshot on the timer", func() bool { return strings.Count(types(c.get()[1]), "snap") >= 2 })
	if d := time.Since(snapAt); d < snapEvery-3*tick {
		t.Fatalf("the next snapshot came after %v", d)
	}
}

// offer never waits, also while the far side reads nothing; a write that cannot finish closes the
// connection, and a new one is dialled.
func TestOfferNeverWaits(t *testing.T) {
	path := socketPath(t)
	peer(t, path, func(conn net.Conn) { time.Sleep(time.Minute); conn.Close() })
	snd := newSender(path, "", quiet, nil)
	snd.writeTimeout = 300 * time.Millisecond
	snd.start()
	defer snd.close(time.Second)
	waitFor(t, 3*time.Second, "a connection", snd.connected)
	big := withLength(make([]byte, 40<<10))
	var longest time.Duration
	end := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(end) {
		start := time.Now()
		snd.offer([][]byte{big}, true)
		longest = max(longest, time.Since(start))
		time.Sleep(10 * time.Millisecond)
	}
	if longest > 50*time.Millisecond {
		t.Fatalf("an offer took %v", longest)
	}
	if snd.lost.Load() == 0 || snd.connects.Load() < 2 {
		t.Fatalf("lost %d, connects %d", snd.lost.Load(), snd.connects.Load())
	}
}

// The meter, on a clock of its own: frames of any size, as fast as it lets them, and no 1-second
// window holds more than 20 frames or 512 KiB.
func TestMeterHoldsEveryWindow(t *testing.T) {
	var m meter
	now := time.Unix(0, 0)
	type taken struct {
		at time.Time
		n  int
	}
	var log []taken
	sizes := []int{16, maxFrame, 30 << 10, 100, maxFrame, 1 << 10}
	for i := 0; i < 2000; i++ {
		n := sizes[i%len(sizes)]
		for {
			w := m.take(now, n)
			if w == 0 {
				break
			}
			now = now.Add(w)
		}
		log = append(log, taken{now, n})
		now = now.Add(time.Duration(i%3) * time.Millisecond)
	}
	for i := range log {
		frames, bytes := 0, 0
		for j := i; j < len(log) && log[j].at.Sub(log[i].at) < window; j++ {
			frames++
			bytes += log[j].n
		}
		if frames > maxFramesPerSecond || bytes > maxBytesPerSecond {
			t.Fatalf("from frame %d: %d frames, %d bytes in one second", i, frames, bytes)
		}
	}
	if secs := log[len(log)-1].at.Sub(log[0].at).Seconds(); secs > 2000.0/maxFramesPerSecond*1.5 {
		t.Fatalf("2000 frames took %.0f s: the meter is too slow", secs)
	}
}

// worstScreen is the largest screen with every cell in its own run and at the longest text a cell
// may hold: 32 bytes.
func worstScreen() (grid []cell, cols, rows int) {
	cols, rows = maxCols, maxRows
	grid = make([]cell, cols*rows)
	for i := range grid {
		c := int16(i % 256)
		grid[i] = cell{t: strings.Repeat("\U0001D400", 8), w: 1, fg: c, bg: 255 - c, b: true, u: true, r: i%2 == 0}
	}
	return grid, cols, rows
}

// A snapshot of the worst screen is larger than a second's budget. It is still taken, and written
// whole, frame after frame, within the limits.
func TestWorstSnapshotGetsThrough(t *testing.T) {
	grid, cols, rows := worstScreen()
	b := batch(runs(grid, nil, cols, rows), cursor{}, true, cols, rows)
	total := 0
	for _, f := range b {
		total += len(f)
	}
	if b == nil || total <= maxBytesPerSecond && len(b) <= maxFramesPerSecond {
		t.Fatalf("not a worst case: %d frames, %d bytes", len(b), total)
	}
	t.Logf("worst snapshot: %d frames, %d bytes", len(b), total)

	path := socketPath(t)
	type got struct {
		at time.Time
		n  int
	}
	var mu sync.Mutex
	var recv []got
	peer(t, path, func(conn net.Conn) {
		defer conn.Close()
		r := bufio.NewReader(conn)
		for {
			var size [4]byte
			if _, err := io.ReadFull(r, size[:]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint32(size[:]))); err != nil {
				return
			}
			mu.Lock()
			recv = append(recv, got{time.Now(), int(binary.BigEndian.Uint32(size[:])) + 4})
			mu.Unlock()
		}
	})
	snd := newSender(path, "", quiet, nil).start()
	defer snd.close(time.Second)
	waitFor(t, 3*time.Second, "a connection", snd.ready)
	offered := time.Now()
	if !snd.offer(b, true) {
		t.Fatal("the snapshot was refused")
	}
	waitFor(t, 10*time.Second, "the whole snapshot", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(recv) == len(b)+1
	})
	took := time.Since(offered)
	if snd.offer([][]byte{withLength([]byte("{}"))}, false) != true {
		t.Fatal("an update after the snapshot was refused")
	}
	// As read: the writer's limits, with room for the reader's own scheduling.
	mu.Lock()
	defer mu.Unlock()
	for i := range recv {
		frames, bytes := 0, 0
		for j := i; j < len(recv) && recv[j].at.Sub(recv[i].at) < 900*time.Millisecond; j++ {
			frames++
			bytes += recv[j].n
		}
		if frames > maxFramesPerSecond || bytes > maxBytesPerSecond {
			t.Fatalf("from frame %d: %d frames, %d bytes within 0.9 s", i, frames, bytes)
		}
	}
	if took < time.Second {
		t.Fatalf("a snapshot over the budget was written in %v", took)
	}
}

// The screen is sent only to a listener nobody else could have put there.
func TestPeerAllowed(t *testing.T) {
	for _, c := range []struct {
		peer, owner uint32
		ok          bool
	}{{1000, 1000, true}, {0, 1000, true}, {1001, 1000, false}, {1000, 0, false}, {0, 0, true}} {
		if peerAllowed(c.peer, c.owner) != c.ok {
			t.Errorf("peer %d, owner %d: want %v", c.peer, c.owner, c.ok)
		}
	}
}

func TestCheckPath(t *testing.T) {
	path := socketPath(t)
	if _, owner, code := checkPath(path); code != "" || int(owner) != os.Geteuid() {
		t.Fatalf("a private directory: %q, owner %d", code, owner)
	}
	os.Chmod(filepath.Dir(path), 0o777)
	if _, _, code := checkPath(path); code != "socket_dir_writable" {
		t.Fatalf("an open directory: %q", code)
	}
	os.Chmod(filepath.Dir(path), 0o1777)
	if _, _, code := checkPath(path); code != "socket_dir_writable" {
		t.Fatalf("an open directory with the sticky bit: %q", code)
	}
	os.Chmod(filepath.Dir(path), 0o700)
	inner := filepath.Join(filepath.Dir(path), "in")
	os.Mkdir(inner, 0o700)
	os.Chmod(filepath.Dir(path), 0o777) // anyone could swap "in"
	if _, _, code := checkPath(filepath.Join(inner, "s")); code != "socket_dir_unsafe" {
		t.Fatalf("an open directory above: %q", code)
	}
	os.Chmod(filepath.Dir(path), 0o700)
}

// A listener in a directory anyone can write to gets nothing, not even the hello.
func TestNoScreenForAnOpenDirectory(t *testing.T) {
	path := socketPath(t)
	got := make(chan int, 16)
	peer(t, path, func(conn net.Conn) {
		defer conn.Close()
		b, _ := io.ReadAll(conn)
		got <- len(b)
	})
	os.Chmod(filepath.Dir(path), 0o777)
	defer os.Chmod(filepath.Dir(path), 0o700)
	var logs bytes.Buffer
	snd := newSender(path, "run", slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs}, nil)), nil).start()
	time.Sleep(500 * time.Millisecond)
	snd.close(time.Second)
	select {
	case n := <-got:
		t.Fatalf("a connection was made, %d bytes", n)
	default:
	}
	if snd.connects.Load() != 0 || !strings.Contains(logs.String(), "socket_dir_writable") {
		t.Fatalf("connects %d, log %s", snd.connects.Load(), logs.String())
	}
}
