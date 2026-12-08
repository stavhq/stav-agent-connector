//go:build unix

package screen

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBuf is a log that tests can read.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// sockDir is a fresh, short directory for a socket (macOS allows 104 bytes), mode 0700.
func sockDir(t *testing.T) string {
	dir, err := os.MkdirTemp("/tmp", "sc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

type rig struct {
	l    *Listener
	path string
	log  *logBuf
	stop func()
	done chan error
}

func newRig(t *testing.T, uid uint32) *rig {
	t.Helper()
	path := filepath.Join(sockDir(t), "s")
	lb := &logBuf{}
	l, err := Listen(Options{Path: path, HarnessUID: uid, Log: slog.New(slog.NewTextHandler(lb, nil))})
	if err != nil {
		t.Fatal(err)
	}
	l.helloWait = 300 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	r := &rig{l: l, path: path, log: lb, stop: cancel, done: make(chan error, 1)}
	go func() { r.done <- l.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-r.done
	})
	return r
}

func (r *rig) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", r.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func send(c net.Conn, body string) error {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(b, uint32(len(body)))
	copy(b[4:], body)
	_, err := c.Write(b)
	return err
}

func hello(run string) string { return `{"t":"hello","p":1,"run":"` + run + `"}` }

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited %v for %s", d, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// closedByPeer reports whether the far side closed c: a read returns EOF at once (the connector
// never writes, so EOF is all a read can ever give) and a later write fails.
func closedByPeer(c net.Conn) bool {
	for i := 0; i < 500; i++ {
		if send(c, `{"t":"upd","runs":[]}`) != nil {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestListenerShowsScreenAndEnds(t *testing.T) {
	r := newRig(t, uint32(os.Getuid()))
	src := r.l.Source()
	if src.Latest() != nil {
		t.Fatal("a screen before any launcher")
	}
	end := r.l.Run("run-secret-1")
	c := r.dial(t)
	send(c, hello("run-secret-1"))
	send(c, snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["C","A","N","A","R","Y"]}`, ""))
	time.Sleep(150 * time.Millisecond)
	if src.Latest() != nil {
		t.Fatal("half a batch was published")
	}
	send(c, updBody(`{"y":1,"x":0,"w":1,"t":["z"]}`, `{"x":6,"y":0,"v":true}`))
	waitFor(t, 5*time.Second, "a screen", func() bool { return src.Latest() != nil })
	s := src.Latest()
	if s.Cells[0].T != "C" || s.Cells[20].T != "z" || s.Cur != (Cursor{X: 6, Y: 0, V: true}) || s.Conn != 1 {
		t.Fatalf("snapshot %+v", s.Cur)
	}

	// The connector never writes: a read gives EOF at once.
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := c.Read(make([]byte, 16)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read %d bytes, %v", n, err)
	}

	changed := src.Changed()
	end()
	end() // twice is fine
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("no change at run end")
	}
	if src.Latest() != nil {
		t.Fatal("the screen stayed after the run ended")
	}
	if !closedByPeer(c) {
		t.Fatal("the connection stayed open after the run ended")
	}
	waitFor(t, 5*time.Second, "the close log", func() bool { return strings.Contains(r.log.String(), "screen_launcher_closed") })
	logs := r.log.String()
	if !strings.Contains(logs, "screen_launcher_connected") || strings.Contains(logs, "CANARY") ||
		strings.Contains(logs, "run-secret") || strings.Contains(logs, `"t"`) {
		t.Fatalf("log %s", logs)
	}
}

func TestListenerRefuses(t *testing.T) {
	me := uint32(os.Getuid())
	cases := []struct {
		name  string
		uid   uint32
		run   string // "" for no Run
		hello string
		code  string
	}{
		{"wrong user", me + 1, "r1", hello("r1"), codeWrongUser},
		{"wrong run", me, "r1", hello("r2"), codeWrongRun},
		{"no run", me, "", hello("r1"), codeNoRun},
		{"newer protocol", me, "r1", `{"t":"hello","p":2,"run":"r1"}`, codeProtocolNewer},
		{"not a hello", me, "r1", snapBody(20, 5, ``, okCur), codeBadFrame},
		{"no hello in time", me, "r1", "", codeTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, tc.uid)
			if tc.run != "" {
				r.l.Run(tc.run)
			}
			c := r.dial(t)
			if tc.hello != "" {
				send(c, tc.hello)
				send(c, snapBody(20, 5, ``, okCur))
			}
			waitFor(t, 5*time.Second, "the refusal", func() bool {
				return strings.Contains(r.log.String(), "screen_launcher_refused code="+tc.code)
			})
			if !closedByPeer(c) {
				t.Fatal("not closed")
			}
			if r.l.Source().Latest() != nil {
				t.Fatal("a refused launcher drew a screen")
			}
		})
	}
}

func TestListenerClosesOnBadFrames(t *testing.T) {
	cases := map[string]func(c net.Conn){
		"upd before snap": func(c net.Conn) { send(c, updBody(``, okCur)) },
		"too large": func(c net.Conn) {
			var h [4]byte
			binary.BigEndian.PutUint32(h[:], maxBody+1)
			c.Write(h[:])
		},
		"empty frame": func(c net.Conn) { c.Write([]byte{0, 0, 0, 0}) },
		"bad colour":  func(c net.Conn) { send(c, snapBody(20, 5, `{"y":0,"x":0,"w":1,"fg":null,"t":["a"]}`, okCur)) },
	}
	want := map[string]string{"upd before snap": codeBadFrame, "too large": codeTooLarge, "empty frame": codeBadFrame, "bad colour": codeBadFrame}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, uint32(os.Getuid()))
			r.l.Run("r")
			c := r.dial(t)
			send(c, hello("r"))
			if name != "upd before snap" {
				send(c, snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["a"]}`, okCur))
				waitFor(t, 5*time.Second, "a screen", func() bool { return r.l.Source().Latest() != nil })
			}
			bad(c)
			waitFor(t, 5*time.Second, "the close", func() bool {
				return strings.Contains(r.log.String(), "screen_launcher_closed code="+want[name])
			})
			if r.l.Source().Latest() != nil {
				t.Fatal("the screen stayed after the launcher went")
			}
		})
	}
}

// A new connection that passes the checks replaces the older one; the older can draw no more.
func TestListenerReplacesOlderConnection(t *testing.T) {
	r := newRig(t, uint32(os.Getuid()))
	src := r.l.Source()
	r.l.Run("r")
	c1 := r.dial(t)
	send(c1, hello("r"))
	send(c1, snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["1"]}`, okCur))
	waitFor(t, 5*time.Second, "screen 1", func() bool { s := src.Latest(); return s != nil && s.Conn == 1 })

	// A refused connection does not replace it.
	bad := r.dial(t)
	send(bad, hello("other"))
	closedByPeer(bad)
	if s := src.Latest(); s == nil || s.Conn != 1 {
		t.Fatal("a refused connection changed the screen")
	}

	c2 := r.dial(t)
	send(c2, hello("r"))
	waitFor(t, 5*time.Second, "the old screen to go", func() bool { return src.Latest() == nil })
	send(c2, snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["2"]}`, okCur))
	waitFor(t, 5*time.Second, "screen 2", func() bool { s := src.Latest(); return s != nil && s.Conn == 2 })
	if !closedByPeer(c1) {
		t.Fatal("the older connection stayed open")
	}
	if src.Latest().Cells[0].T != "2" {
		t.Fatal("the older connection drew")
	}
}

// A second Run replaces the first: the first's end does nothing, and its id is no longer taken.
func TestListenerRunReplaces(t *testing.T) {
	r := newRig(t, uint32(os.Getuid()))
	endA := r.l.Run("a")
	r.l.Run("b")
	endA()
	c := r.dial(t)
	send(c, hello("b"))
	send(c, snapBody(20, 5, ``, okCur))
	waitFor(t, 5*time.Second, "a screen for run b", func() bool { return r.l.Source().Latest() != nil })
	c2 := r.dial(t)
	send(c2, hello("a"))
	waitFor(t, 5*time.Second, "run a refused", func() bool {
		return strings.Contains(r.log.String(), "screen_launcher_refused code="+codeWrongRun)
	})
	if r.l.Source().Latest() == nil {
		t.Fatal("a stale end or a refused hello cleared the screen")
	}
}

// The read pace: 45 frames written at once take more than two seconds to be read, and nothing
// closes for it.
func TestListenerPacesReads(t *testing.T) {
	r := newRig(t, uint32(os.Getuid()))
	src := r.l.Source()
	r.l.Run("r")
	c := r.dial(t)
	start := time.Now()
	send(c, hello("r"))
	send(c, snapBody(20, 5, ``, okCur))
	for i := 0; i < 43; i++ {
		send(c, updBody(`{"y":0,"x":0,"w":1,"t":["`+string(rune('a'+i%26))+`"]}`, okCur))
	}
	send(c, updBody(`{"y":0,"x":0,"w":1,"t":["!"]}`, okCur)) // frame 46
	waitFor(t, 5*time.Second, "the last frame", func() bool { s := src.Latest(); return s != nil && s.Cells[0].T == "!" })
	if el := time.Since(start); el < 2*time.Second-50*time.Millisecond {
		t.Fatalf("46 frames read in %v", el)
	}
	if strings.Contains(r.log.String(), "screen_launcher_closed") {
		t.Fatal("closed for rate")
	}
}

func TestListenSocketFile(t *testing.T) {
	dir := sockDir(t)
	path := filepath.Join(dir, "s")

	// Something that is not a socket is not removed.
	os.WriteFile(path, []byte("x"), 0o600)
	if _, err := Listen(Options{Path: path}); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("over a file: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "x" {
		t.Fatalf("the file was changed: %q %v", b, err)
	}
	os.Remove(path)

	// A stale socket is.
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	old.Close()
	l, err := Listen(Options{Path: path})
	if err != nil {
		t.Fatalf("over a stale socket: %v", err)
	}
	info, _ := os.Lstat(path)
	if info.Mode().Perm() != 0o666 {
		t.Fatalf("mode %v without setgid", info.Mode())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- l.Serve(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket left after Serve: %v", err)
	}

	// With the setgid bit on the directory, 0660. The directory takes our own group first: a
	// system may drop the bit for a group we are not in.
	_ = os.Chown(dir, -1, os.Getgid())
	if err := os.Chmod(dir, 0o700|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir); info.Mode()&os.ModeSetgid == 0 {
		t.Log("this system does not keep the setgid bit here; skipping the 0660 case")
	} else {
		l, err := Listen(Options{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		info, _ := os.Lstat(path)
		if info.Mode().Perm() != 0o660 {
			t.Fatalf("mode %v with setgid", info.Mode())
		}
		l.ln.Close()
	}
}

func TestListenRefusesUnsafeDirectory(t *testing.T) {
	dir := sockDir(t)
	if _, err := Listen(Options{Path: "s"}); err == nil {
		t.Fatal("a relative path was taken")
	}
	if _, err := Listen(Options{Path: filepath.Join(dir, "missing", "s")}); err == nil {
		t.Fatal("a missing directory was taken")
	}
	os.Chmod(dir, 0o770)
	if _, err := Listen(Options{Path: filepath.Join(dir, "s")}); err == nil || !strings.Contains(err.Error(), "chmod") {
		t.Fatalf("a group-writable directory: %v", err)
	}
	os.Chmod(dir, 0o700)
	// A directory under a directory others may write, with no sticky bit.
	sub := filepath.Join(dir, "open", "inner")
	os.MkdirAll(sub, 0o700)
	os.Chmod(filepath.Join(dir, "open"), 0o777)
	if _, err := Listen(Options{Path: filepath.Join(sub, "s")}); err == nil {
		t.Fatal("a directory under a writable one was taken")
	}
	os.Chmod(filepath.Join(dir, "open"), 0o700)
}

// A refusal is logged once until its code changes: a local user cannot fill the log.
func TestListenerCollapsesRefusals(t *testing.T) {
	r := newRig(t, uint32(os.Getuid())+1)
	for i := 0; i < 5; i++ {
		c := r.dial(t)
		closedByPeer(c)
	}
	if n := strings.Count(r.log.String(), "screen_launcher_refused"); n != 1 {
		t.Fatalf("%d refusal lines", n)
	}
}

// When Serve ends, connections that have not said hello yet are closed at once: their goroutines
// do not wait out the hello time.
func TestServeClosesConnectionsWaitingForHello(t *testing.T) {
	path := filepath.Join(sockDir(t), "s")
	l, err := Listen(Options{Path: path, HarnessUID: uint32(os.Getuid())})
	if err != nil {
		t.Fatal(err)
	}
	l.helloWait = time.Minute
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx) }()
	l.Run("r1")
	for range 4 {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	waitFor(t, 5*time.Second, "four waiting for their hello", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.pending == 4
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "the waiting connections' goroutines to end", func() bool {
		return runtime.NumGoroutine() <= before
	})
}
