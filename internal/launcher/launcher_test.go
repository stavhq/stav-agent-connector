//go:build unix

package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// wholeReplies matches a run of whole, allowed replies.
var wholeReplies = regexp.MustCompile(`^(?:\x1b\[\??[0-9]+;[0-9]+R|\x1b\[\?62;1;6;22c|\x1b\[0n|\x1b\[\??[0-9]+;[0-4]\$y|\x1b\[>1;10;0c)*$`)

func TestPromptAndAnswer(t *testing.T) {
	l := launch(t, context.Background(), "answer", "", []string{"STAV_API_KEY=run-key", "LC_ALL=", "LANG=", "LC_CTYPE="}, "the prompt ✓", nil)
	if l.err != nil || l.res.ExitCode != 0 {
		t.Fatalf("err %v, exit %d, log %s", l.err, l.res.ExitCode, l.log.String())
	}
	var a map[string]string
	if err := json.Unmarshal(l.stdout.Bytes(), &a); err != nil {
		t.Fatalf("stdout is not the answer: %q", l.stdout.String())
	}
	if a["prompt"] != "the prompt ✓" || a["mode"] != "-rw-------" || a["key"] != "run-key" || a["term"] != "xterm-256color" || a["tty"] != "true" {
		t.Fatalf("answer %v", a)
	}
	if !strings.HasPrefix(a["locale"], locale+"|") {
		t.Fatalf("no UTF-8 locale for the harness: %q", a["locale"])
	}
	if _, err := os.Stat(a["dir"]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the private directory is still there: %v", err)
	}
}

func TestKeepsAUTF8Locale(t *testing.T) {
	l := launch(t, context.Background(), "answer", "", []string{"LC_ALL=", "LC_CTYPE=", "LANG=en_US.UTF-8"}, "p", nil)
	var a map[string]string
	if err := json.Unmarshal(l.stdout.Bytes(), &a); err != nil || a["locale"] != "|en_US.UTF-8" {
		t.Fatalf("answer %v %v", a, err)
	}
}

func TestExitCodeAndNoAnswer(t *testing.T) {
	l := launch(t, context.Background(), "big", "", nil, "", nil)
	if l.err != nil || l.res.ExitCode != 7 || l.stdout.Len() != 0 || !strings.Contains(l.log.String(), `"answer":"answer_missing"`) {
		t.Fatalf("err %v exit %d stdout %d log %s", l.err, l.res.ExitCode, l.stdout.Len(), l.log.String())
	}
}

// Clause 7: 10 MB printed over a few seconds with nobody watching, with a socket that reads
// nothing, and with no socket there at all: the same exit code, every byte read, and the read loop
// never stands still. With the stuck socket the writes really block (a small send buffer), so
// batches are lost and the socket is dialled again while the harness prints.
func TestUnwatched10MB(t *testing.T) {
	stuck := socketPath(t)
	peer(t, stuck, func(c net.Conn) { <-time.After(time.Minute); c.Close() }) // accepts, never reads
	for name, sock := range map[string]string{"no socket": "", "a socket that never reads": stuck, "no listener": socketPath(t)} {
		t.Run(name, func(t *testing.T) {
			var longest time.Duration
			var during int64 // bytes read while the writer was blocked
			stop := make(chan struct{})
			done := make(chan struct{})
			var snd atomic.Pointer[sender]
			l := launch(t, context.Background(), "slowbig", sock, nil, "", func(h *hooks) {
				h.sender = func(s *sender) {
					// Longer than the stall limit below: a read path that waited on a blocked write fails.
					s.writeTimeout, s.sendBuffer = 1500*time.Millisecond, 4096
					snd.Store(s)
				}
				h.started = func(st *Stats) {
					go func() {
						defer close(done)
						last, lastAt := int64(0), time.Now()
						for {
							select {
							case <-stop:
								return
							case <-time.After(5 * time.Millisecond):
							}
							n := st.PTYBytes.Load()
							if n != last {
								if s := snd.Load(); last > 0 && s != nil && s.lost.Load() > 0 {
									during += n - last
								}
								last, lastAt = n, time.Now()
							} else if n > 0 && n < 10<<20 { // from the first byte to the last
								longest = max(longest, time.Since(lastAt))
							}
						}
					}()
				}
			})
			close(stop)
			<-done
			if l.err != nil || l.res.ExitCode != 7 {
				t.Fatalf("err %v exit %d", l.err, l.res.ExitCode)
			}
			if got := l.statsFromLog(t, "pty_bytes"); got < 10<<20 {
				t.Fatalf("read %d bytes", got)
			}
			if longest > 500*time.Millisecond {
				t.Fatalf("the read loop stood still for %v", longest)
			}
			t.Logf("longest pause %v, frames %d, lost %d, connects %d", longest,
				l.statsFromLog(t, "frames_sent"), l.statsFromLog(t, "batches_lost"), l.statsFromLog(t, "connects"))
			if sock == stuck {
				if l.statsFromLog(t, "connects") < 2 || l.statsFromLog(t, "batches_lost") < 1 {
					t.Fatal("the writer never blocked: the test proves nothing")
				}
				if during == 0 {
					t.Fatal("nothing was read after the writer first blocked")
				}
			}
		})
	}
}

// Clause 8: the start-up queries get exactly these bytes, watched or not, and nothing for OSC 52,
// CSI 21t, DCS and ENQ.
func TestStartupReplies(t *testing.T) {
	want := strings.Join([]string{
		`"\x1b[c" -> "\x1b[?62;1;6;22c"`,
		`"\x1b[0c" -> "\x1b[?62;1;6;22c"`,
		`"\x1b[>c" -> "\x1b[>1;10;0c"`,
		`"\x1b[5n" -> "\x1b[0n"`,
		`"\x1b[3;9H\x1b[6n" -> "\x1b[3;9R"`,
		`"\x1b[?6n" -> "\x1b[?3;9R"`,
		`"\x1b[?25$p" -> "\x1b[?25;1$y"`,
		`"\x1b[?2004$p" -> "\x1b[?2004;2$y"`,
		`"\x1b[4$p" -> "\x1b[4;0$y"`,
		`"\x1b]52;c;?\a" -> ""`,
		`"\x1b]52;c;?\x1b\\" -> ""`,
		`"\x1b[21t" -> ""`,
		`"\x1bP$qm\x1b\\" -> ""`,
		`"\x1bP+q544e\x1b\\" -> ""`,
		`"\x05" -> ""`,
		`"\x1b[?2048h" -> ""`,
		`"\x1b]11;?\a" -> ""`,
		`"\x1b[14t" -> ""`,
	}, "\n") + "\n"
	reading := socketPath(t)
	var fr frameReader
	peer(t, reading, fr.serve)
	stuck := socketPath(t)
	peer(t, stuck, func(c net.Conn) { <-time.After(time.Minute); c.Close() })
	for name, sock := range map[string]string{"unwatched": "", "watched": reading, "socket never read": stuck} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			out, gate := filepath.Join(dir, "q"), filepath.Join(dir, "go")
			if sock == "" {
				os.WriteFile(gate, nil, 0o600)
			}
			// With a socket, the queries start only once the hello and the snapshot are written.
			var mu sync.Mutex
			frames := 0
			l := launch(t, context.Background(), "querier", sock, []string{"OUT=" + out, "GO=" + gate}, "", func(h *hooks) {
				h.frame = func([]byte) {
					mu.Lock()
					defer mu.Unlock()
					if frames++; frames == 2 {
						os.WriteFile(gate, nil, 0o600)
					}
				}
			})
			got, _ := os.ReadFile(out)
			if l.err != nil || l.res.ExitCode != 0 || string(got) != want {
				t.Fatalf("err %v exit %d\ngot:\n%s\nwant:\n%s", l.err, l.res.ExitCode, got, want)
			}
			if sock != "" && l.statsFromLog(t, "connects") < 1 {
				t.Fatal("the socket was never connected")
			}
			if !wholeReplies.Match(l.pty.bytes()) {
				t.Fatalf("written to the PTY: %q", l.pty.bytes())
			}
		})
	}
}

// 100k queries with stdin never read: the harness gets whole replies only, and everything written
// to the PTY is whole replies (a cut tail only once the harness is gone).
func TestReplyFlood(t *testing.T) {
	out := filepath.Join(t.TempDir(), "back")
	l := launch(t, context.Background(), "flood", "", []string{"OUT=" + out}, "", nil)
	if l.err != nil || l.res.ExitCode != 7 {
		t.Fatalf("err %v exit %d", l.err, l.res.ExitCode)
	}
	got, _ := os.ReadFile(out)
	if len(got) == 0 || !wholeReplies.Match(got) {
		t.Fatalf("the harness read %d bytes, whole replies: %v", len(got), wholeReplies.Match(got))
	}
	// Each write is one whole reply. Only the last may be cut, and only when it failed: a write to
	// the master fails once the harness is gone, never while it lives.
	ws := l.pty.all()
	for i, w := range ws {
		whole := wholeReplies.Match(w.b) && len(w.b) > 0
		if !whole && (i != len(ws)-1 || w.err == nil) {
			t.Fatalf("write %d of %d is %q (error %v)", i, len(ws), w.b, w.err)
		}
	}
	if l.statsFromLog(t, "replies") == 0 || l.statsFromLog(t, "replies_dropped") == 0 {
		t.Fatalf("log %s", l.log.String())
	}
}

// The answer file: anything but a regular file of at most MaxOutput bytes fails cleanly.
func TestAnswerFile(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	os.WriteFile(ok, []byte(`{"outcome":"done"}`), 0o600)
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	os.Symlink("/dev/zero", link)
	big := filepath.Join(dir, "big")
	f, _ := os.Create(big)
	if err := f.Truncate(2 << 30); err != nil {
		t.Fatal(err)
	}
	f.Close()
	cases := map[string]error{ok: nil, fifo: errAnswerNotRegular, link: errAnswerNotRegular, big: errAnswerTooLarge,
		filepath.Join(dir, "none"): errAnswerMissing, dir: errAnswerNotRegular}
	for path, want := range cases {
		start := time.Now()
		b, err := readAnswer(context.Background(), path)
		if err != want || time.Since(start) > time.Second || (want == nil) != (len(b) > 0) {
			t.Errorf("%s: %v (%d bytes, %v), want %v", filepath.Base(path), err, len(b), time.Since(start), want)
		}
	}
}

// Stopping: TERM to the harness's group, and its exit code says so.
func TestStopOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(500*time.Millisecond, cancel)
	start := time.Now()
	l := launch(t, ctx, "sleep", "", nil, "", nil)
	if l.err != nil || l.res.ExitCode != 128+int(syscall.SIGTERM) || time.Since(start) > 4*time.Second {
		t.Fatalf("err %v exit %d after %v", l.err, l.res.ExitCode, time.Since(start))
	}
}

// A cancelled run whose harness ignores TERM and leaves a process holding the terminal: the
// private directory, with the prompt in it, is gone well inside the runner's 5 s, and so is
// run-harness.
func TestStopRemovesThePromptFirst(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	ctx, cancel := context.WithCancel(context.Background())
	var cancelledAt atomic.Int64
	sinceCancel := func() time.Duration { return time.Since(time.Unix(0, cancelledAt.Load())) }
	gone := make(chan time.Duration, 1)
	go func() {
		var dir string
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if dir == "" {
				if b, err := os.ReadFile(out); err == nil {
					if _, d, ok := strings.Cut(string(b), "\n"); ok {
						dir = d // the helper ignores TERM now: cancel
						cancelledAt.Store(time.Now().UnixNano())
						cancel()
					}
				}
				continue
			}
			if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) && cancelledAt.Load() != 0 {
				gone <- sinceCancel()
				return
			}
		}
		gone <- -1
	}()
	l := launch(t, ctx, "stubborn", "", []string{"OUT=" + out}, "the prompt", nil)
	took := sinceCancel()
	if b, err := os.ReadFile(out); err == nil {
		if pid, err := strconv.Atoi(strings.SplitN(string(b), "\n", 2)[0]); err == nil {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	if l.err != nil || l.res.ExitCode != 128+int(syscall.SIGKILL) {
		t.Fatalf("err %v exit %d", l.err, l.res.ExitCode)
	}
	d := <-gone
	if d < 0 || d > stopGrace+500*time.Millisecond || took > 4*time.Second {
		t.Fatalf("the directory went after %v, run-harness ended after %v", d, took)
	}
}

// Under the runner the private directory is inside the runner's own, which the runner removes
// even when it has to kill run-harness. A directory that is open to others is not used.
func TestPrivateDirUnderTheRunner(t *testing.T) {
	run := t.TempDir()
	os.Chmod(run, 0o700)
	for _, c := range []struct {
		mode   os.FileMode
		inside bool
	}{{0o700, true}, {0o755, false}} {
		os.Chmod(run, c.mode)
		l := launch(t, context.Background(), "answer", "", []string{"STAV_COUNTS_FILE=" + filepath.Join(run, "counts.json")}, "p", nil)
		var a map[string]string
		if err := json.Unmarshal(l.stdout.Bytes(), &a); err != nil {
			t.Fatalf("answer %q", l.stdout.String())
		}
		real, _ := filepath.EvalSymlinks(run)
		got, _ := filepath.EvalSymlinks(filepath.Dir(a["dir"]))
		if (filepath.Dir(a["dir"]) == run || got == real) != c.inside {
			t.Fatalf("mode %v: the private directory is %s, the runner's %s", c.mode, a["dir"], run)
		}
	}
}

// A process the harness leaves in its group ends with it.
func TestKillsTheGroup(t *testing.T) {
	l := launch(t, context.Background(), "spawn", "", nil, "", nil)
	pid, err := strconv.Atoi(l.stdout.String())
	if err != nil || l.res.ExitCode != 0 {
		t.Fatalf("answer %q exit %d", l.stdout.String(), l.res.ExitCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the process the harness left is still alive")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The canary on the screen reaches the socket, and no log, no file and not standard output.
func TestCanaryStaysOnTheScreen(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	sock := socketPath(t)
	var fr frameReader
	peer(t, sock, fr.serve)
	l := launch(t, context.Background(), "canary", sock, []string{"STAV_RUN_ID=run-42"}, "prompt", nil)
	if l.err != nil || l.res.ExitCode != 0 {
		t.Fatalf("err %v exit %d", l.err, l.res.ExitCode)
	}
	if strings.Contains(l.log.String(), canary) || strings.Contains(l.stdout.String(), canary) {
		t.Fatal("the canary reached the log or standard output")
	}
	filepath.Walk(tmp, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), canary) {
				t.Errorf("the canary is in %s", p)
			}
		}
		if err == nil && p != tmp {
			t.Errorf("left behind: %s", p)
		}
		return nil
	})
	frames, sizes, bad := fr.all()
	if len(bad) > 0 || len(frames) < 2 {
		t.Fatalf("frames %d, bad %v", len(frames), bad)
	}
	if frames[0]["t"] != "hello" || frames[0]["p"] != float64(1) || frames[0]["run"] != "run-42" || len(frames[0]) != 3 {
		t.Fatalf("hello %v", frames[0])
	}
	if frames[1]["t"] != "snap" || frames[1]["cols"] != float64(80) || frames[1]["rows"] != float64(24) {
		t.Fatalf("first after the hello %v", frames[1])
	}
	for _, s := range sizes {
		if s > maxFrame {
			t.Fatalf("a frame of %d bytes", s)
		}
	}
	text := ""
	for _, f := range frames {
		raw, _ := json.Marshal(f)
		text += string(raw)
	}
	for _, s := range []string{`"C","A","N","A","R","Y"`, `"日"`, "👩‍👩‍👧", `"fg":2`, `"b":true`} {
		if !strings.Contains(text, s) {
			t.Errorf("the frames lack %q", s)
		}
	}
}

// What the emulator draws, cell by cell.
func TestCells(t *testing.T) {
	scrCh := make(chan *screen, 1)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan []cell, 1)
	var cur cursor
	go func() {
		defer cancel()
		scr := <-scrCh
		g := make([]cell, 80*24)
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			cur, _ = scr.capture(g)
			if g[9*80+14].t == "e" { // "cursor-here" is drawn last
				break
			}
		}
		got <- g
	}()
	launch(t, ctx, "tui", "", nil, "", func(h *hooks) { h.emulator = func(s *screen) { scrCh <- s } })
	g := <-got
	at := func(x, y int) cell { return g[y*80+x] }
	checks := []struct {
		x, y int
		want cell
	}{
		{0, 0, cell{t: "B", w: 1, fg: 1, bg: -1, b: true}},
		{8, 0, cell{t: "U", w: 1, fg: 202, bg: -1, u: true}},
		{14, 0, cell{t: "R", w: 1, fg: -1, bg: -1, r: true}},
		{18, 0, cell{t: "T", w: 1, fg: 40, bg: 18}},
		{5, 1, cell{t: "日", w: 2, fg: -1, bg: -1}},
		{6, 1, cell{}},
		{5, 2, cell{t: "é", w: 1, fg: -1, bg: -1}},
		{7, 2, cell{t: "ạ̈", w: 1, fg: -1, bg: -1}},
		{4, 3, cell{t: "👩‍👩‍👧", w: 2, fg: -1, bg: -1}},
		{7, 3, cell{t: "👍🏽", w: 2, fg: -1, bg: -1}},
		{10, 3, cell{t: "🇳🇴", w: 2, fg: -1, bg: -1}},
		{5, 4, cell{t: "a", w: 1, fg: -1, bg: -1}}, // the emulator drops the bidi override
		{6, 4, cell{t: "b", w: 1, fg: -1, bg: -1}},
	}
	for _, c := range checks {
		if at(c.x, c.y) != c.want {
			t.Errorf("cell (%d,%d) = %+v, want %+v", c.x, c.y, at(c.x, c.y), c.want)
		}
	}
	if cur != (cursor{X: 15, Y: 9, V: false}) {
		t.Errorf("cursor %+v", cur)
	}
}

func (l *launched) statsFromLog(t *testing.T, key string) int64 {
	t.Helper()
	for _, line := range strings.Split(l.log.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "run_harness_ended" {
			if v, ok := m[key].(float64); ok {
				return int64(v)
			}
		}
	}
	t.Fatalf("no %s in the log: %s", key, l.log.String())
	return 0
}
