//go:build unix

package launcher

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/term"
)

// The tests start this test binary again as the harness, with LAUNCHER_HELPER naming what it does.
func TestMain(m *testing.M) {
	if h := os.Getenv("LAUNCHER_HELPER"); h != "" {
		os.Exit(helper(h))
	}
	os.Exit(m.Run())
}

const canary = "CANARY-7f3a9c-SCREEN-ONLY"

// The queries of the start-up test, in order.
var startupQueries = []string{
	"\x1b[c", "\x1b[0c", "\x1b[>c", "\x1b[5n", "\x1b[3;9H\x1b[6n", "\x1b[?6n", "\x1b[?25$p", "\x1b[?2004$p",
	"\x1b[4$p", "\x1b]52;c;?\x07", "\x1b]52;c;?\x1b\\", "\x1b[21t", "\x1bP$qm\x1b\\", "\x1bP+q544e\x1b\\",
	"\x05", "\x1b[?2048h", "\x1b]11;?\x07", "\x1b[14t",
}

func helper(name string) int {
	switch name {
	case "big": // 10 MB of text, never reads
		w := bufio.NewWriterSize(os.Stdout, 64<<10)
		for n, i := 0, 0; n < 10<<20; i++ { // every line differs, so the screen keeps changing
			line := fmt.Sprintf("%09d %s\r\n", i, strings.Repeat("y", 88))
			w.WriteString(line)
			n += len(line)
		}
		w.Flush()
		return 7
	case "slowbig": // 10 MB of text over a few seconds, never reads
		chunk := []byte(strings.Repeat(strings.Repeat("z", 98)+"\r\n", 40)) // 4,000 bytes
		// Paced by the clock, not by a sleep count: a 1 ms sleep is far shorter on some systems
		// than others, and the run must outlast the test's write timeout and a redial.
		const total, span = 10 << 20, 4500 * time.Millisecond
		start := time.Now()
		for n, i := 0, 0; n < total; i++ {
			copy(chunk, fmt.Sprintf("%09d", i)) // every chunk differs, so the screen keeps changing
			os.Stdout.Write(chunk)
			n += len(chunk)
			if ahead := time.Duration(int64(span)*int64(n)/total) - time.Since(start); ahead > 0 {
				time.Sleep(ahead)
			}
		}
		return 7
	case "stubborn": // ignores TERM, and leaves a process in another session that holds the terminal
		signal.Ignore(syscall.SIGTERM)
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "LAUNCHER_HELPER=holder")
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			return 5
		}
		os.WriteFile(os.Getenv("OUT"), []byte(fmt.Sprintf("%d\n%s", c.Process.Pid, filepath.Dir(os.Getenv("STAV_PROMPT_FILE")))), 0o600)
		time.Sleep(time.Hour)
		return 0
	case "holder":
		signal.Ignore(syscall.SIGTERM)
		time.Sleep(time.Hour)
		return 0
	case "flood": // raw mode; 10 MB of text with 100k queries in it; never reads until the end
		if _, err := term.MakeRaw(0); err != nil {
			return 3
		}
		w := bufio.NewWriterSize(os.Stdout, 64<<10)
		line := strings.Repeat("x", 99) + "\r\n"
		qs := []string{"\x1b[6n", "\x1b[c", "\x1b[5n", "\x1b[?2004$p", "\x1b[>c"}
		for total, q := 0, 0; total < 10<<20 || q < 100000; {
			if total < 10<<20 {
				w.WriteString(line)
				total += len(line)
			}
			if q < 100000 {
				w.WriteString(qs[q%len(qs)])
				q++
			}
		}
		w.Flush()
		if out := os.Getenv("OUT"); out != "" {
			os.WriteFile(out, readFor(300*time.Millisecond, time.Second), 0o600)
		}
		return 7
	case "querier": // raw mode; each start-up query and what came back, into OUT; waits for GO
		if _, err := term.MakeRaw(0); err != nil {
			return 3
		}
		if gate := os.Getenv("GO"); gate != "" {
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				if _, err := os.Stat(gate); err == nil {
					break
				}
				if time.Now().After(deadline) {
					return 6
				}
			}
		}
		in := reader()
		var out bytes.Buffer
		// Each query is followed by one for a mode nobody has, and its answer ends what the query got.
		const sentinel, sentinelReply = "\x1b[?7777$p", "\x1b[?7777;0$y"
		for _, q := range startupQueries {
			os.Stdout.WriteString(q + sentinel)
			got, ok := in.until([]byte(sentinelReply), 10*time.Second)
			if !ok {
				fmt.Fprintf(&out, "%q -> no sentinel\n", q)
				break
			}
			fmt.Fprintf(&out, "%q -> %q\n", q, got)
		}
		os.WriteFile(os.Getenv("OUT"), out.Bytes(), 0o600)
		return 0
	case "listen": // raw mode; everything that reaches stdin in 1.5 s, into OUT
		if _, err := term.MakeRaw(0); err != nil {
			return 3
		}
		fmt.Print("listening\r\n")
		os.WriteFile(os.Getenv("OUT"), readFor(0, 1500*time.Millisecond), 0o600)
		return 0
	case "canary": // the canary on the screen and on stderr; a plain answer
		fmt.Print("\x1b[1;32m" + canary + "\x1b[0m wide:日本語 zwj:👩‍👩‍👧\r\n")
		fmt.Fprint(os.Stderr, canary+"\r\n")
		time.Sleep(900 * time.Millisecond)
		os.WriteFile(os.Getenv("STAV_ANSWER_FILE"), []byte(`{"outcome":"done","fields":{}}`), 0o600)
		return 0
	case "answer": // the answer names the prompt, its file mode and the environment
		p, err := os.ReadFile(os.Getenv("STAV_PROMPT_FILE"))
		if err != nil {
			return 4
		}
		info, _ := os.Stat(os.Getenv("STAV_PROMPT_FILE"))
		a, _ := json.Marshal(map[string]string{"prompt": string(p), "mode": info.Mode().Perm().String(),
			"dir": filepath.Dir(os.Getenv("STAV_PROMPT_FILE")), "key": os.Getenv("STAV_API_KEY"),
			"term": os.Getenv("TERM"), "locale": os.Getenv("LC_ALL") + "|" + os.Getenv("LANG"),
			"tty": strconv.FormatBool(term.IsTerminal(0))})
		os.WriteFile(os.Getenv("STAV_ANSWER_FILE"), a, 0o600)
		return 0
	case "tui": // alt screen, styles, wide cells, combining marks, emoji ZWJ
		fmt.Print("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
		fmt.Print("\x1b[1;31mBOLDRED\x1b[0m \x1b[4;38;5;202mUL202\x1b[0m \x1b[7mREV\x1b[0m \x1b[38;2;10;200;30;48;2;0;0;128mTRUE\x1b[0m\r\n")
		fmt.Print("wide:日本語|\r\n")
		fmt.Print("comb:é|ạ̈|\r\n")
		fmt.Print("zwj:👩‍👩‍👧|👍🏽|🇳🇴|\r\n")
		fmt.Print("bidi:a‮b|\r\n")
		fmt.Print("\x1b[10;5Hcursor-here")
		time.Sleep(time.Hour)
		return 0
	case "spawn": // leaves a process running in its group; its pid is the answer
		c := exec.Command("sleep", "300")
		if err := c.Start(); err != nil {
			return 5
		}
		os.WriteFile(os.Getenv("STAV_ANSWER_FILE"), []byte(strconv.Itoa(c.Process.Pid)), 0o600)
		return 0
	case "sleep":
		fmt.Print("sleeping\r\n")
		time.Sleep(time.Hour)
		return 0
	}
	return 99
}

// inbox reads stdin in the background.
type inbox struct{ ch chan []byte }

func reader() *inbox {
	in := &inbox{ch: make(chan []byte, 1024)}
	go func() {
		for {
			b := make([]byte, 4096)
			n, err := os.Stdin.Read(b)
			if n > 0 {
				in.ch <- b[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	return in
}

func (in *inbox) collect(d time.Duration) []byte {
	var got []byte
	t := time.After(d)
	for {
		select {
		case b := <-in.ch:
			got = append(got, b...)
		case <-t:
			return got
		}
	}
}

// until reads until the input ends with end, and returns what came before it.
func (in *inbox) until(end []byte, d time.Duration) ([]byte, bool) {
	var got []byte
	t := time.After(d)
	for !bytes.HasSuffix(got, end) {
		select {
		case b := <-in.ch:
			got = append(got, b...)
		case <-t:
			return got, false
		}
	}
	return got[:len(got)-len(end)], true
}

// readFor waits, then reads stdin until it has been quiet for quiet.
func readFor(wait, quiet time.Duration) []byte {
	time.Sleep(wait)
	in := reader()
	var got []byte
	for {
		b := in.collect(quiet)
		if len(b) == 0 {
			return got
		}
		got = append(got, b...)
	}
}

// --- the launcher side ---

// recorder keeps every byte written to the PTY, and each write apart with its error.
type recorder struct {
	mu     sync.Mutex
	b      []byte
	writes []ptyWrite
}

type ptyWrite struct {
	b   []byte
	err error
}

func (r *recorder) add(p []byte) { r.addWrite(p, nil) }

func (r *recorder) addWrite(p []byte, err error) {
	r.mu.Lock()
	r.b = append(r.b, p...)
	r.writes = append(r.writes, ptyWrite{bytes.Clone(p), err})
	r.mu.Unlock()
}

func (r *recorder) all() []ptyWrite {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ptyWrite(nil), r.writes...)
}

func (r *recorder) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.b)
}

type launched struct {
	res    Result
	err    error
	stdout bytes.Buffer
	log    bytes.Buffer
	pty    recorder
	frames recorder
	stats  *Stats
}

// launch runs the launcher on this binary as the helper h.
func launch(t *testing.T, ctx context.Context, h string, socket string, env []string, stdin string, hk func(*hooks)) *launched {
	t.Helper()
	for _, kv := range append([]string{"LAUNCHER_HELPER=" + h}, env...) {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	l := &launched{}
	statsCh := make(chan *Stats, 1)
	o := Options{Command: []string{os.Args[0]}, Screen: socket, Cols: 80, Rows: 24,
		Stdin: strings.NewReader(stdin), Stdout: &l.stdout,
		Log:   slog.New(slog.NewJSONHandler(&lockedWriter{w: &l.log}, nil)),
		hooks: &hooks{ptyWrite: l.pty.addWrite, frame: l.frames.add, started: func(s *Stats) { statsCh <- s }}}
	if hk != nil {
		hk(o.hooks)
	}
	l.res, l.err = Run(ctx, o)
	select {
	case l.stats = <-statsCh:
	default:
		l.stats = &Stats{}
	}
	return l
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// socketPath is a fresh, short socket path (macOS allows 104 bytes).
func socketPath(t *testing.T) string {
	dir, err := os.MkdirTemp("/tmp", "ls")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

// peer listens on a socket and hands each connection to serve.
func peer(t *testing.T, path string, serve func(net.Conn)) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
}

// frameReader reads the socket's frames.
type frameReader struct {
	mu     sync.Mutex
	frames []map[string]any
	sizes  []int
	bad    []string
}

func (f *frameReader) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		var n [4]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint32(n[:]))
		body := make([]byte, size)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		var m map[string]any
		f.mu.Lock()
		if err := json.Unmarshal(body, &m); err != nil {
			f.bad = append(f.bad, err.Error())
		}
		f.frames = append(f.frames, m)
		f.sizes = append(f.sizes, size+4)
		f.mu.Unlock()
	}
}

func (f *frameReader) all() ([]map[string]any, []int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.frames...), append([]int(nil), f.sizes...), append([]string(nil), f.bad...)
}
