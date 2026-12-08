//go:build unix

package launcher

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// The stop. The runner gives run-harness 5 s between its TERM and its KILL, and a KILL skips the
// clean-up, so the private directory goes first, before anything else is waited for. After a
// cancel: stopGrace, then the group's KILL and its wait (milliseconds), then the directory is
// removed at about 3 s; every later wait ends at once, because ctx has ended. Without a cancel the
// waits are readAfter, closeWait, closeWait and answerTimeout at most, and a cancel during any of
// them ends it. Under the runner the directory is also inside the runner's own, which the runner
// removes after a KILL too (privateParent).
const (
	replyQueue = 256                    // whole replies waiting for the harness to read them
	stopGrace  = 3 * time.Second        // between TERM and KILL
	readAfter  = 2 * time.Second        // how long the PTY is read after the harness ended
	closeWait  = 500 * time.Millisecond // for the PTY reader after the close, and for the socket writer
	locale     = "C.UTF-8"              // when the environment names no UTF-8 locale
	termType   = "xterm-256color"
)

// Stats are counts only; they never hold what the screen shows.
type Stats struct {
	PTYReads, PTYBytes      atomic.Int64 // read from the PTY
	Replies, RepliesRefused atomic.Int64 // allowed and refused answers from the emulator
	RepliesDropped          atomic.Int64 // allowed but dropped whole: the queue was full
	RepliesWritten          atomic.Int64 // written to the PTY
	FramesSent              atomic.Int64
	BatchesRefused          atomic.Int64 // not taken by the socket writer: sent again, merged
	BatchesLost             atomic.Int64 // taken but not written: a snapshot follows
	Connects                atomic.Int64
	EmulatorBroken          atomic.Bool
}

// Result is how the harness ended.
type Result struct {
	ExitCode int // the harness's own; 128+N when signal N ended it
}

// Run reads the prompt from o.Stdin, starts the harness on a PTY, waits for it and every process
// in its group, and prints the answer file to o.Stdout. ctx ending stops the harness: TERM, then
// KILL after stopGrace.
func Run(ctx context.Context, o Options) (Result, error) {
	if len(o.Command) == 0 {
		return Result{}, errors.New("no command")
	}
	if o.Cols == 0 {
		o.Cols, o.Rows = DefaultCols, DefaultRows
	}
	prompt, err := io.ReadAll(io.LimitReader(o.Stdin, maxPrompt+1))
	if err != nil {
		o.Log.Error("run_harness_not_started", "code", "prompt_unreadable")
		return Result{}, errors.New("the prompt could not be read")
	}
	if len(prompt) > maxPrompt {
		o.Log.Error("run_harness_not_started", "code", "prompt_too_large")
		return Result{}, errors.New("the prompt is too large")
	}
	fl, err := newFiles(prompt, privateParent())
	if err != nil {
		o.Log.Error("run_harness_not_started", "code", "temp_dir")
		return Result{}, errors.New("no private directory for the prompt")
	}
	defer fl.remove()

	var st Stats
	scr := newScreen(o.Cols, o.Rows)
	if o.hooks != nil && o.hooks.emulator != nil {
		o.hooks.emulator(scr)
	}
	cmd := exec.Command(o.Command[0], o.Command[1:]...)
	cmd.Env = environ(os.Environ(), fl)
	m, err := startPTY(cmd, o.Cols, o.Rows)
	if err != nil {
		scr.close()
		o.Log.Error("run_harness_not_started", "code", "command")
		return Result{}, errors.New("the command did not start")
	}
	if o.hooks != nil {
		m.wrote = o.hooks.ptyWrite
		if o.hooks.started != nil {
			o.hooks.started(&st)
		}
	}
	group := cmd.Process.Pid

	queue := make(chan reply, replyQueue)
	read := make(chan struct{})
	go readLoop(m, scr, &st, read)
	go drain(scr, queue, &st)
	go writeReplies(m, queue, &st)

	var snd *sender
	stopScreen := make(chan struct{})
	screenDone := make(chan struct{})
	if o.Screen != "" {
		var frameHook func([]byte)
		if o.hooks != nil {
			frameHook = o.hooks.frame
		}
		snd = newSender(o.Screen, os.Getenv("STAV_RUN_ID"), o.Log, frameHook)
		if o.hooks != nil && o.hooks.sender != nil {
			o.hooks.sender(snd)
		}
		snd.start()
		go screenLoop(scr, snd, stopScreen, screenDone)
	} else {
		close(screenDone)
	}

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case <-exited:
	case <-ctx.Done():
		_ = syscall.Kill(-group, syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(stopGrace):
			_ = syscall.Kill(-group, syscall.SIGKILL)
			<-exited
		}
	}
	// Whatever the harness left running in its group goes with it.
	_ = syscall.Kill(-group, syscall.SIGKILL)

	// The answer first, then the private directory: nothing below may keep the prompt on disk.
	var answer []byte
	aerr := errAnswerCancelled
	if ctx.Err() == nil { // a cancelled run's answer is not used
		answer, aerr = readAnswer(ctx, fl.answer)
	}
	fl.remove()

	// wait waits for ch, at most d, and not at all once ctx has ended.
	wait := func(ch <-chan struct{}, d time.Duration) {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ch:
		case <-t.C:
		case <-ctx.Done():
		}
	}
	wait(read, readAfter) // every writer of the PTY is gone, or one that left the group still holds it
	m.close()
	wait(read, closeWait)
	close(stopScreen)
	wait(screenDone, closeWait)
	if snd != nil {
		if ctx.Err() != nil {
			snd.close(0)
		} else {
			snd.close(closeWait)
		}
		st.FramesSent.Store(snd.sent.Load())
		st.BatchesRefused.Store(snd.refused.Load())
		st.BatchesLost.Store(snd.lost.Load())
		st.Connects.Store(snd.connects.Load())
	}
	scr.close()
	st.EmulatorBroken.Store(scr.broken.Load())

	res := Result{ExitCode: exitCode(cmd.ProcessState)}
	code := "ok"
	if aerr != nil {
		code = aerr.Error()
	} else if _, err := o.Stdout.Write(answer); err != nil {
		code = "stdout"
	}
	o.Log.Info("run_harness_ended", "exit_code", res.ExitCode, "answer", code,
		"pty_bytes", st.PTYBytes.Load(), "replies", st.Replies.Load(),
		"replies_refused", st.RepliesRefused.Load(), "replies_dropped", st.RepliesDropped.Load(),
		"frames_sent", st.FramesSent.Load(), "batches_refused", st.BatchesRefused.Load(),
		"batches_lost", st.BatchesLost.Load(), "connects", st.Connects.Load(),
		"emulator_broken", st.EmulatorBroken.Load())
	return res, nil
}

// readLoop is the PTY's one reader. It waits only for the emulator, which waits only for the
// drain, which never waits.
func readLoop(m *master, scr *screen, st *Stats, done chan<- struct{}) {
	defer close(done)
	buf := make([]byte, 32<<10)
	for {
		n, err := m.Read(buf)
		if n > 0 {
			st.PTYReads.Add(1)
			st.PTYBytes.Add(int64(n))
			scr.feed(buf[:n])
		}
		if err != nil { // EOF, or EIO on Linux once the last writer closed the PTY
			return
		}
	}
}

// drain takes the emulator's answers, one whole answer per read, keeps the allowed ones and queues
// them. When the queue is full it drops a whole answer, never part of one.
func drain(scr *screen, queue chan<- reply, st *Stats) {
	defer close(queue)
	buf := make([]byte, 4096)
	for {
		n, err := scr.e.Read(buf)
		if n > 0 {
			if r, ok := allowReply(buf[:n]); !ok {
				st.RepliesRefused.Add(1)
			} else {
				st.Replies.Add(1)
				select {
				case queue <- r:
				default:
					st.RepliesDropped.Add(1)
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// writeReplies is the PTY's one writer.
func writeReplies(m *master, queue <-chan reply, st *Stats) {
	for r := range queue {
		if err := m.writeReply(r); err != nil {
			for range queue { // the harness is gone: let the drain finish
			}
			return
		}
		st.RepliesWritten.Add(1)
	}
}

// screenLoop sends the screen while a socket is connected: a snapshot first and every snapshot
// interval, and the changed cells in between.
func screenLoop(scr *screen, snd *sender, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	defer func() {
		if recover() != nil { // a display bug must not end run-harness before it stops the harness
			scr.broken.Store(true)
		}
	}()
	cols, rows := scr.cols, scr.rows
	grid := make([]cell, cols*rows)
	var shadow []cell // what the far side has; nil before the first snapshot
	var shadowCur cursor
	// The snapshot interval counts from when the last snapshot was written, not from when it was
	// handed over: a snapshot of a large, busy screen can take longer than snapEvery to write, and
	// counting from the hand-over would then send nothing but snapshots, never an update.
	var lastSnap time.Time
	snapPending := false
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if !snd.connected() {
			shadow, snapPending = nil, false
			continue
		}
		if !snd.ready() { // the last batch is still being written
			continue
		}
		if snapPending {
			lastSnap, snapPending = time.Now(), false
		}
		cur, ok := scr.capture(grid)
		if !ok {
			continue
		}
		if shadow == nil || snd.wantsSnap() || time.Since(lastSnap) >= snapEvery {
			b := batch(runs(grid, nil, cols, rows), cur, true, cols, rows)
			if b != nil && snd.offer(b, true) {
				shadow = append(shadow[:0], grid...)
				shadowCur, snapPending = cur, true
				lastSnap = time.Now() // until it is written
			}
			continue
		}
		rs := runs(grid, shadow, cols, rows)
		if len(rs) == 0 && cur == shadowCur {
			continue
		}
		if b := batch(rs, cur, false, cols, rows); b != nil && snd.offer(b, false) {
			copy(shadow, grid)
			shadowCur = cur
		}
	}
}

// environ is the harness's environment: run-harness's own, with the prompt and answer files, a
// terminal type and a UTF-8 locale.
func environ(base []string, fl *files) []string {
	own := map[string]string{"STAV_PROMPT_FILE": fl.prompt, "STAV_ANSWER_FILE": fl.answer, "TERM": termType}
	var out []string
	vars := map[string]string{}
	for _, kv := range base {
		k, v, _ := strings.Cut(kv, "=")
		if _, ours := own[k]; ours || k == "COLUMNS" || k == "LINES" {
			continue
		}
		vars[k] = v
		out = append(out, kv)
	}
	for k, v := range own {
		out = append(out, k+"="+v)
	}
	if !utf8Locale(vars) {
		out = append(dropLocale(out), "LC_ALL="+locale)
	}
	return out
}

// utf8Locale reports whether the locale in force names UTF-8.
func utf8Locale(vars map[string]string) bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := vars[k]; v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}

func dropLocale(env []string) []string {
	out := env[:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, "LC_ALL=") {
			out = append(out, kv)
		}
	}
	return out
}

func exitCode(ps *os.ProcessState) int {
	if ps == nil {
		return 1
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}
