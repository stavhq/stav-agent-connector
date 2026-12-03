//go:build unix

package runner

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

const maxCountsFile = 4096

// run is one run of the harness command.
type run struct {
	req    harness.Request
	o      Options
	ctx    context.Context
	cancel context.CancelFunc
	ended  chan struct{} // closed when no process of the run is alive

	mu         sync.Mutex
	countsFile string
	last       harness.Counts
}

func (r *run) over() bool {
	select {
	case <-r.ended:
		return true
	default:
		return false
	}
}

// do starts the command and returns when every process of the run is dead.
func (r *run) do() (status, output string) {
	defer close(r.ended)
	dir, err := os.MkdirTemp("", "stav-run-")
	if err != nil {
		r.o.Log.Error("run_not_started", "run_id", r.req.RunID, "code", "temp_dir")
		return harness.Failed, ""
	}
	defer os.RemoveAll(dir)
	defer r.counts() // the last read, before the directory goes
	r.mu.Lock()
	r.countsFile = filepath.Join(dir, "counts.json")
	r.mu.Unlock()

	inR, inW, err1 := os.Pipe()
	outR, outW, err2 := os.Pipe()
	if err1 != nil || err2 != nil {
		r.o.Log.Error("run_not_started", "run_id", r.req.RunID, "code", "pipe")
		return harness.Failed, ""
	}
	cmd := exec.Command(r.o.Command[0], r.o.Command[1:]...)
	// Files, not writers: exec then has no goroutine that a leftover process could hold open.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, os.Stderr
	cmd.Env = environ(os.Environ(), r.req, r.countsFile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // its own process group, with its own number
	err = cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		r.o.Log.Error("run_not_started", "run_id", r.req.RunID, "code", "command")
		return harness.Failed, ""
	}
	go func() {
		io.WriteString(inW, r.req.Prompt)
		inW.Close()
	}()
	var out tail
	read := make(chan struct{})
	go func() {
		defer close(read)
		io.Copy(&out, outR)
	}()

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	timeout := time.NewTimer(time.Duration(r.req.MaxSeconds) * time.Second)
	defer timeout.Stop()
	p := procs{group: cmd.Process.Pid}
	select {
	case err := <-exited:
		status = harness.Finished
		if err != nil {
			status = harness.Failed
		}
		p.kill(0) // whatever it left running
	case <-r.ctx.Done():
		status = harness.Cancelled
		p.stop(exited, r.o.grace)
	case <-timeout.C:
		status = harness.Timeout
		p.stop(exited, r.o.grace)
	}
	// Every writer is dead, so the end of the output is there. The deadline is for a process that
	// left its group on a system where it cannot be found.
	outR.SetReadDeadline(time.Now().Add(time.Second))
	<-read
	outR.Close()
	inW.SetWriteDeadline(time.Now())
	return status, out.String()
}

// stop ends every process politely, then by force.
func (p procs) stop(exited <-chan error, grace time.Duration) {
	p.signal(syscall.SIGTERM)
	select {
	case <-exited:
		p.kill(grace)
	case <-time.After(grace):
		p.signal(syscall.SIGKILL)
		<-exited
		p.kill(0)
	}
}

// kill waits up to grace for the processes that are left, then kills them, and returns when none
// is alive. The first process must have been waited for.
func (p procs) kill(grace time.Duration) {
	deadline := time.Now().Add(grace)
	for p.alive() {
		if !time.Now().Before(deadline) {
			p.signal(syscall.SIGKILL)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func environ(base []string, req harness.Request, counts string) []string {
	own := map[string]string{"STAV_BASE_URL": req.Model.BaseURL, "STAV_API_KEY": req.Model.APIKey, "STAV_RUN_ID": req.RunID, "STAV_COUNTS_FILE": counts}
	var out []string
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if _, ours := own[k]; !ours {
			out = append(out, kv)
		}
	}
	for k, v := range own {
		out = append(out, k+"="+v)
	}
	return out
}

// counts reads the counts file. A file that is missing, half written or wrong changes nothing, and
// a count never goes down.
func (r *run) counts() harness.Counts {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.countsFile == "" {
		return r.last
	}
	f, err := os.OpenFile(r.countsFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r.last
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return r.last
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCountsFile))
	if err != nil {
		return r.last
	}
	var c struct {
		ToolCalls int64 `json:"tool_calls"`
		SubAgents int64 `json:"sub_agents"`
	}
	tree, err := strictjson.Parse(raw)
	if err != nil || strictjson.Decode(tree, &c) != nil {
		return r.last
	}
	r.last = r.last.Max(harness.Counts{ToolCalls: min(c.ToolCalls, frames.MaxCalls), SubAgents: min(c.SubAgents, frames.MaxSubAgents)})
	return r.last
}

// tail keeps the end of what is written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 4*harness.MaxOutput {
		t.b = append(t.b[:0], t.b[len(t.b)-harness.MaxOutput:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	b := t.b
	if len(b) > harness.MaxOutput {
		b = b[len(b)-harness.MaxOutput:]
	}
	return strings.ToValidUTF8(string(b), "")
}
