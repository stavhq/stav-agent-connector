// Package task runs one task at a time (PROTOCOL.md § One task at a time, and lost connections):
// it checks the template, starts the harness through its runner, keeps the budget, checks the
// answer and makes the result frame. A task does not end with the connection.
//
// Everything the harness writes is untrusted and stays on this machine. Only the frames package
// can make a frame, and only from checked values. Log lines hold ids, codes and numbers.
package task

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/access"
	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/meter"
	"github.com/stavhq/stav-agent-connector/internal/prompt"
	"github.com/stavhq/stav-agent-connector/internal/report"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/template"
)

// Result codes this package gives itself (definitions/v1.json error_codes).
const (
	codeAgentFailed = "agent_failed"
	codeUnreachable = "agent_unreachable"
	codeTimeout     = "agent_timeout"
	codeCancelled   = "cancelled"
)

// Why a task's context ends.
var (
	errCancelled = errors.New("cancelled")
	errStopped   = errors.New("the connector stops")
)

// maxMinutes keeps a limit the definition leaves open inside what the runner takes.
const maxMinutes = 24 * 60

// Options for New.
type Options struct {
	Def       *definition.Definition
	Dir       *state.Dir
	Crossings *crossinglog.Log
	Log       *slog.Logger

	// Runner is nil when no harness is set up: every task then fails as agent_unreachable.
	Runner *harness.Client
	Proxy  *meter.Proxy
	// ProxyURL is what the harness is told, with no /v1.
	ProxyURL string
	// Access reads the harness's tools and adds the declared codes. It runs before every task.
	Access func(context.Context) (access.Set, error)
	// Index is the code index of the last hello; nil when there is none.
	Index func() *codeindex.Index
	// Feed is told when a task starts and ends; nil when nobody can watch. The proxy has the same.
	Feed *feed.Feed
	// Desk keeps the task's clock and its questions to a person.
	Desk *ask.Desk
	// OnRun is told the run id just before a run starts, and its end is called once when the run
	// is over (the screen of a harness under run-harness belongs to that run). Nil: nothing.
	OnRun func(runID string) (end func())

	Timings Timings
}

// Timings; zero takes the contract's value.
type Timings struct {
	Poll        time.Duration // between questions to the runner: 2 s
	Progress    time.Duration // between progress frames, at least: 10 s
	Unreachable time.Duration // a runner that does not answer before a run: 10 s
	Busy        time.Duration // a runner that does not get idle: 60 s
	Silent      time.Duration // a runner that does not answer during a run: 30 s
	StopWait    time.Duration // for a run to end after a cancel: 10 s
	Retry       time.Duration // before a result that could not be logged is tried again: 10 s
}

func (t *Timings) defaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&t.Poll, 2*time.Second)
	def(&t.Progress, 10*time.Second)
	def(&t.Unreachable, 10*time.Second)
	def(&t.Busy, time.Minute)
	def(&t.Silent, 30*time.Second)
	def(&t.StopWait, 10*time.Second)
	def(&t.Retry, 10*time.Second)
}

// Manager holds the task under way and the outbox.
type Manager struct {
	o       Options
	recheck chan struct{}

	mu    sync.Mutex
	box   box
	send  func([]byte) error // nil while there is no connection
	cur   *job
	retry *time.Timer // of a result that could not be logged
}

// job is one task from its frame to its result.
type job struct {
	id      string
	started time.Time
	ctx     context.Context
	stop    context.CancelCauseFunc
	done    chan struct{}
}

// New reads the outbox. Call it once, before the first connection.
func New(o Options) (*Manager, error) {
	o.Timings.defaults()
	m := &Manager{o: o, recheck: make(chan struct{}, 1)}
	return m, m.load()
}

// Recheck fires when a task found that the agent may not be online any more.
func (m *Manager) Recheck() <-chan struct{} { return m.recheck }

// Connected gives the connection to send on, right after the hello, and sends what the broker must
// have again.
func (m *Manager) Connected(send func([]byte) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.send = send
	if m.box.TaskID != "" {
		m.again()
	}
}

// Disconnected: frames wait in the outbox from now on. The task goes on.
func (m *Manager) Disconnected() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.send = nil
}

// Busy reports whether a task is under way.
func (m *Manager) Busy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur != nil
}

// Abort ends the task under way as agent_failed and returns when its result is made.
func (m *Manager) Abort() {
	m.mu.Lock()
	j := m.cur
	m.mu.Unlock()
	if j != nil {
		j.stop(errStopped)
		<-j.done
	}
}

// Cancel ends the task with this id, if it is under way.
func (m *Manager) Cancel(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil && m.cur.id == id {
		m.cur.stop(errCancelled)
	}
}

// Start takes a task frame. It returns at once.
func (m *Manager) Start(in frames.Incoming) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil && m.cur.id == in.TaskID && m.box.TaskID != in.TaskID {
		return // taken, and waiting for the last one to end
	}
	if m.box.TaskID == in.TaskID {
		m.again()
		return
	}
	last := m.cur
	if last != nil {
		last.stop(errStopped) // the broker gives a new task only when it has ended the last one
	}
	j := &job{id: in.TaskID, started: time.Now(), done: make(chan struct{})}
	j.ctx, j.stop = context.WithCancelCause(context.Background())
	m.cur = j
	go func() {
		if last != nil {
			<-last.done
		}
		m.run(j, in)
		m.mu.Lock()
		if m.cur == j {
			m.cur = nil
		}
		m.mu.Unlock()
		j.stop(nil)
		close(j.done)
	}()
}

// outcome is how a task ended; exactly one of done, cannot and failed is set.
type outcome struct {
	done    *reply
	cannot  string // a reason
	missing string
	part    string // of the budget
	failed  string // an error code
}

func (o outcome) String() string {
	if o.done != nil {
		return "done"
	}
	return o.cannot + o.failed
}

// state is the result frame's state.
func (o outcome) state() string {
	switch {
	case o.done != nil:
		return "done"
	case o.cannot != "":
		return "cannot"
	}
	return "failed"
}

func failed(code string) outcome { return outcome{failed: code} }
func spent(part string) outcome  { return outcome{cannot: "budget", part: part} }

// run takes a task from its frame to its result frame.
func (m *Manager) run(j *job, in frames.Incoming) {
	if !m.accept(j.id) {
		return
	}
	m.o.Log.Info("task_accepted", "task_id", j.id)
	m.o.Feed.Start(j.id)
	w := &work{m: m, j: j, counted: meter.NewTask(j.id, 0, 0), rep: report.Report{TaskID: j.id, Started: j.started.UTC(), Outputs: []string{}}}
	out := w.do(in)
	c := w.counters()
	f, err := build(j.id, out, c)
	if err != nil {
		m.o.Log.Error("result_not_built", "task_id", j.id, "error", err.Error())
		out = failed(codeAgentFailed)
		if f, err = frames.BuildFailed(j.id, codeAgentFailed, c); err != nil {
			f, _ = frames.BuildFailed(j.id, codeAgentFailed)
		}
	}
	m.final(f)
	m.o.Feed.End(j.id, out.state(), out.cannot+out.failed)
	w.rep.Ended, w.rep.Result = time.Now().UTC(), out.String()
	if err := report.Write(m.o.Dir.Path, w.rep); err != nil {
		m.o.Log.Error("report_not_written", "task_id", j.id, "error", err.Error())
	}
	m.o.Log.Info("task_ended", "task_id", j.id, "result", out.String(), "budget_part", out.part,
		"model_calls", c.ModelCalls, "tool_calls", c.ToolCalls, "sub_agents", c.SubAgents)
}

func build(id string, o outcome, c frames.Counters) ([]byte, error) {
	switch {
	case o.done != nil:
		return frames.BuildDone(id, o.done.fields, c)
	case o.cannot != "":
		return frames.BuildCannot(id, o.cannot, o.missing, o.part, c)
	}
	return frames.BuildFailed(id, o.failed, c)
}

// work is a task while it runs.
type work struct {
	m       *Manager
	j       *job
	t       *template.Template
	counted *meter.Task
	before  harness.Counts // of an earlier run
	now     harness.Counts // of this run
	rep     report.Report
	sent    frames.Counters
	sentAt  time.Time
	clock   *ask.Task
	waits   int64 // in the latest progress
}

func (w *work) counters() frames.Counters {
	c := w.counted.Counters()
	n := w.before.Add(w.now)
	c.ToolCalls, c.SubAgents = n.ToolCalls, n.SubAgents
	return c
}

func (w *work) do(in frames.Incoming) outcome {
	o := &w.m.o
	if in.Definition != o.Def.Version {
		return failed("template_refused")
	}
	idx := o.Index()
	t, err := template.Check(in.Template, o.Def, idx)
	if err != nil {
		w.m.o.Log.Warn("template_refused", "task_id", w.j.id, "code", err.Error())
		return failed(template.ResultCode(err))
	}
	if !t.Budget.Complete {
		return failed("template_refused")
	}
	w.t = t
	if o.Runner == nil {
		return failed(codeUnreachable)
	}
	// The minutes run from when the task came.
	minutes := time.Duration(min(t.Budget.Minutes, maxMinutes)) * time.Minute
	clock, ctx := o.Desk.Begin(w.j.ctx, w.j.id, w.j.started, minutes)
	defer func() { w.rep.Questions = clock.End() }()
	w.clock = clock

	set, err := o.Access(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ended(ctx)
		}
		return failed(codeUnreachable)
	}
	if len(set.Forbidden) > 0 || set.Unclassified > 0 {
		select {
		case w.m.recheck <- struct{}{}:
		default:
		}
		return failed(codeUnreachable)
	}
	if lacks := set.Lacks(t.Needs); lacks != "" {
		return outcome{cannot: "no_access", missing: lacks}
	}

	w.counted = meter.NewTask(w.j.id, t.Budget.Tokens, t.Budget.CostMicro)
	w.sentAt = time.Now()
	first := prompt.Build(t, o.Desk.MayAnswer())
	w.rep.Prompt = first
	output, stop := w.once(ctx, first)
	if stop != nil {
		return *stop
	}
	r, code := readAnswer(output, t.Form, idx)
	if code != "" {
		w.m.o.Log.Warn("answer_refused", "task_id", w.j.id, "code", code, "again", true)
		if w.counted.Unknown() {
			return spent(meter.PartCost)
		}
		w.before, w.now = w.before.Add(w.now), harness.Counts{}
		w.tell() // a wait may have ended with the run
		answered, more := w.clock.Asked()
		var asked []prompt.Asked
		for _, q := range answered {
			asked = append(asked, prompt.Asked{Question: q.Text, Answer: q.Answer})
		}
		if output, stop = w.once(ctx, prompt.Repair(first, output, code == codeNotJSON, asked, more)); stop != nil {
			return *stop
		}
		if r, code = readAnswer(output, t.Form, idx); code != "" {
			w.m.o.Log.Warn("answer_refused", "task_id", w.j.id, "code", code, "again", false)
			return failed(code)
		}
	}
	w.rep.Report = r.report
	if r.done {
		return outcome{done: &r}
	}
	return outcome{cannot: r.reason, missing: r.missing}
}

// ended is the outcome of a task whose context ended.
func ended(ctx context.Context) outcome {
	cause := context.Cause(ctx)
	var no ask.NoAnswer
	switch {
	case cause == ask.ErrMinutes:
		return spent("minutes")
	case cause == errCancelled:
		return failed(codeCancelled)
	case errors.As(cause, &no):
		return unanswered(no.Reason)
	}
	return failed(codeAgentFailed)
}

// unanswered is the outcome after a question nobody answered (PROTOCOL.md § Waiting for a person).
func unanswered(reason string) outcome {
	switch reason {
	case ask.NeedsApproval:
		return outcome{cannot: "needs_approval"}
	case ask.NeedsLogin, ask.NeedsAccess:
		return outcome{cannot: "no_access"}
	}
	return outcome{cannot: "unclear"}
}

// waitIdle returns when no process of an earlier run is alive.
func (w *work) waitIdle(ctx context.Context) *outcome {
	tm := w.m.o.Timings
	begin, answered := time.Now(), time.Now()
	asked := false
	for {
		s, err := w.m.o.Runner.Status(ctx)
		now := time.Now()
		switch {
		case ctx.Err() != nil:
			out := ended(ctx)
			return &out
		case err == nil && s.Idle:
			return nil
		case err == nil:
			answered = now
			if !asked {
				asked = true
				w.m.o.Log.Warn("runner_busy", "task_id", w.j.id)
				if frames.TaskIDOK(s.RunID) { // it goes into a path
					_ = w.m.o.Runner.Cancel(ctx, s.RunID)
				}
			}
			if now.Sub(begin) >= tm.Busy {
				out := failed(codeTimeout)
				return &out
			}
		case now.Sub(answered) >= tm.Unreachable:
			out := failed(codeUnreachable)
			return &out
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(tm.Poll, tm.Unreachable/4)):
		}
	}
}

// once does one run of the harness and returns its output, or how the task ended.
func (w *work) once(ctx context.Context, text string) (string, *outcome) {
	if out := w.waitIdle(ctx); out != nil {
		return "", out
	}
	o, tm := &w.m.o, w.m.o.Timings
	w.clock.RunStarts()
	key, closeKey := o.Proxy.Open(ctx, w.counted, w.clock)
	end := func() { w.clock.RunEnds(); closeKey() }
	defer end()
	// The runner's last limit has room for the waits, also when nobody may answer yet: a computer can be
	// paired during the run.
	left := min(max(int64(w.clock.Left()/time.Second)+1, 1)+o.Def.Waits.MaxTotalSeconds, maxMinutes*60)

	if o.OnRun != nil {
		if endRun := o.OnRun(w.j.id); endRun != nil {
			defer endRun()
		}
	}

	// Not ctx: the run is ended by a cancel first, so the runner can say how it went.
	rctx, drop := context.WithCancel(context.Background())
	defer drop()
	type answered struct {
		harness.Result
		err error
	}
	over := make(chan answered, 1)
	go func() {
		r, err := o.Runner.Run(rctx, harness.Request{RunID: w.j.id, Prompt: text,
			Model: harness.Model{BaseURL: o.ProxyURL + "/v1", APIKey: key}, MaxSeconds: left})
		over <- answered{r, err}
	}()
	counts := make(chan harness.Counts)
	go func() {
		for {
			select {
			case <-rctx.Done():
				return
			case <-time.After(tm.Poll):
			}
			if n, err := o.Runner.Counts(rctx, w.j.id); err == nil {
				select {
				case counts <- n:
				case <-rctx.Done():
					return
				}
			}
		}
	}()

	// stop ends the run. The key goes first, and an open question with it, so a harness that does not
	// stop cannot spend.
	stop := func(out outcome) (string, *outcome) {
		closed := make(chan struct{})
		go func() { end(); close(closed) }()
		_ = o.Runner.Cancel(context.Background(), w.j.id)
		select {
		case r := <-over:
			w.saw(r.Result)
		case <-time.After(tm.StopWait):
			o.Log.Warn("run_not_stopped", "task_id", w.j.id)
		}
		<-closed
		return "", &out
	}

	silent := time.NewTimer(tm.Silent)
	defer silent.Stop()
	for {
		select {
		case r := <-over:
			end() // calls under way get a moment, so the counters are right
			w.saw(r.Result)
			if part := w.spentPart(); part != "" {
				out := spent(part)
				return "", &out
			}
			if ctx.Err() != nil {
				out := ended(ctx)
				return "", &out
			}
			var out outcome
			switch {
			case r.err == nil && r.Status == harness.Finished:
				return r.Output, nil
			case r.err == nil && r.Status == harness.Timeout:
				out = spent("minutes")
			default:
				o.Log.Warn("run_failed", "task_id", w.j.id, "status", r.Status, "error", errText(r.err))
				out = failed(codeAgentFailed)
			}
			return "", &out
		case <-ctx.Done():
			return stop(ended(ctx))
		case <-w.counted.Over():
			return stop(spent(w.counted.Part()))
		case <-silent.C:
			return stop(failed(codeTimeout))
		case <-w.clock.Changed():
			w.tell()
		case n := <-counts:
			silent.Reset(tm.Silent)
			w.now = w.now.Max(n)
			if part := w.spentPart(); part != "" {
				return stop(spent(part))
			}
			w.tell()
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error() // one of harness's own errors: never the runner's words
}

// saw takes a run's last counts and keeps its output for the report.
func (w *work) saw(r harness.Result) {
	w.now = w.now.Max(r.Counts)
	if r.Status != "" {
		w.rep.Outputs = append(w.rep.Outputs, r.Output)
	}
}

// spentPart is the part of the budget that is passed, or "".
func (w *work) spentPart() string {
	if p := w.counted.Part(); p != "" {
		return p
	}
	n := w.before.Add(w.now)
	switch {
	case n.ToolCalls > w.t.Budget.ToolCalls:
		return "tool_calls"
	case n.SubAgents > w.t.Budget.SubAgents:
		return "sub_agents"
	}
	return ""
}

// tell sends a progress frame: at once when a wait started or ended, else when one is due and a
// counter changed. Time that passes in a wait is no change.
func (w *work) tell() {
	c, p := w.counters(), w.clock.Wait()
	if p.Waits == w.waits && (c == w.sent || time.Since(w.sentAt) < w.m.o.Timings.Progress) {
		return
	}
	w.sent, w.sentAt, w.waits = c, time.Now(), p.Waits
	w.m.progress(w.j.id, c, p)
}
