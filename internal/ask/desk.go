package ask

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/frames"
)

const (
	// Hold is how long one call of the harness is held.
	Hold = 50 * time.Second
	// minLeft is the least time a person gets. With less a question would end a task that can go on.
	minLeft = time.Minute
)

// How a question ended.
const (
	StateAnswered = "answered"
	StateNoAnswer = "no_answer"
	StateEnded    = "ended"
)

// What a call of the harness gets. Gone is a task or run that is over.
const (
	Answered = "answered"
	Waiting  = "waiting"
	TooMany  = "too_many"
	Gone     = ""
)

// ErrMinutes ends a task whose own time is used up.
var ErrMinutes = errors.New("the task's minutes are over")

// NoAnswer ends a task whose question nobody answered, or may answer.
type NoAnswer struct{ Reason string }

func (NoAnswer) Error() string { return "no person answered" }

// Why an answer was not taken.
var (
	ErrOver      = errors.New("the question is not open")
	ErrBadAnswer = errors.New("the answer does not fit the question")
)

// Options for New.
type Options struct {
	// MayAnswer reports whether a paired computer may answer.
	MayAnswer func() bool
	Log       *slog.Logger
	// MaxWaits and MaxWait are the definition's: how many questions, and how long together.
	MaxWaits int64
	MaxWait  time.Duration
	// MinLeft is minLeft outside tests.
	MinLeft time.Duration
}

// Desk is where the harness's questions meet the people who watch. It holds one task at a time.
type Desk struct {
	o Options

	mu    sync.Mutex
	task  *Task
	views map[*View]struct{}
}

// New makes a desk with no task.
func New(o Options) *Desk {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.MinLeft == 0 {
		o.MinLeft = minLeft
	}
	return &Desk{o: o, views: map[*View]struct{}{}}
}

// MayAnswer reports whether a question can reach somebody who may answer it.
func (d *Desk) MayAnswer() bool { return d.o.MayAnswer != nil && d.o.MayAnswer() }

// Record is one question for the task's report on this machine.
type Record struct {
	Reason   string    `json:"reason"`
	Text     string    `json:"text"`
	Choices  []string  `json:"choices,omitempty"`
	Asked    time.Time `json:"asked"`
	Ended    time.Time `json:"ended"`
	State    string    `json:"state"`
	Answer   string    `json:"answer,omitempty"`
	UserID   string    `json:"user_id,omitempty"`
	Computer string    `json:"computer,omitempty"`
}

// open is a question from the moment a person is asked. All under the desk's mu.
type open struct {
	id     string
	task   string
	q      Question
	asked  time.Time
	ends   time.Time
	state  string // "" while it is open
	answer string
	by     *View
	over   chan struct{} // closed with state
}

// Task is the clock and the questions of one task. All fields are under the desk's mu.
type Task struct {
	d       *Desk
	id      string
	started time.Time
	limit   time.Duration
	stop    context.CancelCauseFunc
	timer   *time.Timer
	changed chan struct{}

	ended   bool
	running bool // a run of the harness is alive
	calls   int  // model calls under way

	waits  int64         // one up when a question opens, one when it is over
	used   time.Duration // of the time for questions, by those that are over
	stood  time.Duration // the clock stood still for this long, up to since
	since  time.Time     // zero while the clock runs
	open   *open
	closed []*open
	record []Record
}

// Begin starts a task's clock. The context ends with ErrMinutes or a NoAnswer.
func (d *Desk) Begin(parent context.Context, id string, started time.Time, limit time.Duration) (*Task, context.Context) {
	ctx, stop := context.WithCancelCause(parent)
	t := &Task{d: d, id: id, started: started, limit: limit, stop: stop, changed: make(chan struct{}, 1)}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.task = t
	t.arm(time.Now())
	return t, ctx
}

// End ends the task and returns its questions.
func (t *Task) End() []Record {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	now := time.Now()
	t.close(now, StateEnded)
	t.ended, t.running = true, false
	t.timer.Stop()
	t.stop(nil)
	if t.d.task == t {
		t.d.task = nil
	}
	return t.record
}

// RunStarts and RunEnds are around one run of the harness. A question ends with the run that asked it.
func (t *Task) RunStarts() {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	t.running = true
}

func (t *Task) RunEnds() {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	t.running = false
	now := time.Now()
	t.close(now, StateEnded)
	t.arm(now)
}

// CallStarts and CallEnds are around one model call. The clock runs while one is under way.
func (t *Task) CallStarts() { t.call(1) }
func (t *Task) CallEnds()   { t.call(-1) }

func (t *Task) call(n int) {
	if t == nil {
		return
	}
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	now := time.Now()
	t.settle(now)
	t.calls += n
	t.arm(now)
}

// Left is the task's own time that is left.
func (t *Task) Left() time.Duration {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	now := time.Now()
	return t.minutesEnd(now).Sub(now)
}

// Asked is the questions that were answered, and how many more can be asked.
func (t *Task) Asked() (answered []Record, more int64) {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	for _, r := range t.record {
		if r.State == StateAnswered {
			answered = append(answered, r)
		}
	}
	if t.d.o.MaxWait-t.used >= t.d.o.MinLeft {
		more = max(0, (2*t.d.o.MaxWaits-t.waits)/2)
	}
	return answered, more
}

// Changed fires when a question opened or is over.
func (t *Task) Changed() <-chan struct{} { return t.changed }

// Wait is the task's waits, as a progress frame carries them.
func (t *Task) Wait() frames.Wait {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	w := frames.Wait{Waits: t.waits, Waited: int64(min(t.stoodAt(time.Now()), t.d.o.MaxWait) / time.Second)}
	if t.open != nil {
		w.Reason = t.open.q.Reason
	}
	return w
}

// --- the clock; the caller holds mu ---

// stoodAt is how long the clock has stood still.
func (t *Task) stoodAt(now time.Time) time.Duration {
	if t.since.IsZero() {
		return t.stood
	}
	return t.stood + now.Sub(t.since)
}

func (t *Task) minutesEnd(now time.Time) time.Time {
	return t.started.Add(t.limit + t.stoodAt(now))
}

// settle counts the time since the clock stopped.
func (t *Task) settle(now time.Time) {
	t.stood, t.since = t.stoodAt(now), time.Time{}
}

// arm starts or stops the clock for what holds now, and sets the timer for what ends first.
func (t *Task) arm(now time.Time) {
	if t.ended {
		return
	}
	t.settle(now)
	if t.open != nil && t.calls == 0 {
		t.since = now
	}
	end := t.minutesEnd(now)
	if t.open != nil && (!t.since.IsZero() || t.open.ends.Before(end)) {
		end = t.open.ends
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(max(0, end.Sub(now)), t.ring)
}

// ring looks what is over. A timer that fires late or twice does no harm.
func (t *Task) ring() {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	if t.ended {
		return
	}
	now := time.Now()
	switch {
	case t.open != nil && !now.Before(t.open.ends):
		reason := t.open.q.Reason
		t.close(now, StateNoAnswer)
		t.stop(NoAnswer{reason})
	case t.since.IsZero() && !now.Before(t.minutesEnd(now)):
		t.stop(ErrMinutes)
	default:
		t.arm(now)
	}
}

// --- questions ---

// Ask asks a person and waits for the answer, at most hold. ctx is the run's: a question does not end
// with the call that brought it.
func (t *Task) Ask(ctx context.Context, q Question, hold time.Duration) (state, answer string) {
	if t == nil {
		return Gone, ""
	}
	timer := time.NewTimer(hold)
	defer timer.Stop()
	for {
		may := t.d.MayAnswer() // reads a file, so not under the lock
		o, state, answer := t.join(ctx, q, may)
		if o == nil {
			return state, answer
		}
		select {
		case <-o.over:
		case <-ctx.Done():
			return Gone, ""
		case <-timer.C:
			return Waiting, ""
		}
	}
}

// join opens q, or finds the question to wait for: q itself, or the one before it. nil: it is decided.
func (t *Task) join(ctx context.Context, q Question, may bool) (*open, string, string) {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	if t.ended || !t.running || ctx.Err() != nil {
		return nil, Gone, ""
	}
	for _, o := range t.closed {
		if o.state == StateAnswered && o.q.same(q) {
			return nil, Answered, o.answer
		}
	}
	if t.open != nil && may {
		return t.open, "", ""
	}
	now := time.Now()
	left := t.d.o.MaxWait - t.used
	if t.open == nil && (t.waits >= 2*t.d.o.MaxWaits || left < t.d.o.MinLeft) {
		return nil, TooMany, ""
	}
	if !may {
		// Nobody, or nobody any more: the last computer that may answer can go while a question is open.
		if t.open != nil {
			q = t.open.q
			t.close(now, StateNoAnswer)
		} else {
			t.record = append(t.record, Record{Reason: q.Reason, Text: q.Text, Choices: q.Choices, Asked: now.UTC(), Ended: now.UTC(), State: StateNoAnswer})
		}
		t.d.o.Log.Warn("ask_nobody", "task_id", t.id, "reason", q.Reason)
		t.running = false
		t.stop(NoAnswer{q.Reason})
		return nil, Gone, ""
	}
	id := make([]byte, 16)
	rand.Read(id) // never fails (crypto/rand)
	t.settle(now)
	t.open = &open{id: hex.EncodeToString(id), task: t.id, q: q, asked: now, ends: now.Add(left), over: make(chan struct{})}
	t.waits++
	t.arm(now)
	t.d.o.Log.Info("ask_opened", "task_id", t.id, "question", t.open.id, "reason", q.Reason)
	t.tell()
	return t.open, "", ""
}

// close ends the open question, if there is one. The caller holds mu, and calls arm when the task goes on.
func (t *Task) close(now time.Time, state string) {
	o := t.open
	if o == nil {
		return
	}
	t.settle(now)
	t.used += now.Sub(o.asked)
	t.waits++
	t.open = nil
	o.state = state
	t.closed = append(t.closed, o)
	r := Record{Reason: o.q.Reason, Text: o.q.Text, Choices: o.q.Choices, Asked: o.asked.UTC(), Ended: now.UTC(), State: state, Answer: o.answer}
	if o.by != nil {
		r.UserID, r.Computer = o.by.userID, o.by.computer
	}
	t.record = append(t.record, r)
	close(o.over)
	t.d.o.Log.Info("ask_over", "task_id", t.id, "question", o.id, "state", state)
	t.tell()
}

// tell wakes the task and the viewers.
func (t *Task) tell() {
	ring(t.changed)
	for v := range t.d.views {
		ring(v.bell)
	}
}

func ring(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// --- viewers ---

// View is one open view of a person.
type View struct {
	d                *Desk
	userID, computer string
	bell             chan struct{}
	first            *open // under d.mu: the question that was open when the view came, until it was told of it
	shown            *open // under d.mu: the question this view was told of, until it was told the end
}

// Event is what a viewer is told: a question that opened, or with State set, one that is over.
type Event struct {
	ID     string
	Task   string
	Q      Question
	EndsAt time.Time
	State  string
	You    bool
}

// Attach adds a view and returns the id of the open question, or "". The view's first event is that
// question, also when it is over by then: the viewer was told the id and must hear the end.
func (d *Desk) Attach(userID, computer string) (*View, string) {
	v := &View{d: d, userID: userID, computer: computer, bell: make(chan struct{}, 1)}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.views[v] = struct{}{}
	if d.task != nil && d.task.open != nil {
		v.first = d.task.open
		return v, v.first.id
	}
	return v, ""
}

// Close ends the view.
func (v *View) Close() {
	v.d.mu.Lock()
	defer v.d.mu.Unlock()
	delete(v.d.views, v)
}

// Next waits for the next event.
func (v *View) Next(ctx context.Context) (Event, error) {
	for {
		if e, ok := v.take(); ok {
			return e, nil
		}
		select {
		case <-ctx.Done():
			return Event{}, ctx.Err()
		case <-v.bell:
		}
	}
}

func (v *View) take() (Event, bool) {
	v.d.mu.Lock()
	defer v.d.mu.Unlock()
	if o := v.shown; o != nil {
		if o.state == "" {
			return Event{}, false
		}
		v.shown = nil
		return Event{ID: o.id, State: o.state, You: o.by == v}, true
	}
	o := v.first
	v.first = nil
	if o == nil && v.d.task != nil {
		o = v.d.task.open
	}
	if o == nil {
		return Event{}, false
	}
	v.shown = o
	return Event{ID: o.id, Task: o.task, Q: o.q, EndsAt: o.ends}, true
}

// Answer answers the open question. The caller has checked that this view may.
func (v *View) Answer(id string, r Reply) error {
	v.d.mu.Lock()
	defer v.d.mu.Unlock()
	t := v.d.task
	if t == nil || t.open == nil || t.open.id != id {
		return ErrOver
	}
	text, ok := t.open.q.Answer(r)
	if !ok {
		return ErrBadAnswer
	}
	now := time.Now()
	t.open.answer, t.open.by = text, v
	t.close(now, StateAnswered)
	t.arm(now)
	return nil
}
