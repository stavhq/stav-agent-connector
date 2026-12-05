// Package feed holds the steps of the running task for the people who watch it (WATCH.md § 5).
// Steps stay in memory: never on disk, never in a log line.
package feed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxText    = 16384
	maxEscaped = 48 << 10 // of a text in JSON, so a step stays under maxStep whatever its characters
	maxLabel   = 256      // of an id, a name and the other short texts
	maxStep    = 60000
	maxHistory = 4 << 20
	maxUnread  = 1 << 20
	overhead   = 64 // what a step costs in memory beside its bytes
)

// ErrClosed is what Next returns after Close.
var ErrClosed = errors.New("the reader is closed")

// Step is one step as it goes to a viewer. Add gives T, N and At.
type Step struct {
	T            string `json:"t"`
	N            int64  `json:"n"`
	Task         string `json:"task"`
	At           int64  `json:"at"`
	Call         int64  `json:"call,omitempty"`
	Kind         string `json:"kind"`
	ID           string `json:"id,omitempty"`
	Name         string `json:"name,omitempty"`
	Text         string `json:"text,omitempty"`
	More         bool   `json:"more,omitempty"`
	Reasoning    bool   `json:"reasoning,omitempty"`
	Error        bool   `json:"error,omitempty"`
	InputTokens  *int64 `json:"input_tokens,omitempty"`
	OutputTokens *int64 `json:"output_tokens,omitempty"`
	Cost         string `json:"cost,omitempty"`
	Currency     string `json:"currency,omitempty"`
	State        string `json:"state,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Lines        int64  `json:"lines,omitempty"`
}

// Feed holds one task's steps. A nil Feed does nothing.
type Feed struct {
	mu      sync.Mutex
	task    string
	n       int64    // of the last step
	steps   [][]byte // the last ones, up to n
	size    int
	begin   int64 // the number of the task's first step
	ended   bool  // the last step is the task's end
	readers map[*Reader]struct{}
}

// New makes an empty feed.
func New() *Feed { return &Feed{begin: 1, readers: map[*Reader]struct{}{}} }

// Start forgets the steps of the task before and adds the start of this one.
func (f *Feed) Start(task string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.task, f.steps, f.size, f.begin = task, nil, 0, f.n+1
	f.add(Step{Task: task, Kind: "start"})
}

// End adds the end of a task.
func (f *Feed) End(task, state, reason string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.add(Step{Task: task, Kind: "end", State: state, Reason: reason})
}

// Add adds a step. It waits for no viewer.
func (f *Feed) Add(s Step) {
	if f == nil {
		return
	}
	s.ID, s.Name, s.State, s.Reason = label(s.ID), label(s.Name), label(s.State), label(s.Reason)
	s.Cost, s.Currency = label(s.Cost), label(s.Currency)
	text, more := strings.ToValidUTF8(s.Text, "�"), s.More
	f.mu.Lock()
	defer f.mu.Unlock()
	for {
		i := cut(text)
		s.Text, s.More = text[:i], more || i < len(text)
		f.add(s)
		if text = text[i:]; text == "" {
			return
		}
	}
}

// add numbers and keeps one step. The caller holds f.mu.
func (f *Feed) add(s Step) {
	f.n++
	s.N = f.n
	b := encode(s)
	f.steps = append(f.steps, b)
	f.size += len(b) + overhead
	for f.size > maxHistory {
		f.size -= len(f.steps[0]) + overhead
		f.steps[0] = nil
		f.steps = f.steps[1:]
	}
	f.ended = s.Kind == "end"
	for r := range f.readers {
		r.ring()
	}
}

func encode(s Step) []byte {
	s.T, s.At = "step", time.Now().Unix()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a Step always encodes
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// cut returns how much of s goes into one step.
func cut(s string) int {
	escaped := 0
	for i, r := range s {
		size := utf8.RuneLen(r)
		if r < 0x20 || r == 0x7f || r == ' ' || r == ' ' {
			escaped += 6
		} else if r == '"' || r == '\\' {
			escaped += 2
		} else {
			escaped += size
		}
		if i+size > maxText || escaped > maxEscaped {
			return i
		}
	}
	return len(s)
}

func label(s string) string {
	if len(s) > maxLabel {
		s = s[:maxLabel]
	}
	return strings.ToValidUTF8(s, "")
}

// Reader gives one viewer the steps.
type Reader struct {
	f    *Feed
	bell chan struct{}
	past chan struct{} // closed when the steps that were there when the viewer came are given

	// Under f.mu.
	closed bool
	next   int64 // the number of the step to give
	old    int64 // the last step that was there when the viewer came
	catch  bool  // the viewer still reads what was there, at its own speed
	given  bool  // past is closed
	full   bool  // steps came while the window was full: they are left out
	sent   []sent
	unread int
}

type sent struct {
	n    int64
	size int
}

// Attach gives the task's steps after the number after, and then the new ones.
func (f *Feed) Attach(after int64) *Reader {
	if f == nil {
		return &Reader{past: make(chan struct{})}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if after < 0 || after > f.n {
		after = 0
	}
	r := &Reader{f: f, bell: make(chan struct{}, 1), past: make(chan struct{}), next: after + 1, old: f.n}
	if after == 0 {
		r.next = f.begin // a new viewer missed nothing of the tasks before
	}
	f.readers[r] = struct{}{}
	return r
}

// Next returns the next step as JSON, and waits for one. With a full window it waits for Read.
func (r *Reader) Next(ctx context.Context) ([]byte, error) {
	for {
		b, err := r.take()
		if b != nil || err != nil {
			return b, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-r.bell:
		}
	}
}

// take returns the next step, or nil when there is none to give now.
func (r *Reader) take() ([]byte, error) {
	if r.f == nil {
		return nil, nil
	}
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	f := r.f
	if r.next > r.old && !r.given {
		r.given = true
		close(r.past)
	}
	switch {
	case r.closed:
		return nil, ErrClosed
	case r.next > f.n:
		r.catch = false
		return nil, nil
	case r.unread+maxStep > maxUnread:
		// A viewer that still reads what was there when it came gets all of it. Else what comes now
		// is left out.
		if r.next <= r.old {
			r.catch = true
		} else if !r.catch {
			r.full = true
		}
		return nil, nil
	}
	first := f.n - int64(len(f.steps)) + 1
	last := first - 1 // of the steps to leave out
	if r.full {
		r.full = false
		if last = f.n; f.ended && last >= first {
			last-- // a viewer always learns that the task ended
		}
	}
	if last >= r.next {
		// The number of the last step left out, so a resume after it goes on at the right place.
		b := encode(Step{N: last, Task: f.task, Kind: "gap", Lines: last - r.next + 1})
		r.next = last + 1
		return b, nil
	}
	b := f.steps[r.next-first]
	r.sent = append(r.sent, sent{r.next, len(b)})
	r.unread += len(b)
	r.next++
	return b, nil
}

// Past is closed when Next has given the steps that were there at Attach, and was called again.
func (r *Reader) Past() <-chan struct{} { return r.past }

// Read tells that the viewer has shown the steps up to n.
func (r *Reader) Read(n int64) {
	if r.f == nil {
		return
	}
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	for len(r.sent) > 0 && r.sent[0].n <= n {
		r.unread -= r.sent[0].size
		r.sent = r.sent[1:]
	}
	r.ring()
}

// Close ends the reader. A Next that waits returns.
func (r *Reader) Close() {
	if r.f == nil {
		return
	}
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	r.closed = true
	delete(r.f.readers, r)
	r.ring()
}

func (r *Reader) ring() {
	select {
	case r.bell <- struct{}{}:
	default:
	}
}
