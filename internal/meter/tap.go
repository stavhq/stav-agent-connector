package meter

import (
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// Streamed text waits for a line end, for this many bytes, or for this long.
const (
	groupBytes = 1 << 10
	groupWait  = 200 * time.Millisecond
)

// tap tells the feed what one call says. A nil tap does nothing. Whatever it meets, the call goes
// on: what it cannot read it leaves out.
type tap struct {
	p       *Proxy
	task    *Task
	call    int64
	surface string

	mu    sync.Mutex // the timer comes on its own
	off   bool
	asked []item
	after string // the previous_response_id
	in    reader
	cur   *block
	timer *time.Timer
	tools map[string]*feed.Step // streamed tool calls by their place in the answer: id and name come once
	told  map[string]bool       // places in a streamed Responses answer whose text has come
}

// block is text the model is writing.
type block struct {
	key   string
	step  feed.Step
	held  []byte
	whole string // the text when none is streamed
}

func (p *Proxy) tap(t *Task, surface string) *tap {
	if p.feed == nil {
		return nil
	}
	return &tap{p: p, task: t, surface: surface, call: t.said.next(), tools: map[string]*feed.Step{}, told: map[string]bool{}}
}

// do runs f. A fault in it ends the tap, never the call.
func (t *tap) do(f func()) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.off {
		return
	}
	defer func() {
		if recover() != nil {
			t.off = true
			t.stopTimer()
			t.p.tapFault.Do(func() { t.p.log.Error("watch_feed_fault", "task_id", t.task.id, "surface", t.surface) })
		}
	}()
	f()
}

func (t *tap) add(s feed.Step) {
	s.Task, s.Call = t.task.id, t.call
	t.p.feed.Add(s)
}

// request reads a checked request, before the task's salt is in it.
func (t *tap) request(o *strictjson.Object) {
	t.do(func() {
		t.asked = requestItems(t.surface, o)
		t.after, _ = o.Values["previous_response_id"].(string)
	})
}

// sent tells what is new in the request, when it is on its way.
func (t *tap) sent() {
	t.do(func() {
		for _, it := range t.task.said.fresh(t.asked, t.after) {
			t.add(feed.Step{Kind: it.kind, ID: it.id, Text: it.text, Error: it.failed})
		}
		t.asked = nil
	})
}

func (t *tap) refused(code string) {
	t.do(func() { t.add(feed.Step{Kind: "refused", Text: code}) })
}

// begin is called before the first part of the answer.
func (t *tap) begin(sse bool) {
	t.do(func() { t.in.sse = sse })
}

// answer reads a part of the answer, as the harness gets it.
func (t *tap) answer(b []byte) {
	t.do(func() { t.in.feed(b, t.event) })
}

// end tells the rest of the answer. status is the gateway's.
func (t *tap) end(status int) {
	t.do(func() {
		ok := status >= 200 && status <= 299
		whole, read := parse(t.in.buf)
		switch {
		case ok && t.in.sse:
			t.in.end(t.event)
		case ok && read:
			t.event(whole)
		}
		t.close()
		if ok {
			return
		}
		code := ""
		if read {
			code = errorCode(whole)
		}
		if code == "" {
			code = "http_" + strconv.Itoa(status)
		}
		t.add(feed.Step{Kind: "refused", Text: code})
	})
}

func (t *tap) usage(u usage) {
	t.do(func() {
		s := feed.Step{Kind: "usage"}
		if u.knowIn {
			s.InputTokens = &u.in
		}
		if u.knowOut {
			s.OutputTokens = &u.out
		}
		if u.cost != nil && slices.Contains(frames.Currencies, u.currency) {
			s.Cost, s.Currency = decimal(u.cost), u.currency
		}
		t.add(s)
	})
}

// decimal writes a cost with all its digits. It was read from decimal text, so it has an end.
func decimal(r *big.Rat) string {
	digits, _ := r.FloatPrec()
	return r.FloatString(digits)
}

// open starts a block, if it is not the one the model writes now.
func (t *tap) open(key string, s feed.Step) {
	if t.cur == nil || t.cur.key != key {
		t.close()
		t.cur = &block{key: key, step: s}
	}
}

// write adds text to a block.
func (t *tap) write(key string, s feed.Step, text string) {
	if text == "" {
		return
	}
	t.open(key, s)
	t.cur.held = append(t.cur.held, text...)
	if !t.in.sse {
		return
	}
	if len(t.cur.held) >= groupBytes || strings.Contains(text, "\n") {
		t.flush()
	} else if t.timer == nil {
		t.timer = time.AfterFunc(groupWait, func() { t.do(t.flush) })
	}
}

// flush tells the text so far. The last character waits, so the step that ends the block has one.
// The salt is hidden here again: streamed, it can come in pieces that the hider cannot see.
func (t *tap) flush() {
	t.stopTimer()
	if t.cur == nil {
		return
	}
	t.cur.held = hide(t.cur.held, t.task.salt)
	_, size := utf8.DecodeLastRune(t.cur.held)
	if last := len(t.cur.held) - max(size, saltStart(t.cur.held, t.task.salt)); last > 0 {
		s := t.cur.step
		s.Text, s.More = string(t.cur.held[:last]), true
		t.add(s)
		t.cur.held = t.cur.held[last:]
	}
}

// close tells the rest of the block and ends it.
func (t *tap) close() {
	t.stopTimer()
	c := t.cur
	t.cur = nil
	if c == nil {
		return
	}
	if len(c.held) == 0 {
		c.held = []byte(c.whole)
	}
	c.step.Text = string(hide(c.held, t.task.salt))
	if c.step.Text != "" || c.step.Kind == "tool_call" {
		t.add(c.step)
	}
}

func (t *tap) stopTimer() {
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
}

var codeText = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// errorCode returns the code of an error answer or event, or "".
func errorCode(o *strictjson.Object) string {
	for _, k := range []string{"error", "detail"} {
		if e, ok := o.Values[k].(*strictjson.Object); ok {
			o = e
			break
		}
	}
	for _, k := range []string{"code", "type"} {
		if s := scalar(o.Values[k]); codeText.MatchString(s) && s != "error" {
			return s
		}
	}
	return ""
}
