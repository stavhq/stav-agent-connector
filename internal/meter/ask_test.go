package meter

import (
	"context"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
)

const question = `{"reason":"needs_answer","text":"CANARY which town?"}`

// person opens a run of a task in which a person can be asked.
func (r *rig) person() *ask.Task {
	r.t.Helper()
	r.end()
	d := ask.New(ask.Options{MayAnswer: func() bool { return true }, Log: r.proxy.log, MaxWaits: 2, MaxWait: 15 * time.Minute})
	p, ctx := d.Begin(context.Background(), taskID, time.Now(), 10*time.Minute)
	p.RunStarts()
	r.desk = d
	r.key, r.end = r.proxy.Open(ctx, r.task, p)
	r.t.Cleanup(func() { r.end(); p.End() })
	return p
}

type reply struct {
	code int
	body string
}

func (r *rig) asks(body string) chan reply {
	c := make(chan reply, 1)
	go func() { code, b := r.post(pathAsk, r.key, body); c <- reply{code, b} }()
	return c
}

// open waits until the question is open, and returns a view and the question's id.
func (r *rig) open() (*ask.View, string) {
	r.t.Helper()
	v, _ := r.desk.Attach("u", "c")
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	e, err := v.Next(ctx)
	if err != nil {
		r.t.Fatal("no question")
	}
	return v, e.ID
}

func is(t *testing.T, what string, c chan reply, code int, body string) {
	t.Helper()
	select {
	case got := <-c:
		if got.code != code || got.body != body {
			t.Fatalf("%s: %+v", what, got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: no answer", what)
	}
}

func text(s string) ask.Reply { return ask.Reply{Text: &s} }

// noneLeft fails when a call that asks is still held.
func noneLeft(t *testing.T) {
	t.Helper()
	for range 400 {
		b := make([]byte, 1<<20)
		if b = b[:runtime.Stack(b, true)]; !strings.Contains(string(b), "(*Proxy).ask(") && !strings.Contains(string(b), "(*Task).Ask(") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("a call that asks is left")
}

func TestAsk(t *testing.T) {
	r := newRig(t, 100, 1e6, answer("0", "EUR", chatUsage))
	if code, b := r.post(pathAsk, r.key, question); code != 503 || b != `{"error":"no_run"}` {
		t.Fatal("with nobody to ask:", code, b)
	}
	p := r.person()
	r.proxy.holdAsk = 50 * time.Millisecond
	is(t, "held", r.asks(question), 200, `{"state":"waiting"}`)
	is(t, "held again", r.asks(question), 200, `{"state":"waiting"}`)
	r.proxy.holdAsk = ask.Hold
	v, id := r.open()

	// The harness hangs up: the question stays, and the next call joins it.
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", r.url+pathAsk, strings.NewReader(question))
	req.Header.Set("X-Api-Key", r.key)
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := http.DefaultClient.Do(req); err == nil {
		t.Fatal("an answer from nobody")
	}
	noneLeft(t)
	c := r.asks(question)
	time.Sleep(20 * time.Millisecond)
	if err := v.Answer(id, text("CANARY <Oslo>")); err != nil {
		t.Fatal(err)
	}
	is(t, "answered", c, 200, `{"state":"answered","answer":"CANARY <Oslo>"}`)
	is(t, "the same question", r.asks(question), 200, `{"state":"answered","answer":"CANARY <Oslo>"}`)
	if w := p.Wait(); w.Waits != 2 {
		t.Fatalf("%+v", w)
	}
	c = r.asks(`{"reason":"needs_approval","text":"b"}`)
	v, id = r.open()
	one := int64(1)
	if err := v.Answer(id, ask.Reply{Choice: &one}); err != nil {
		t.Fatal(err)
	}
	is(t, "a choice", c, 200, `{"state":"answered","answer":"no"}`)
	is(t, "a third", r.asks(`{"reason":"needs_approval","text":"c"}`), 200, `{"state":"too_many"}`)
	if n := r.task.Counters(); n.ModelCalls != 0 || r.hits != 0 || r.task.Part() != "" {
		t.Fatal("a question was counted as a model call", n)
	}
	if strings.Contains(r.log.String(), "CANARY") {
		t.Fatal("words in the log", r.log.String())
	}
}

func TestAskRefusals(t *testing.T) {
	r := newRig(t, 100, 1e6, answer("0", "EUR", chatUsage))
	r.person()
	is(t, "two keys", r.asks(`{"reason":"needs_answer","text":"x","more":1}`), 400, `{"error":"bad_request"}`)
	is(t, "empty", r.asks(``), 400, `{"error":"bad_request"}`)
	is(t, "too large", r.asks(strings.Repeat(" ", ask.MaxBody-1)+`{}`), 413, `{"error":"too_large"}`)
	if code, _ := r.post(pathAsk, "x", question); code != 401 {
		t.Fatal(code)
	}
	if resp, err := http.DefaultClient.Do(func() *http.Request {
		q, _ := http.NewRequest("GET", r.url+pathAsk, nil)
		q.Header.Set("X-Api-Key", r.key)
		return q
	}()); err != nil || resp.StatusCode != 404 {
		t.Fatal(resp, err)
	}

	// Eight are held. A ninth is refused, and a model call still gets through.
	var held []chan reply
	for range maxAsks {
		held = append(held, r.asks(question))
	}
	v, id := r.open()
	for len(r.proxy.asks) < maxAsks {
		time.Sleep(time.Millisecond)
	}
	is(t, "a ninth", r.asks(question), 429, `{"error":"too_many_calls"}`)
	if code, _ := r.post(surfaceChat, r.key, chat); code != 200 {
		t.Fatal(code)
	}
	if err := v.Answer(id, text("x")); err != nil {
		t.Fatal(err)
	}
	for _, c := range held {
		is(t, "held", c, 200, `{"state":"answered","answer":"x"}`)
	}
	is(t, "after them", r.asks(question), 200, `{"state":"answered","answer":"x"}`)
}

// The end of a run does not wait for a question, nor for a body that never comes.
func TestTheEndOfARunEndsItsQuestions(t *testing.T) {
	r := newRig(t, 100, 1e6, answer("0", "EUR", chatUsage))
	r.person()
	r.proxy.waitCall = time.Minute
	c := r.asks(question)
	r.open()
	conn, err := net.Dial("tcp", strings.TrimPrefix(r.url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "POST /v1/ask HTTP/1.1\r\nHost: x\r\nX-Api-Key: "+r.key+"\r\nContent-Length: 100\r\n\r\n{")
	for len(r.proxy.asks) < 2 {
		time.Sleep(time.Millisecond)
	}
	began := time.Now()
	r.end()
	if d := time.Since(began); d > 2*time.Second {
		t.Fatal("the end waited", d)
	}
	is(t, "held", c, 503, `{"error":"no_run"}`)
	noneLeft(t)
	if code, _ := r.post(pathAsk, r.key, question); code != 503 {
		t.Fatal(code)
	}
}

// The task's clock stands still while a question is open, but not while a model call is under way. Calls
// that wait for a slot change nothing.
func TestAModelCallRunsTheClock(t *testing.T) {
	release := make(chan struct{})
	r := newRig(t, 1e6, 1e9, func(w http.ResponseWriter, q *http.Request) {
		<-release
		answer("0", "EUR", chatUsage)(w, q)
	})
	p := r.person()
	runs := func() bool {
		a := p.Left()
		time.Sleep(20 * time.Millisecond)
		return p.Left() != a
	}
	if !runs() {
		t.Fatal("the clock stands still with no question")
	}
	r.asks(question)
	r.open()
	if runs() {
		t.Fatal("the clock runs during a question")
	}
	done := make(chan struct{})
	for range MaxParallel + 2 {
		go func() { r.post(surfaceChat, r.key, chat); done <- struct{}{} }()
	}
	for len(r.proxy.slots) < MaxParallel {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if !runs() {
		t.Fatal("the clock stands still during a model call")
	}
	close(release)
	for range MaxParallel + 2 {
		<-done
	}
	time.Sleep(20 * time.Millisecond)
	if runs() {
		t.Fatal("the clock runs after the last call")
	}
	// A refused call leaves nothing behind either.
	r.post(surfaceChat, r.key, `[]`)
	if runs() {
		t.Fatal("the clock runs after a refused call")
	}
}
