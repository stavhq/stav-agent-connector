//go:build unix

package task

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/access"
	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/report"
)

func post(q harness.Request, path, body string) (code int, got map[string]string) {
	req, _ := http.NewRequest("POST", q.Model.BaseURL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+q.Model.APIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(&got)
	return resp.StatusCode, got
}

func asks(q harness.Request, reason, text string) (int, map[string]string) {
	return post(q, "/ask", fmt.Sprintf(`{"reason":%q,"text":%q}`, reason, text))
}

// next is the next thing a viewer is told.
func next(t *testing.T, v *ask.View) ask.Event {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	e, err := v.Next(ctx)
	if err != nil {
		t.Error("the viewer was told nothing")
	}
	return e
}

// waits are the waits in the progress frames, as "waits reason". It fails when a frame follows the result.
func (r *rig) waits() (out []string) {
	r.t.Helper()
	ended := false
	for _, f := range r.frames() {
		var m map[string]any
		json.Unmarshal([]byte(f), &m)
		if ended {
			r.t.Error("a frame after the result", f)
		}
		ended = m["type"] == "result"
		if m["type"] == "progress" {
			out = append(out, strings.ReplaceAll(fmt.Sprintf("%v %v", m["waits"], m["waiting"]), "<nil>", "-"))
		}
	}
	return out
}

func (r *rig) report(id string) (rep report.Report) {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir.Path, "reports", id+".json"))
	if err != nil || json.Unmarshal(b, &rep) != nil {
		r.t.Fatal("no report", err)
	}
	return rep
}

func noneLeft(t *testing.T) {
	t.Helper()
	waitFor(t, "no call that asks is left", func() bool {
		b := make([]byte, 1<<20)
		b = b[:runtime.Stack(b, true)]
		return !strings.Contains(string(b), "(*Task).Ask(") && !strings.Contains(string(b), "(*work).once(")
	})
}

func TestAQuestion(t *testing.T) {
	step := make(chan struct{})
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		call(q)
		if code, a := asks(q, "needs_answer", "CANARY town?"); code != 200 || a["answer"] != "CANARY Oslo" {
			return harness.Result{Status: harness.Failed}
		}
		<-step
		return finished(good)
	})
	r.may.Store(true)
	v, _ := r.m.o.Desk.Attach("auth0|kari", "CANARY-Mac")
	r.m.Start(simple(idA))
	e := next(t, v)
	if e.Q.Text != "CANARY town?" || e.Task != idA {
		t.Fatalf("%+v", e)
	}
	waitFor(t, "the frame", func() bool { w := r.waits(); return len(w) > 0 && w[len(w)-1] == "1 needs_answer" })
	before := r.frames()
	time.Sleep(1100 * time.Millisecond) // more than a second of waiting, and no counter changed
	if f := r.frames(); len(f) != len(before) {
		t.Fatal("a frame though nothing changed", f)
	}
	// A new connection gets the open wait again, as the same bytes.
	r.m.Disconnected()
	r.m.Connected(r.send)
	if f := r.frames(); len(f) != len(before)+2 || f[len(f)-1] != before[len(before)-1] {
		t.Fatal(f)
	}
	town := " CANARY Oslo "
	if err := v.Answer(e.ID, ask.Reply{Text: &town}); err != nil {
		t.Fatal(err)
	}
	last := func() string { f := r.frames(); return f[len(f)-1] }
	over := regexp.MustCompile(`"waits":2,"waited_s":[1-9]`)
	waitFor(t, "the end of the wait", func() bool { return over.MatchString(last()) })
	r.run.setCounts(harness.Counts{ToolCalls: 1})
	waitFor(t, "a later frame", func() bool { return strings.Contains(last(), `"tool_calls":1`) })
	if !strings.Contains(last(), `"waiting":null`) || !over.MatchString(last()) {
		t.Fatal("a later frame lacks the waits", last())
	}
	close(step)
	if m := r.result(); short(m) != "done----" || m["model_calls"] != 1.0 || m["waits"] != nil {
		t.Fatal(m)
	}
	r.waits()
	q := r.report(idA).Questions
	if len(q) != 1 || q[0].Text != "CANARY town?" || q[0].Answer != "CANARY Oslo" || q[0].UserID != "auth0|kari" || q[0].Computer != "CANARY-Mac" || q[0].State != "answered" {
		t.Fatalf("%+v", q)
	}
	cross, _ := os.ReadFile(filepath.Join(r.dir.Path, "crossings.jsonl"))
	box, _ := r.dir.Outbox()
	if strings.Contains(strings.Join(r.frames(), "")+string(cross)+string(box)+r.log.String(), "CANARY") {
		t.Fatal("the question or the answer got out of the report")
	}
	if !strings.Contains(r.run.runs[0].Prompt, "# Asking a person") || r.run.runs[0].MaxSeconds < 1190 || r.run.runs[0].MaxSeconds > 1201 {
		t.Fatal("the run was not told of the person", r.run.runs[0].MaxSeconds)
	}
}

// The second run is a new program: it must hear the answer, or the person is asked twice.
func TestTheRepairRunKnowsTheAnswer(t *testing.T) {
	runs := 0
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		runs++
		call(q)
		if runs > 1 {
			return finished(good)
		}
		for _, text := range []string{"CANARY first?", "CANARY second?"} {
			if code, _ := asks(q, "needs_answer", text); code != 200 {
				return harness.Result{Status: harness.Failed}
			}
		}
		return finished(`{"outcome":"done","fields":{"seen":null},"report":"r"}`)
	})
	r.may.Store(true)
	v, _ := r.m.o.Desk.Attach("auth0|kari", "Mac")
	r.m.Start(simple(idA))
	for _, answer := range []string{"CANARY Oslo", "CANARY Bergen"} {
		e := next(t, v)
		if err := v.Answer(e.ID, ask.Reply{Text: &answer}); err != nil {
			t.Fatal(err)
		}
		next(t, v) // its end
	}
	if m := r.result(); short(m) != "done----" {
		t.Fatal(m)
	}
	p := r.run.runs[1].Prompt
	for _, want := range []string{"You asked: CANARY first?\nThe person answered: CANARY Oslo\n",
		"You asked: CANARY second?\nThe person answered: CANARY Bergen\n", "You cannot ask any more questions."} {
		if !strings.Contains(p, want) {
			t.Errorf("the second run is not told %q", want)
		}
	}
}

func TestAQuestionNobodyAnswers(t *testing.T) {
	for reason, want := range map[string]string{"needs_approval": "cannotneeds_approval---", "needs_login": "cannotno_access---",
		"needs_access": "cannotno_access---", "needs_answer": "cannotunclear---"} {
		for _, may := range []bool{true, false} {
			t.Run(fmt.Sprint(reason, may), func(t *testing.T) {
				r := newRig(t, func(ctx context.Context, q harness.Request) harness.Result {
					if code, _ := asks(q, reason, "x"); code != 503 {
						t.Error("the harness got", code)
					}
					<-ctx.Done()
					return harness.Result{Status: harness.Cancelled}
				})
				r.may.Store(may)
				r.m.o.Timings.Progress = time.Hour
				r.m.o.Desk = ask.New(ask.Options{MayAnswer: r.may.Load, MaxWaits: 2, MaxWait: 100 * time.Millisecond, MinLeft: time.Millisecond})
				r.m.Start(simple(idA))
				if got := short(r.result()); got != want {
					t.Fatal(got)
				}
				if w := r.waits(); may != (len(w) > 0 && w[0] == "1 "+reason) || !may && len(r.frames()) != 2 {
					t.Fatal(r.frames())
				}
				q := r.report(idA).Questions
				if len(q) != 1 || q[0].State != "no_answer" || q[0].Text != "x" {
					t.Fatalf("%+v", q)
				}
				if told := strings.Contains(r.run.runs[0].Prompt, "# Asking a person"); told != may {
					t.Fatal(told)
				}
			})
		}
	}
}

// Nothing else changes while a person is asked, so a frame about it that could not be logged must not
// wait for the next change.
func TestAWaitThatCouldNotBeLoggedIsToldLater(t *testing.T) {
	r := newRig(t, func(ctx context.Context, q harness.Request) harness.Result {
		asks(q, "needs_answer", "x")
		<-ctx.Done()
		return harness.Result{Status: harness.Cancelled}
	})
	r.may.Store(true)
	r.m.o.Timings.Retry = 10 * time.Millisecond
	v, _ := r.m.o.Desk.Attach("u", "c")
	log := filepath.Join(r.dir.Path, "crossings.jsonl")
	r.m.o.Access = func(ctx context.Context) (access.Set, error) {
		os.Rename(log, log+".away")
		os.Mkdir(log, 0o700)
		return access.Set{}, nil
	}
	r.m.Start(simple(idA))
	next(t, v)
	time.Sleep(50 * time.Millisecond) // some tries
	if f := r.frames(); len(f) != 1 {
		t.Fatal("sent without a line in the crossing log", f)
	}
	os.Remove(log)
	waitFor(t, "the wait", func() bool { w := r.waits(); return len(w) == 1 && w[0] == "1 needs_answer" })
	r.m.Abort()
}

// The runner refuses a run of more than a day, so the time for questions does not go past it.
func TestTheLongestTaskWithAPerson(t *testing.T) {
	r := newRig(t, func(context.Context, harness.Request) harness.Result { return finished(good) })
	r.may.Store(true)
	r.m.Start(taskFrame(idA, `{"task":"x","answer":{"seen":{"type":"bool"}},"budget":{"tokens":99,"cost_micro":99999,"minutes":1440,"tool_calls":1,"sub_agents":0}}`))
	if got := short(r.result()); got != "done----" || r.run.runs[0].MaxSeconds != 86400 {
		t.Fatal(got)
	}
}

// A task that ends while a question is open takes the question with it, and nothing follows the result.
func TestEndsDuringAQuestion(t *testing.T) {
	for name, c := range map[string]struct {
		then func(r *rig)
		want string
	}{
		"a cancel": {func(r *rig) { r.m.Cancel(idA) }, "failed---cancelled"},
		"a stop":   {func(r *rig) { r.m.Abort() }, "failed---agent_failed"},
		"a runner that is silent": {func(r *rig) { r.run.deafRuns.Store(true) },
			"failed---agent_timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(ctx context.Context, q harness.Request) harness.Result {
				if code, _ := asks(q, "needs_approval", "x"); code != 503 {
					t.Error("the harness got", code)
				}
				<-ctx.Done()
				return harness.Result{Status: harness.Cancelled}
			})
			r.may.Store(true)
			r.m.o.Timings.Progress = time.Hour
			v, _ := r.m.o.Desk.Attach("u", "c")
			r.m.Start(simple(idA))
			id := next(t, v).ID
			waitFor(t, "the frame, at once", func() bool { return len(r.waits()) == 1 })
			began := time.Now()
			c.then(r)
			if got := short(r.result()); got != c.want {
				t.Fatal(got)
			}
			if d := time.Since(began); d > 2*time.Second {
				t.Fatal("the question held up the end", d)
			}
			if e := next(t, v); e.ID != id || e.State != "ended" {
				t.Fatalf("%+v", e)
			}
			if q := r.report(idA).Questions; len(q) != 1 || q[0].State != "ended" || q[0].Answer != "" {
				t.Fatalf("%+v", q)
			}
			r.waits()
			noneLeft(t)
		})
	}
}

// The clock runs during a question while a model call is under way, so the minutes can be over.
func TestMinutesOverDuringAQuestion(t *testing.T) {
	r := newRig(t, func(ctx context.Context, q harness.Request) harness.Result {
		go post(q, "/chat/completions", `{"model":"SLOW","messages":[]}`)
		time.Sleep(100 * time.Millisecond)
		if code, _ := asks(q, "needs_answer", "x"); code != 503 {
			t.Error("the harness got", code)
		}
		<-ctx.Done()
		return harness.Result{Status: harness.Cancelled}
	})
	r.may.Store(true)
	v, _ := r.m.o.Desk.Attach("u", "c")
	j := &job{id: idA, started: time.Now().Add(-59600 * time.Millisecond), done: make(chan struct{})}
	j.ctx, j.stop = context.WithCancelCause(context.Background())
	go r.m.run(j, taskFrame(idA, `{"task":"x","answer":{"seen":{"type":"bool"}},"budget":{"tokens":99,"cost_micro":99999,"minutes":1,"tool_calls":1,"sub_agents":0}}`))
	next(t, v)
	waitFor(t, "the result", func() bool {
		f := r.frames()
		return strings.Contains(f[len(f)-1], `"budget_part":"minutes"`)
	})
	if next(t, v).State != "ended" {
		t.Fatal("the question is still open")
	}
	r.waits()
	noneLeft(t)
}

// A run that ends with its question open ends the wait before the repair run, which may ask again.
func TestTheRunEndsWithAnOpenQuestion(t *testing.T) {
	open := make(chan struct{})
	first := true
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		if first {
			first = false
			go asks(q, "needs_answer", "x")
			<-open
			return finished("no answer")
		}
		if _, a := asks(q, "needs_answer", "x"); a["answer"] != "Oslo" {
			t.Error("the repair run got", a)
		}
		return finished(good)
	})
	r.may.Store(true)
	r.m.o.Timings.Progress = time.Hour
	v, _ := r.m.o.Desk.Attach("u", "c")
	r.m.Start(simple(idA))
	one := next(t, v)
	waitFor(t, "the first wait", func() bool { return len(r.waits()) == 1 })
	close(open)
	if e := next(t, v); e.ID != one.ID || e.State != "ended" {
		t.Fatalf("%+v", e)
	}
	two := next(t, v)
	if two.ID == one.ID || two.State != "" {
		t.Fatalf("%+v", two)
	}
	waitFor(t, "the second wait", func() bool { return len(r.waits()) == 3 })
	town := "Oslo"
	if err := v.Answer(two.ID, ask.Reply{Text: &town}); err != nil {
		t.Fatal(err)
	}
	if got := short(r.result()); got != "done----" {
		t.Fatal(got)
	}
	if w := strings.Join(r.waits(), ", "); !strings.HasPrefix(w, "1 needs_answer, 2 -, 3 needs_answer") {
		t.Fatal(w)
	}
	if q := r.report(idA).Questions; len(q) != 2 || q[0].State != "ended" || q[1].Answer != "Oslo" {
		t.Fatalf("%+v", q)
	}
	noneLeft(t)
}
