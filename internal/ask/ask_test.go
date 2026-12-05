package ask

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/frames"
)

func TestParse(t *testing.T) {
	long := strings.Repeat("ø", MaxText)
	for _, c := range []struct {
		name, raw string
		ok        bool
		choices   int
	}{
		{"approval", `{"reason":"needs_approval","text":"May I?"}`, true, 2},
		{"answer", `{"reason":"needs_answer","text":"Which?"}`, true, 0},
		{"choices", `{"reason":"needs_login","text":"x","choices":["a","b","c"]}`, true, 3},
		{"longest", `{"reason":"needs_answer","text":"` + long + `"}`, true, 0},
		{"too long", `{"reason":"needs_answer","text":"` + long + `x"}`, false, 0},
		{"only spaces", `{"reason":"needs_answer","text":" \n"}`, false, 0},
		{"no reason", `{"text":"x"}`, false, 0},
		{"other reason", `{"reason":"none","text":"x"}`, false, 0},
		{"other key", `{"reason":"needs_answer","text":"x","more":1}`, false, 0},
		{"twice", `{"reason":"needs_answer","text":"x","text":"y"}`, false, 0},
		{"choices null", `{"reason":"needs_answer","text":"x","choices":null}`, false, 0},
		{"choices empty", `{"reason":"needs_answer","text":"x","choices":[]}`, false, 0},
		{"same choice twice", `{"reason":"needs_answer","text":"x","choices":["a","a"]}`, false, 0},
		{"nine choices", `{"reason":"needs_answer","text":"x","choices":["1","2","3","4","5","6","7","8","9"]}`, false, 0},
		{"not an object", `[]`, false, 0},
	} {
		q, err := Parse([]byte(c.raw))
		if (err == nil) != c.ok || len(q.Choices) != c.choices {
			t.Errorf("%s: %v, %d choices", c.name, err, len(q.Choices))
		}
	}
}

func TestAnswerFits(t *testing.T) {
	n := func(i int64) *int64 { return &i }
	s := func(s string) *string { return &s }
	pick, free := Question{Choices: []string{"a", "b"}}, Question{}
	for i, c := range []struct {
		q    Question
		r    Reply
		want string
		ok   bool
	}{
		{pick, Reply{Choice: n(1)}, "b", true},
		{pick, Reply{Choice: n(2)}, "", false},
		{pick, Reply{Choice: n(-1)}, "", false},
		{pick, Reply{Text: s("a")}, "", false},
		{pick, Reply{Choice: n(0), Text: s("a")}, "", false},
		{pick, Reply{}, "", false},
		{free, Reply{Text: s(" Oslo\n")}, "Oslo", true},
		{free, Reply{Text: s("  ")}, "", false},
		{free, Reply{Text: s(strings.Repeat("x", MaxAnswerText+1))}, "", false},
		{free, Reply{Choice: n(0)}, "", false},
	} {
		if got, ok := c.q.Answer(c.r); got != c.want || ok != c.ok {
			t.Errorf("%d: %q %v", i, got, ok)
		}
	}
}

type rig struct {
	*testing.T
	d   *Desk
	t   *Task
	ctx context.Context
	may atomic.Bool
}

// start runs f in a bubble with fake time, with a task of 10 minutes whose run is alive.
func start(t *testing.T, f func(*rig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		r := &rig{T: t}
		r.may.Store(true)
		r.d = New(Options{MayAnswer: r.may.Load, MaxWaits: 2, MaxWait: 15 * time.Minute})
		r.t, r.ctx = r.d.Begin(t.Context(), "t1", time.Now(), 10*time.Minute)
		r.t.RunStarts()
		f(r)
		r.t.End()
	})
}

type got struct{ state, answer string }

func (r *rig) ask(text string) chan got {
	c := make(chan got, 1)
	go func() {
		s, a := r.t.Ask(r.ctx, Question{Reason: NeedsAnswer, Text: text}, Hold)
		c <- got{s, a}
	}()
	synctest.Wait()
	return c
}

func (r *rig) answer(v *View, id, text string) {
	r.Helper()
	if err := v.Answer(id, Reply{Text: &text}); err != nil {
		r.Errorf("answer: %v", err)
	}
	synctest.Wait()
}

func (r *rig) next(v *View) Event {
	r.Helper()
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	e, err := v.Next(ctx)
	if err != nil {
		r.Errorf("no event: %v", err)
	}
	return e
}

func (r *rig) wait(want frames.Wait) {
	r.Helper()
	if w := r.t.Wait(); w != want {
		r.Errorf("wait %+v, want %+v", w, want)
	}
}

func TestAskAndAnswer(t *testing.T) {
	start(t, func(r *rig) {
		v, _ := r.d.Attach("u", "c")
		other, _ := r.d.Attach("u2", "c2")
		c := r.ask("Which?")
		e := r.next(v)
		if e.Q.Text != "Which?" || e.Task != "t1" || e.State != "" || r.next(other).ID != e.ID {
			t.Fatalf("%+v", e)
		}
		<-r.t.Changed()
		time.Sleep(Hold)
		if g := <-c; g.state != Waiting {
			t.Fatalf("%+v", g)
		}
		time.Sleep(10 * time.Second) // the harness is away; the question stays
		c = r.ask("Which?")
		r.wait(frames.Wait{Reason: NeedsAnswer, Waits: 1, Waited: 60})
		r.answer(v, e.ID, "Oslo")
		if g := <-c; g != (got{Answered, "Oslo"}) {
			t.Fatalf("%+v", g)
		}
		r.wait(frames.Wait{Waits: 2, Waited: 60})
		if o := r.next(v); o.State != StateAnswered || !o.You {
			t.Errorf("%+v", o)
		}
		if o := r.next(other); o.State != StateAnswered || o.You {
			t.Errorf("%+v", o)
		}
		s := "late"
		if err := other.Answer(e.ID, Reply{Text: &s}); !errors.Is(err, ErrOver) {
			t.Errorf("%v", err)
		}
		// The same question again, also in the repair run, is not asked twice.
		r.t.RunEnds()
		r.t.RunStarts()
		if g := <-r.ask("Which?"); g != (got{Answered, "Oslo"}) {
			t.Errorf("%+v", g)
		}
		r.wait(frames.Wait{Waits: 2, Waited: 60})
		if rec := r.t.End(); len(rec) != 1 || rec[0].Answer != "Oslo" || rec[0].UserID != "u" || rec[0].Computer != "c" {
			t.Errorf("%+v", rec)
		}
	})
}

func TestOneAtATimeAndTwoAtMost(t *testing.T) {
	start(t, func(r *rig) {
		v, _ := r.d.Attach("u", "c")
		a, b, c := r.ask("a"), r.ask("b"), r.ask("c")
		for range 2 {
			r.answer(v, r.next(v).ID, "x")
			r.next(v) // over
		}
		n := 0
		for _, ch := range []chan got{a, b, c} {
			if g := <-ch; g.state == TooMany {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d got too_many", n)
		}
		r.wait(frames.Wait{Waits: 4})
	})
}

// The task has 10 minutes. The clock stands still for the wait, but not while a model call is under way.
func TestClock(t *testing.T) {
	start(t, func(r *rig) {
		began := time.Now()
		v, _ := r.d.Attach("u", "c")
		time.Sleep(4 * time.Minute)
		r.ask("a")
		time.Sleep(3 * time.Minute) // still
		r.t.CallStarts()
		time.Sleep(2 * time.Minute) // runs
		r.t.CallEnds()
		time.Sleep(5 * time.Minute) // still
		r.answer(v, r.next(v).ID, "x")
		r.wait(frames.Wait{Waits: 2, Waited: 480})
		if left := r.t.Left(); left != 4*time.Minute {
			t.Errorf("%v left", left)
		}
		<-r.ctx.Done()
		if got := time.Since(began); got != 18*time.Minute || context.Cause(r.ctx) != ErrMinutes {
			t.Errorf("ended after %v: %v", got, context.Cause(r.ctx))
		}
	})
}

func TestMinutesOverDuringAQuestion(t *testing.T) {
	start(t, func(r *rig) {
		began := time.Now()
		r.t.CallStarts()
		time.Sleep(9 * time.Minute)
		c := r.ask("a")
		<-r.ctx.Done()
		if got := time.Since(began); got != 10*time.Minute || context.Cause(r.ctx) != ErrMinutes {
			t.Errorf("ended after %v: %v", got, context.Cause(r.ctx))
		}
		if g := <-c; g.state != Waiting && g.state != Gone {
			t.Errorf("%+v", g)
		}
	})
}

func TestNobodyAnswers(t *testing.T) {
	start(t, func(r *rig) {
		v, _ := r.d.Attach("u", "c")
		began := time.Now()
		r.ask("a")
		e := r.next(v)
		if d := e.EndsAt.Sub(began); d != 15*time.Minute {
			t.Errorf("ends after %v", d)
		}
		<-r.ctx.Done()
		var no NoAnswer
		if time.Since(began) != 15*time.Minute || !errors.As(context.Cause(r.ctx), &no) || no.Reason != NeedsAnswer {
			t.Errorf("after %v: %v", time.Since(began), context.Cause(r.ctx))
		}
		if o := r.next(v); o.State != StateNoAnswer {
			t.Errorf("%+v", o)
		}
		r.wait(frames.Wait{Waits: 2, Waited: 900})
	})
}

// Both questions share the 15 minutes, and a question with less than a minute is not asked.
func TestTheTimeIsShared(t *testing.T) {
	for _, c := range []struct {
		first time.Duration
		want  string
	}{{14 * time.Minute, Waiting}, {14*time.Minute + time.Second, TooMany}} {
		start(t, func(r *rig) {
			v, _ := r.d.Attach("u", "c")
			r.ask("a")
			time.Sleep(c.first)
			r.answer(v, r.next(v).ID, "x")
			if g := <-r.ask("b"); g.state != c.want {
				t.Errorf("after %v: %+v", c.first, g)
			}
		})
	}
}

func TestNobodyMayAnswer(t *testing.T) {
	start(t, func(r *rig) {
		r.may.Store(false)
		if g := <-r.ask("a"); g.state != Gone {
			t.Errorf("%+v", g)
		}
		var no NoAnswer
		if !errors.As(context.Cause(r.ctx), &no) {
			t.Error(context.Cause(r.ctx))
		}
		r.wait(frames.Wait{}) // no wait was opened
		if rec := r.t.End(); len(rec) != 1 || rec[0].Text != "a" || rec[0].State != StateNoAnswer {
			t.Errorf("%+v", rec)
		}
	})
}

// The last computer that may answer goes while the question is open. The harness asks again within 50 s.
func TestNobodyMayAnswerAnyMore(t *testing.T) {
	start(t, func(r *rig) {
		v, _ := r.d.Attach("u", "c")
		c := r.ask("a")
		r.next(v)
		r.may.Store(false)
		time.Sleep(Hold)
		if g := <-c; g.state != Waiting {
			t.Errorf("%+v", g)
		}
		if g := <-r.ask("a"); g.state != Gone {
			t.Errorf("%+v", g)
		}
		var no NoAnswer
		if !errors.As(context.Cause(r.ctx), &no) || no.Reason != NeedsAnswer {
			t.Error(context.Cause(r.ctx))
		}
		if o := r.next(v); o.State != StateNoAnswer {
			t.Errorf("%+v", o)
		}
		if rec := r.t.End(); len(rec) != 1 {
			t.Errorf("%+v", rec)
		}
	})
}

// A run that ends takes its question with it, and a view that comes later sees none.
func TestTheRunEnds(t *testing.T) {
	start(t, func(r *rig) {
		v, _ := r.d.Attach("u", "c")
		c := r.ask("a")
		e := r.next(v)
		if _, open := r.d.Attach("u", "c2"); open != e.ID {
			t.Errorf("open %q", open)
		}
		r.t.RunEnds()
		if g := <-c; g.state != Gone {
			t.Errorf("%+v", g)
		}
		if o := r.next(v); o.State != StateEnded || o.ID != e.ID {
			t.Errorf("%+v", o)
		}
		if _, open := r.d.Attach("u", "c3"); open != "" {
			t.Errorf("open %q", open)
		}
		r.wait(frames.Wait{Waits: 2})
		if g := <-r.ask("b"); g.state != Gone {
			t.Errorf("between runs: %+v", g)
		}
	})
}

// A view that was told the id of the open question hears of it and of its end, also when it was over
// before the view looked.
func TestAQuestionThatEndsWhileAViewComes(t *testing.T) {
	start(t, func(r *rig) {
		r.ask("a")
		v, open := r.d.Attach("u", "c")
		late, _ := r.d.Attach("u", "c2")
		r.answer(v, open, "x")
		r.ask("b")
		if e := r.next(late); e.ID != open || e.State != "" || e.Q.Text != "a" {
			t.Errorf("%+v", e)
		}
		if e := r.next(late); e.ID != open || e.State != StateAnswered {
			t.Errorf("%+v", e)
		}
		if e := r.next(late); e.Q.Text != "b" || e.State != "" {
			t.Errorf("%+v", e)
		}
	})
}

// Many calls, answers and views at once: nothing hangs and the counts are right.
func TestAtOnce(t *testing.T) {
	start(t, func(r *rig) {
		for range 4 {
			v, _ := r.d.Attach("u", "c")
			go func() {
				for {
					e, err := v.Next(r.ctx)
					if err != nil {
						v.Close()
						return
					}
					if e.State == "" {
						s := "x"
						_ = v.Answer(e.ID, Reply{Text: &s})
					}
				}
			}()
		}
		var out []chan got
		for i := range 8 {
			go func() { r.t.CallStarts(); r.t.CallEnds() }()
			out = append(out, r.ask([]string{"a", "b"}[i%2]))
		}
		for _, c := range out {
			if g := <-c; g != (got{Answered, "x"}) {
				t.Errorf("%+v", g)
			}
		}
		r.wait(frames.Wait{Waits: 4})
	})
}
