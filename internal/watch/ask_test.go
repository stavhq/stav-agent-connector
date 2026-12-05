//go:build unix

package watch

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

const taskID = "0f0e0d0c0b0a09080706050403020100"

func (r *rig) begin() *ask.Task {
	t, _ := r.desk.Begin(context.Background(), taskID, time.Now(), time.Hour)
	t.RunStarts()
	return t
}

// put asks as the harness does. What it gets comes on the channel: the state, then the answer.
func put(t *ask.Task, text string, choices ...string) <-chan [2]string {
	got := make(chan [2]string, 1)
	go func() {
		state, answer := t.Ask(context.Background(), ask.Question{Reason: "needs_answer", Text: text, Choices: choices}, wait)
		got <- [2]string{state, answer}
	}()
	return got
}

// asked hears a question and returns its id.
func (v *viewer) asked(text string) string {
	v.t.Helper()
	f := v.hear()
	if f["t"] != "ask" || f["text"] != text || f["task"] != taskID {
		v.t.Fatalf("%v, want the question %q", f, text)
	}
	return f["id"].(string)
}

func (v *viewer) over(id, state string, you bool) {
	v.t.Helper()
	if f := v.hear(); f["t"] != "ask_over" || f["id"] != id || f["state"] != state || f["you"] != you {
		v.t.Fatalf("%v, want %s %v", f, state, you)
	}
}

func (v *viewer) notTaken(id, code string) {
	v.t.Helper()
	if f := v.hear(); f["t"] != "answer_refused" || f["id"] != id || f["code"] != code || len(f) != 3 {
		v.t.Fatalf("%v, want %s", f, code)
	}
}

func (v *viewer) reply(id, text string) {
	v.say(map[string]any{"t": "answer", "id": id, "text": text})
}

func TestAskVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/watch.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Questions struct {
			ID      string
			Asks    []struct{ Name, Frame string }
			Answers []struct {
				Name, Frame, Answer, Code string
				Choices                   []string
			}
		}
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	id, ends := file.Questions.ID, time.Unix(1796372100, 0)
	over := func(state string, you bool) any { return questionFrame(ask.Event{ID: id, State: state, You: you}) }
	mine := map[string]any{
		"ask_choices": questionFrame(ask.Event{ID: id, Task: taskID, EndsAt: ends,
			Q: ask.Question{Reason: "needs_answer", Text: "Which database?\nSay one.", Choices: []string{"prod", "staging"}}}),
		"ask_text":             questionFrame(ask.Event{ID: id, Task: taskID, EndsAt: ends, Q: ask.Question{Reason: "needs_answer", Text: "Which town? 🙂"}}),
		"over_answered_by_you": over("answered", true),
		"over_answered":        over("answered", false),
		"over_no_answer":       over("no_answer", false),
		"over_ended":           over("ended", false),
		"refused":              refusedFrame{T: "answer_refused", ID: id, Code: "not_allowed"},
		"open_with_question":   openedFrame{T: "open", Resume: "AAAA", EndsAt: 1796373000, CanAnswer: true, Question: id},
		"open":                 openedFrame{T: "open", Resume: "AAAA", EndsAt: 1796373000},
	}
	if len(file.Questions.Asks) != len(mine) || len(file.Questions.Answers) == 0 {
		t.Fatal("the vectors have other frames", len(file.Questions.Asks))
	}
	for _, v := range file.Questions.Asks {
		if got := string(encode(mine[v.Name])); got != v.Frame {
			t.Errorf("%s: %s, want %s", v.Name, got, v.Frame)
		}
	}

	// Each answer comes through one and the same view: none of them ends it.
	r := newRig(t, nil)
	p, c := r.pair(nil, true)
	view, _, _ := r.view(c, p)
	for _, a := range file.Questions.Answers {
		task := r.begin()
		got := put(task, a.Name, a.Choices...)
		real := view.asked(a.Name)
		frame := strings.ReplaceAll(a.Frame, id, real)
		view.say([]byte(frame))
		if a.Code == "" {
			view.over(real, "answered", true)
			if g := <-got; g != [2]string{"answered", a.Answer} {
				t.Errorf("%s: the harness got %q", a.Name, g)
			}
			task.End()
			continue
		}
		var f struct{ ID string }
		json.Unmarshal([]byte(frame), &f)
		view.notTaken(f.ID, a.Code)
		task.End()
		view.over(real, "ended", false)
		if g := <-got; g[0] != ask.Gone {
			t.Errorf("%s: the harness got %q", a.Name, g)
		}
	}
}

func TestAskTwoViews(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, true)
	other, _ := r.pair(c, true)
	one, _, _ := r.view(c, p)
	task := r.begin()
	defer task.End()
	got := put(task, canary+"?")
	id := one.asked(canary + "?")

	r.add("before")
	one.step("before")

	// A view that comes later is told of the open question, first in `open`. The steps before it come
	// before the question.
	two, n := r.number(c, other)
	two.say(other.answer("webauthn.get", origin, passkey.WatchChallenge(two.sess.Hash, n), 5))
	two.next()
	if f := two.hear(); f["t"] != "open" || f["question"] != id || f["can_answer"] != true {
		t.Fatal(f)
	}
	two.step("before")
	two.asked(canary + "?")

	two.reply(id, " ")
	two.notTaken(id, "bad_answer")
	two.reply(id, canary)
	two.over(id, "answered", true)
	one.over(id, "answered", false)
	if g := <-got; g != [2]string{"answered", canary} {
		t.Fatal(g)
	}
	one.reply(id, "too late")
	one.notTaken(id, "over")
	one.say(map[string]any{"t": "answer", "id": canary, "text": canary})
	one.notTaken("", "over")
	put(task, "next?") // both views go on, and the steps too
	one.asked("next?")
	two.asked("next?")
	r.add("x")
	one.step("x")

	// What is not JSON still ends the view.
	one.say([]byte(`{"t":"answer"`))
	if code := one.closed(); code != "protocol" {
		t.Fatal(code)
	}
}

// Both must say yes, the list here and Stav, and the list is read again for each answer.
func TestAskNotAllowed(t *testing.T) {
	for name, c := range map[string]struct {
		here, stav bool
		change     func(*state.Device)
	}{
		"not here":     {here: false, stav: true},
		"not at Stav":  {here: true, stav: false},
		"taken away":   {here: true, stav: true, change: func(d *state.Device) { d.CanAnswer = false }},
		"paired again": {here: true, stav: true, change: func(d *state.Device) { d.PairedAt++ }},
		"removed":      {here: true, stav: true, change: func(*state.Device) {}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(o *Options) { o.Reread = time.Hour }) // only the answer itself reads the list
			p, conn := r.pair(nil, c.here)
			v := r.openWatch(conn, p.key.Public, userID, c.stav)
			if !v.shake(watchSide(p)) {
				t.Fatal("handshake")
			}
			n := v.hear()["number"].(string)
			v.say(p.answer("webauthn.get", origin, passkey.WatchChallenge(v.sess.Hash, n), 5))
			v.opened()
			task := r.begin()
			got := put(task, "town?")
			id := v.asked("town?")
			if c.change != nil {
				list, err := r.dir.Devices()
				if err != nil {
					t.Fatal(err)
				}
				key, _ := r.dir.WatchKey()
				r.dir.RemoveDevice(list[0].ID())
				if c.change(&list[0]); name != "removed" {
					if err := r.dir.AddDevice(list[0], key.Private); err != nil {
						t.Fatal(err)
					}
				}
			}
			v.reply(id, "Oslo")
			v.notTaken(id, "not_allowed")
			v.reply("", "") // the same code, whatever else is wrong: it tells nothing of the question
			v.notTaken("", "not_allowed")
			task.End()
			v.over(id, "ended", false) // the view goes on
			if g := <-got; g[0] != ask.Gone {
				t.Fatal("the answer was taken", g)
			}
		})
	}
}

// Nothing of a question comes after the goodbye.
func TestAskAfterBye(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, true)
	v, _, _ := r.view(c, p)
	task := r.begin()
	defer task.End()
	put(task, "town?")
	id := v.asked("town?")
	r.clock.add(viewTime)
	v.bye("time")
	v.reply(id, "Oslo")
	v.quiet()
	if task.Wait().Reason == "" {
		t.Fatal("an answer was taken after the goodbye")
	}
	task.End()
	v.quiet()
}

// The largest question there can be goes through the encryption in one message.
func TestLargestQuestion(t *testing.T) {
	q := map[string]any{"reason": "needs_approval", "text": strings.Repeat("<", ask.MaxText)}
	choices := make([]string, ask.MaxChoices)
	for i := range choices {
		choices[i] = strings.Repeat("&", i) + strings.Repeat("<", ask.MaxChoice-i)
	}
	q["choices"] = choices
	body, _ := json.Marshal(q)
	parsed, err := ask.Parse(body)
	if err != nil {
		t.Fatal("not a legal question", err)
	}
	r := newRig(t, nil)
	p, c := r.pair(nil, true)
	v, _, _ := r.view(c, p)
	task := r.begin()
	defer task.End()
	got := make(chan string, 1)
	go func() { _, a := task.Ask(context.Background(), parsed, wait); got <- a }()
	raw := v.next()
	if len(raw.data) < 6*(ask.MaxText+ask.MaxChoices*ask.MaxChoice) || len(raw.data) > watchwire.MaxFrame {
		t.Fatal("the message has", len(raw.data))
	}
	f := v.open(raw)
	if f["text"] != q["text"] || len(f["choices"].([]any)) != ask.MaxChoices || f["choices"].([]any)[7] != choices[7] {
		t.Fatal("the question came changed")
	}
	v.say(map[string]any{"t": "answer", "id": f["id"], "choice": 7})
	if a := <-got; a != choices[7] {
		t.Fatal("the harness got another answer")
	}
}
