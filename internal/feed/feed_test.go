package feed

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func next(t *testing.T, r *Reader) Step {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	b, err := r.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxStep {
		t.Fatalf("a step of %d bytes", len(b))
	}
	var s Step
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func nothing(t *testing.T, r *Reader) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if b, err := r.Next(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %s %v", b, err)
	}
}

// drain takes steps until Next waits.
func drain(t *testing.T, r *Reader) (out []Step) {
	t.Helper()
	for {
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
		b, err := r.Next(ctx)
		stop()
		if err != nil {
			return out
		}
		var s Step
		json.Unmarshal(b, &s)
		out = append(out, s)
	}
}

func text(n int) Step { return Step{Task: "a", Kind: "text", Text: strings.Repeat("x", n)} }

func TestStepsComeInOrder(t *testing.T) {
	f := New()
	r := f.Attach(0)
	defer r.Close()
	f.Start("a")
	in := int64(0)
	f.Add(Step{Task: "a", Call: 1, Kind: "usage", InputTokens: &in, Cost: "0.001", Currency: "NOK"})
	f.End("a", "cannot", "budget")
	if s := next(t, r); s.T != "step" || s.N != 1 || s.Kind != "start" || s.Task != "a" || time.Now().Unix()-s.At > 5 {
		t.Fatalf("%+v", s)
	}
	if s := next(t, r); s.N != 2 || s.InputTokens == nil || *s.InputTokens != 0 || s.OutputTokens != nil || s.Cost != "0.001" {
		t.Fatalf("%+v", s)
	}
	if s := next(t, r); s.N != 3 || s.State != "cannot" || s.Reason != "budget" {
		t.Fatalf("%+v", s)
	}
	nothing(t, r)
}

func TestALongTextIsCut(t *testing.T) {
	for name, text := range map[string]string{
		"plain":       strings.Repeat("a", 40000),
		"emoji":       "x" + strings.Repeat("🙂", 10000),
		"controls":    strings.Repeat("\x01", 40000),
		"separators":  strings.Repeat(" ", 20000),
		"not escaped": strings.Repeat("<&>", 9000),
		"quotes":      strings.Repeat(`"\`, 20000),
	} {
		f := New()
		f.Add(Step{Task: "a", Kind: "tool_call", ID: "1", Name: "n", Text: text, More: name == "emoji"})
		r := f.Attach(0)
		got := ""
		for {
			s := next(t, r)
			if len(s.Text) > maxText || s.ID != "1" || s.Name != "n" || !utf8.ValidString(s.Text) {
				t.Fatalf("%s: %d bytes", name, len(s.Text))
			}
			got += s.Text
			if last := len(got) == len(text); last {
				if s.More != (name == "emoji") {
					t.Error(name, "the last step's more")
				}
				break
			} else if !s.More {
				t.Fatal(name, "more is missing")
			}
		}
		if got != text {
			t.Error(name, "the text changed")
		}
	}
	f := New()
	f.Add(Step{Kind: "text", Text: "a\xffb", ID: strings.Repeat("é", 5000)})
	if s := next(t, f.Attach(0)); s.Text != "a�b" || len(s.ID) > maxLabel {
		t.Errorf("%+v", s)
	}
}

func TestANewTaskForgetsTheLastOne(t *testing.T) {
	f := New()
	old := f.Attach(0)
	f.Start("a") // 1
	next(t, old)
	f.Add(text(1)) // 2
	f.End("a", "done", "")
	f.Start("b") // 4
	if s := next(t, old); s.Kind != "gap" || s.Lines != 2 || s.N != 3 {
		t.Errorf("%+v", s)
	}
	if s := next(t, old); s.N != 4 || s.Task != "b" {
		t.Errorf("%+v", s)
	}
	if s := next(t, f.Attach(0)); s.N != 4 {
		t.Errorf("a new viewer: %+v", s)
	}
	if s := next(t, f.Attach(1)); s.Kind != "gap" || s.Lines != 2 {
		t.Errorf("a resume: %+v", s)
	}
	if s := next(t, f.Attach(99)); s.N != 4 {
		t.Errorf("a number that never was: %+v", s)
	}
	nothing(t, f.Attach(4))
}

func TestTheHistoryIsBounded(t *testing.T) {
	f := New()
	f.Start("a")
	for range 1000 {
		f.Add(text(16000))
	}
	if f.size > maxHistory || len(f.steps) < 200 {
		t.Fatal(f.size, len(f.steps))
	}
	r := f.Attach(0)
	s := next(t, r)
	if s.Kind != "gap" || s.Lines != 1001-int64(len(f.steps)) {
		t.Fatalf("%+v", s)
	}
	// What was there comes whole, at the viewer's speed.
	want := s.N
	for want < 1001 {
		if s = next(t, r); s.Kind != "text" || s.N != want+1 {
			t.Fatalf("%+v after %d", s, want)
		}
		want = s.N
		if s.N%4 == 0 {
			r.Read(s.N)
		}
	}
}

func TestAFullWindowLeavesStepsOut(t *testing.T) {
	f := New()
	f.Start("a")
	slow, quick := f.Attach(0), f.Attach(0)
	next(t, slow)
	next(t, quick)
	for i := range 2000 {
		f.Add(text(8000))
		s := next(t, quick)
		if s.N != int64(i+2) {
			t.Fatalf("the quick viewer: %+v", s)
		}
		quick.Read(s.N)
	}
	// Nothing is taken while the steps come, and nothing more than the window after.
	got := drain(t, slow)
	if got[0].Kind != "gap" {
		t.Fatalf("%+v", got[0])
	}
	size := 0
	for _, s := range got[1:] {
		size += len(s.Text)
	}
	if size > maxUnread || size < maxUnread/2 {
		t.Fatal(size)
	}
	for range 100 {
		f.Add(text(1))
	}
	f.End("a", "done", "")
	nothing(t, slow)
	last := got[len(got)-1].N
	slow.Read(last - 20)
	if s := next(t, slow); s.Kind != "gap" || s.Lines != 2101-last || s.N != 2101 {
		t.Fatalf("%+v", s)
	}
	if s := next(t, slow); s.Kind != "end" || s.N != 2102 {
		t.Fatalf("%+v", s)
	}
	nothing(t, slow)
	if len(slow.sent) > 200 {
		t.Error(len(slow.sent))
	}
}

func TestClose(t *testing.T) {
	f := New()
	r := f.Attach(0)
	over := make(chan error)
	go func() { _, err := r.Next(context.Background()); over <- err }()
	r.Close()
	if err := <-over; err != ErrClosed {
		t.Fatal(err)
	}
	if len(f.readers) != 0 {
		t.Error("the feed keeps the reader")
	}
	r.Close()
}

func TestANilFeed(t *testing.T) {
	var f *Feed
	f.Start("a")
	f.Add(text(1))
	f.End("a", "done", "")
	r := f.Attach(0)
	r.Read(1)
	nothing(t, r)
	r.Close()
}

func TestTogether(t *testing.T) {
	f := New()
	ctx, stop := context.WithCancel(context.Background())
	var readers, writers sync.WaitGroup
	for i := range 3 {
		readers.Go(func() {
			r := f.Attach(0)
			defer r.Close()
			for last := int64(0); ; {
				b, err := r.Next(ctx)
				if err != nil {
					return
				}
				var s Step
				json.Unmarshal(b, &s)
				if s.Kind == "gap" && s.N-s.Lines != last || s.Kind != "gap" && s.N != last+1 {
					t.Errorf("%d after %d (%s)", s.N, last, s.Kind)
				}
				last = s.N
				if i > 0 {
					r.Read(last)
				}
			}
		})
	}
	for range 4 {
		writers.Go(func() {
			for i := range 500 {
				f.Add(text(i * 50))
			}
		})
	}
	writers.Wait()
	stop()
	readers.Wait()
}
