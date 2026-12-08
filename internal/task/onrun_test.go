package task

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/harness"
)

// runHook counts OnRun calls and their ends.
type runHook struct {
	mu      sync.Mutex
	started []string
	ended   []string
	early   bool // an end came while the run was still under way
}

func (h *runHook) onRun(id string) func() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.started = append(h.started, id)
	done := false
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if done {
			h.ended = append(h.ended, "twice:"+id)
			return
		}
		done = true
		h.ended = append(h.ended, id)
	}
}

// running is called by the fake harness during a run: the hook must have started and not ended.
func (h *runHook) running(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.started) != len(h.ended)+1 || h.started[len(h.started)-1] != id {
		h.early = true
	}
}

func (h *runHook) seen() (started, ended []string, early bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.started), slices.Clone(h.ended), h.early
}

func TestOnRunWrapsEveryRun(t *testing.T) {
	block := func(ctx context.Context, _ harness.Request) harness.Result {
		<-ctx.Done()
		return harness.Result{Status: harness.Cancelled}
	}
	for name, c := range map[string]struct {
		do    func(ctx context.Context, q harness.Request) harness.Result
		then  func(r *rig)
		start func(r *rig)
		want  string
		runs  int
	}{
		"finish":  {do: func(context.Context, harness.Request) harness.Result { return finished(good) }, want: "done----", runs: 1},
		"failure": {do: func(context.Context, harness.Request) harness.Result { return harness.Result{Status: harness.Failed} }, want: "failed---agent_failed", runs: 1},
		"cancel":  {do: block, then: func(r *rig) { r.m.Cancel(idA) }, want: "failed---cancelled", runs: 1},
		"abort":   {do: block, then: func(r *rig) { r.m.Abort() }, want: "failed---agent_failed", runs: 1},
		"silent":  {do: block, then: func(r *rig) { r.run.deafRuns.Store(true) }, want: "failed---agent_timeout", runs: 1},
		"repair": {do: func(_ context.Context, q harness.Request) harness.Result {
			return finished("not json")
		}, want: "failed---result_not_json", runs: 2},
		"refused": {start: func(r *rig) { r.m.Start(taskFrame(idA, `{"task":7}`)) }, want: "failed---template_refused", runs: 0},
	} {
		t.Run(name, func(t *testing.T) {
			h := &runHook{}
			r := newRig(t, func(ctx context.Context, q harness.Request) harness.Result {
				h.running(q.RunID)
				return c.do(ctx, q)
			})
			r.m.o.OnRun = h.onRun
			if c.start != nil {
				c.start(r)
			} else {
				r.m.Start(simple(idA))
			}
			if c.then != nil {
				waitFor(t, "a run", func() bool { return r.run.started() > 0 })
				c.then(r)
			}
			if got := short(r.result()); got != c.want {
				t.Fatal(got)
			}
			want := slices.Repeat([]string{idA}, c.runs)
			waitFor(t, "the ends", func() bool { _, e, _ := h.seen(); return len(e) >= c.runs })
			time.Sleep(20 * time.Millisecond) // a second end would show now
			started, ended, early := h.seen()
			if !slices.Equal(started, want) || !slices.Equal(ended, want) || early {
				t.Fatalf("started %v, ended %v, early %v", started, ended, early)
			}
		})
	}
}

func TestNoOnRunIsFine(t *testing.T) {
	r := newRig(t, func(context.Context, harness.Request) harness.Result { return finished(good) })
	r.m.Start(simple(idA))
	if got := short(r.result()); got != "done----" {
		t.Fatal(got)
	}
}
