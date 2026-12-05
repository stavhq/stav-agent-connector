//go:build unix

package task

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/testkeys"
)

var (
	idA = strings.Repeat("a", 32)
	idB = strings.Repeat("b", 32)
)

const good = `{"outcome":"done","fields":{"seen":true},"report":"CANARY report"}`

// fakeRunner speaks HARNESS.md; do is what a run does.
type fakeRunner struct {
	do func(ctx context.Context, r harness.Request) harness.Result

	mu       sync.Mutex
	cur      string
	stop     context.CancelFunc
	runs     []harness.Request
	counts   harness.Counts
	busy     atomic.Bool // a leftover that does not end
	deaf     atomic.Bool // answers nothing but the run itself
	deafRuns atomic.Bool
}

func (f *fakeRunner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	out := func(v any) { json.NewEncoder(w).Encode(v) }
	if r.Method == "POST" && r.URL.Path == "/v1/runs" {
		var req harness.Request
		json.NewDecoder(r.Body).Decode(&req)
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		f.mu.Lock()
		f.cur, f.stop = req.RunID, cancel
		f.runs = append(f.runs, req)
		f.mu.Unlock()
		res := f.do(ctx, req)
		f.mu.Lock()
		f.cur = ""
		f.mu.Unlock()
		out(map[string]any{"status": res.Status, "output": res.Output, "tool_calls": res.ToolCalls, "sub_agents": res.SubAgents})
		return
	}
	if f.deaf.Load() || f.deafRuns.Load() && strings.HasPrefix(r.URL.Path, "/v1/runs/") {
		w.WriteHeader(500)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/status":
		if f.busy.Load() {
			out(map[string]any{"protocol": 1, "state": "running", "run_id": idB})
		} else if f.cur != "" {
			out(map[string]any{"protocol": 1, "state": "running", "run_id": f.cur})
		} else {
			out(map[string]any{"protocol": 1, "state": "idle", "run_id": nil})
		}
	case strings.HasSuffix(r.URL.Path, "/cancel"):
		if f.stop != nil {
			f.stop()
		}
		out(map[string]any{"ok": true})
	default:
		out(map[string]any{"run_id": strings.TrimPrefix(r.URL.Path, "/v1/runs/"), "state": "running", "tool_calls": f.counts.ToolCalls, "sub_agents": f.counts.SubAgents})
	}
}

func (f *fakeRunner) setCounts(c harness.Counts) {
	f.mu.Lock()
	f.counts = c
	f.mu.Unlock()
}

func (f *fakeRunner) started() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.runs)
}

func finished(out string) harness.Result {
	return harness.Result{Status: harness.Finished, Output: out}
}

// rig is a manager with a fake runner, a fake gateway and a fake connection.
type rig struct {
	t      *testing.T
	m      *Manager
	run    *fakeRunner
	dir    *state.Dir
	log    *bytes.Buffer
	opts   Options
	set    access.Set
	setErr error
	may    atomic.Bool // a paired computer may answer

	mu   sync.Mutex
	sent []string
}

func newRig(t *testing.T, do func(ctx context.Context, r harness.Request) harness.Result) *rig {
	t.Helper()
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := state.Create(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, _ := io.ReadAll(r.Body); bytes.Contains(b, []byte("SLOW")) {
			time.Sleep(700 * time.Millisecond)
		}
		w.Header().Set("X-Stav-Cost", "0.01")
		w.Header().Set("X-Stav-Cost-Currency", "NOK")
		fmt.Fprint(w, `{"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	}))
	r := &rig{t: t, run: &fakeRunner{do: do}, dir: dir, log: &bytes.Buffer{}, set: access.Set{Codes: []string{"postgres.read"}}}
	runner := httptest.NewServer(r.run)
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: r.log}, nil))
	proxy := meter.New(gw.URL, "1.2.3", func() (string, error) { return "key", nil },
		func() (ed25519.PrivateKey, error) { return testkeys.Private("connector"), nil }, log)
	watch := feed.New()
	proxy.SetFeed(watch)
	front := httptest.NewServer(proxy)
	t.Cleanup(func() { gw.Close(); runner.CloseClientConnections(); runner.Close(); front.Close() })
	r.opts = Options{Def: def, Dir: dir, Crossings: crossinglog.New(dir.Path), Log: log, Runner: harness.New(runner.URL, ""), Proxy: proxy, Feed: watch,
		ProxyURL: front.URL, Desk: ask.New(ask.Options{MayAnswer: r.may.Load, Log: log, MaxWaits: 2, MaxWait: time.Minute, MinLeft: time.Millisecond}),
		Index:  func() *codeindex.Index { return nil },
		Access: func(context.Context) (access.Set, error) { return r.set, r.setErr },
		Timings: Timings{Poll: 5 * time.Millisecond, Progress: 20 * time.Millisecond, Unreachable: 100 * time.Millisecond,
			Busy: 200 * time.Millisecond, Silent: 200 * time.Millisecond, StopWait: 300 * time.Millisecond}}
	r.open()
	t.Cleanup(func() { r.m.Abort() })
	return r
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// open starts a manager over the state directory, as a start of the connector does.
func (r *rig) open() {
	r.t.Helper()
	m, err := New(r.opts)
	if err != nil {
		r.t.Fatal(err)
	}
	r.m = m
	m.Connected(r.send)
}

func (r *rig) send(b []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, string(b))
	return nil
}

func (r *rig) frames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.sent...)
}

const budget = `"budget":{"tokens":1000,"cost_micro":1000000,"minutes":5,"tool_calls":10,"sub_agents":2}`

func taskFrame(id, tmpl string) frames.Incoming {
	return frames.Incoming{Type: "task", TaskID: id, Definition: "1", Template: json.RawMessage(tmpl)}
}

func simple(id string) frames.Incoming {
	return taskFrame(id, `{"task":"Is the refill there?","answer":{"seen":{"type":"bool"}},`+budget+`}`)
}

// result waits for the task's end and returns its last frame.
func (r *rig) result() map[string]any {
	r.t.Helper()
	for range 2000 {
		if !r.m.Busy() {
			f := r.frames()
			if len(f) == 0 {
				return nil
			}
			var m map[string]any
			json.Unmarshal([]byte(f[len(f)-1]), &m)
			return m
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.t.Fatal("the task does not end")
	return nil
}

func short(m map[string]any) string {
	return strings.ReplaceAll(fmt.Sprintf("%v%v%v%v%v", m["state"], m["reason"], m["missing"], m["budget_part"], m["error_code"]), "<nil>", "-")
}

func call(r harness.Request) int {
	req, _ := http.NewRequest("POST", r.Model.BaseURL+"/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+r.Model.APIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func TestDone(t *testing.T) {
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		call(q)
		call(q)
		out := finished("CANARY prose\n" + good)
		out.Counts = harness.Counts{ToolCalls: 3, SubAgents: 1}
		return out
	})
	r.m.Start(simple(idA))
	m := r.result()
	if short(m) != "done----" || fmt.Sprint(m["fields"]) != "map[seen:true]" {
		t.Fatal(m)
	}
	if m["model_calls"] != 2.0 || m["input_tokens"] != 20.0 || m["output_tokens"] != 10.0 || m["cost_micro"] != 20000.0 || m["currency"] != "NOK" || m["tool_calls"] != 3.0 || m["sub_agents"] != 1.0 {
		t.Fatal(m)
	}
	f := r.frames()
	if f[0] != `{"type":"accepted","task_id":"`+idA+`"}` {
		t.Fatal(f)
	}
	q := r.run.runs[0]
	if q.RunID != idA || !strings.Contains(q.Prompt, "Is the refill there?") || q.MaxSeconds < 1190 || q.MaxSeconds > 1201 || len(q.Model.APIKey) < 40 {
		t.Fatalf("%+v", q)
	}
	if call(q) != 503 {
		t.Fatal("the key works after the run")
	}
	rep, _ := os.ReadFile(filepath.Join(r.dir.Path, "reports", idA+".json"))
	if !strings.Contains(string(rep), "CANARY report") || !strings.Contains(string(rep), "CANARY prose") {
		t.Fatal("the report is not kept here")
	}
	cross, _ := os.ReadFile(filepath.Join(r.dir.Path, "crossings.jsonl"))
	if all := strings.Join(f, "") + string(cross) + r.log.String(); strings.Contains(all, "CANARY") || strings.Contains(r.log.String(), "refill") {
		t.Fatal("the harness's words, or the task's, got out of the report")
	}
	if strings.Count(string(cross), "\n") != len(f) {
		t.Fatal("not every frame is in the crossing log", string(cross))
	}
}

func TestEndsWithoutARun(t *testing.T) {
	for name, c := range map[string]struct {
		in   frames.Incoming
		set  func(r *rig)
		want string
	}{
		"another definition":    {frames.Incoming{Type: "task", TaskID: idA, Definition: "2", Template: simple(idA).Template}, nil, "failed---template_refused"},
		"a bad template":        {taskFrame(idA, `{"task":7}`), nil, "failed---template_refused"},
		"a limit left out":      {taskFrame(idA, `{"task":"x","answer":{"seen":{"type":"bool"}},"budget":{"tokens":1}}`), nil, "failed---template_refused"},
		"bad needs":             {taskFrame(idA, `{"task":"x","needs":["postgres.write"],"answer":{"seen":{"type":"bool"}},`+budget+`}`), nil, "failed---needs_refused"},
		"needs it lacks":        {taskFrame(idA, `{"task":"x","needs":["postgres.read","logs.read"],"answer":{"seen":{"type":"bool"}},`+budget+`}`), nil, "cannotno_accesslogs.read--"},
		"no harness":            {simple(idA), func(r *rig) { r.m.o.Runner = nil }, "failed---agent_unreachable"},
		"no tool list":          {simple(idA), func(r *rig) { r.setErr = harness.ErrUnreachable }, "failed---agent_unreachable"},
		"a new forbidden tool":  {simple(idA), func(r *rig) { r.set.Forbidden = []string{"web.fetch"} }, "failed---agent_unreachable"},
		"a new unknown tool":    {simple(idA), func(r *rig) { r.set.Unclassified = 1 }, "failed---agent_unreachable"},
		"a runner that is gone": {simple(idA), func(r *rig) { r.run.deaf.Store(true) }, "failed---agent_unreachable"},
		"a runner never idle":   {simple(idA), func(r *rig) { r.run.busy.Store(true) }, "failed---agent_timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(context.Context, harness.Request) harness.Result { return finished(good) })
			if c.set != nil {
				c.set(r)
			}
			r.m.Start(c.in)
			if got := short(r.result()); got != c.want {
				t.Fatal(got)
			}
			if r.run.started() != 0 {
				t.Fatal("the harness was started")
			}
			select {
			case <-r.m.Recheck():
				if len(r.set.Forbidden)+r.set.Unclassified == 0 {
					t.Fatal("a recheck for nothing")
				}
			default:
				if len(r.set.Forbidden)+r.set.Unclassified > 0 {
					t.Fatal("no recheck")
				}
			}
		})
	}
}

func TestRepair(t *testing.T) {
	var outs []string
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		call(q)
		out := finished(outs[0])
		outs = outs[1:]
		out.ToolCalls = 2
		return out
	})
	outs = []string{`CANARY {"outcome":"done","fields":{"seen":"CANARY"}}`, good}
	r.m.Start(simple(idA))
	m := r.result()
	if short(m) != "done----" || m["model_calls"] != 2.0 || m["tool_calls"] != 4.0 || r.run.started() != 2 {
		t.Fatal(m)
	}
	one, two := r.run.runs[0], r.run.runs[1]
	if one.RunID != two.RunID || one.Model.APIKey == two.Model.APIKey || !strings.Contains(two.Prompt, `"seen":"CANARY"`) || !strings.HasPrefix(two.Prompt, one.Prompt) {
		t.Fatal("the repair run is not right")
	}
	if strings.Contains(strings.Join(r.frames(), ""), "CANARY") {
		t.Fatal("a refused value went out")
	}

	outs = []string{"CANARY", "CANARY"}
	r.m.Start(simple(idB))
	if m := r.result(); short(m) != "failed---result_not_json" {
		t.Fatal(short(m))
	}
	if r.run.started() != 4 {
		t.Fatal("more than one repair run")
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 2000 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("never: " + what)
}

// The feed has a task's start, the calls of both its runs, and its end.
func TestTheFeedOfATask(t *testing.T) {
	outs := []string{"no answer", good, good}
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		call(q)
		out := finished(outs[0])
		outs = outs[1:]
		return out
	})
	see := r.opts.Feed.Attach(0)
	defer see.Close()
	want := func(kinds ...string) {
		t.Helper()
		for _, k := range kinds {
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			b, err := see.Next(ctx)
			stop()
			var s feed.Step
			json.Unmarshal(b, &s)
			if got := strings.TrimSpace(fmt.Sprint(s.Task[:min(1, len(s.Task))], s.Call, " ", s.Kind, " ", s.State, " ", s.Reason)); err != nil || got != k {
				t.Fatalf("got %q %v, want %q", got, err, k)
			}
		}
	}
	a, b := idA[:1], idB[:1]
	r.m.Start(simple(idA))
	want(a+"0 start", a+"1 usage", a+"2 usage", a+"0 end done")
	r.result()
	r.m.Start(taskFrame(idB, `{"task":"x","needs":["logs.read"],"answer":{"seen":{"type":"bool"}},`+budget+`}`))
	want(b+"0 start", b+"0 end cannot no_access")
	r.result()
	r.m.Start(taskFrame(idA, `{"task":7}`))
	want(a+"0 start", a+"0 end failed template_refused")
}

func TestBudgetAndEnds(t *testing.T) {
	block := func(ctx context.Context, _ harness.Request) harness.Result {
		<-ctx.Done()
		return harness.Result{Status: harness.Cancelled, Output: good} // an answer after the end does not count
	}
	for name, c := range map[string]struct {
		budget string
		do     func(ctx context.Context, q harness.Request) harness.Result
		then   func(r *rig)
		want   string
	}{
		"tokens": {`"tokens":20,"cost_micro":1000000,"minutes":5,"tool_calls":10,"sub_agents":2`, func(ctx context.Context, q harness.Request) harness.Result {
			call(q)
			call(q)
			return block(ctx, q)
		}, nil, "cannotbudget-tokens-"},
		"cost": {`"tokens":9999,"cost_micro":15000,"minutes":5,"tool_calls":10,"sub_agents":2`, func(ctx context.Context, q harness.Request) harness.Result {
			call(q)
			call(q)
			return finished(good) // a good answer, over the budget
		}, nil, "cannotbudget-cost-"},
		"tool calls": {`"tokens":9999,"cost_micro":15000,"minutes":5,"tool_calls":10,"sub_agents":2`, block,
			func(r *rig) { r.run.setCounts(harness.Counts{ToolCalls: 11}) }, "cannotbudget-tool_calls-"},
		"sub agents": {`"tokens":9999,"cost_micro":15000,"minutes":5,"tool_calls":10,"sub_agents":2`, block,
			func(r *rig) { r.run.setCounts(harness.Counts{ToolCalls: 10, SubAgents: 3}) }, "cannotbudget-sub_agents-"},
		"the runner's time": {"", func(context.Context, harness.Request) harness.Result { return harness.Result{Status: harness.Timeout} }, nil, "cannotbudget-minutes-"},
		"a failed harness": {"", func(context.Context, harness.Request) harness.Result {
			return harness.Result{Status: harness.Failed, Output: good}
		}, nil, "failed---agent_failed"},
		"a cancel":        {"", block, func(r *rig) { r.m.Cancel(idB); r.m.Cancel(idA) }, "failed---cancelled"},
		"a stop":          {"", block, func(r *rig) { r.m.Abort() }, "failed---agent_failed"},
		"a silent runner": {"", block, func(r *rig) { r.run.deafRuns.Store(true) }, "failed---agent_timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, c.do)
			b := budget
			if c.budget != "" {
				b = `"budget":{` + c.budget + `}`
			}
			r.m.Start(taskFrame(idA, `{"task":"x","answer":{"seen":{"type":"bool"}},`+b+`}`))
			if c.then != nil {
				waitFor(t, "a run", func() bool { return r.run.started() > 0 })
				c.then(r)
			}
			if got := short(r.result()); got != c.want {
				t.Fatal(got)
			}
			if r.run.started() != 1 {
				t.Fatal("started again")
			}
		})
	}
}

func TestMinutes(t *testing.T) {
	r := newRig(t, func(ctx context.Context, _ harness.Request) harness.Result {
		<-ctx.Done()
		return harness.Result{Status: harness.Cancelled}
	})
	// A task that came 59.9 s ago, with one minute.
	j := &job{id: idA, started: time.Now().Add(-59900 * time.Millisecond), done: make(chan struct{})}
	j.ctx, j.stop = context.WithCancelCause(context.Background())
	r.m.run(j, taskFrame(idA, `{"task":"x","answer":{"seen":{"type":"bool"}},"budget":{"tokens":9,"cost_micro":9,"minutes":1,"tool_calls":1,"sub_agents":0}}`))
	if got := short(r.result()); got != "cannotbudget-minutes-" {
		t.Fatal(got)
	}
}

func TestProgress(t *testing.T) {
	step := make(chan struct{})
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		call(q)
		<-step
		return finished(good)
	})
	r.m.Start(simple(idA))
	waitFor(t, "a progress frame", func() bool { return len(r.frames()) == 2 })
	time.Sleep(100 * time.Millisecond) // many polls, no counter changed
	if f := r.frames(); len(f) != 2 || !strings.Contains(f[1], `"type":"progress"`) || !strings.Contains(f[1], `"waiting":null,"model_calls":1`) {
		t.Fatal(f)
	}
	r.run.setCounts(harness.Counts{ToolCalls: 1})
	waitFor(t, "the next one", func() bool { return len(r.frames()) == 3 })
	r.run.setCounts(harness.Counts{ToolCalls: 0})
	close(step)
	if m := r.result(); m["tool_calls"] != 1.0 {
		t.Fatal("a counter went down", m)
	}
}

func TestATaskOutlivesItsConnection(t *testing.T) {
	step := make(chan struct{})
	r := newRig(t, func(_ context.Context, q harness.Request) harness.Result {
		call(q)
		<-step
		return finished(good)
	})
	r.m.Start(simple(idA))
	waitFor(t, "a progress frame", func() bool { return len(r.frames()) == 2 })
	before := r.frames()
	r.m.Disconnected()
	r.m.Connected(r.send)
	if f := r.frames(); len(f) != 4 || f[2] != before[0] || f[3] != before[1] {
		t.Fatal("a repeat is not the same bytes", f)
	}
	r.m.Start(simple(idA)) // the broker sends it again
	if f := r.frames(); len(f) != 6 || f[4] != before[0] || f[5] != before[1] {
		t.Fatal(f)
	}
	r.m.Disconnected()
	close(step)
	r.result()
	if len(r.frames()) != 6 {
		t.Fatal("sent with no connection")
	}
	r.m.Connected(r.send)
	r.m.Start(simple(idA))
	f := r.frames()
	if len(f) != 8 || f[6] != f[7] || !strings.Contains(f[6], `"state":"done"`) || r.run.started() != 1 {
		t.Fatal(f)
	}
	cross, _ := os.ReadFile(filepath.Join(r.dir.Path, "crossings.jsonl"))
	if strings.Count(string(cross), "\n") != 3 {
		t.Fatal("a repeat is written twice", string(cross))
	}
	// A restart keeps the result, and writes nothing twice.
	r.open()
	if g := r.frames(); g[len(g)-1] != f[7] || len(g) != 9 {
		t.Fatal(g)
	}
	if again, _ := os.ReadFile(filepath.Join(r.dir.Path, "crossings.jsonl")); !bytes.Equal(again, cross) {
		t.Fatal("written twice after a restart")
	}
}

func TestARestartLosesTheRun(t *testing.T) {
	r := newRig(t, func(ctx context.Context, q harness.Request) harness.Result {
		call(q)
		<-ctx.Done()
		return harness.Result{Status: harness.Cancelled}
	})
	r.m.Start(simple(idA))
	waitFor(t, "a progress frame", func() bool { return len(r.frames()) == 2 })
	file, _ := r.dir.Outbox()
	r.m.Disconnected()
	r.m.Abort()
	r.dir.WriteOutbox(file) // as a crash would leave it
	r.open()
	m := r.result()
	if short(m) != "failed---agent_failed" || m["model_calls"] != 1.0 || m["cost_micro"] != 10000.0 || m["currency"] != "NOK" {
		t.Fatal(m)
	}
	r.m.Start(simple(idA))
	if r.result(); r.run.started() != 1 {
		t.Fatal("started twice")
	}
	os.WriteFile(filepath.Join(r.dir.Path, "outbox.json"), []byte("{"), 0o600)
	if _, err := New(r.opts); err == nil {
		t.Fatal("a broken outbox is taken for none")
	}
}

func TestANewTaskEndsTheOld(t *testing.T) {
	first := true
	r := newRig(t, func(ctx context.Context, _ harness.Request) harness.Result {
		if first {
			first = false
			<-ctx.Done()
			return harness.Result{Status: harness.Cancelled}
		}
		return finished(good)
	})
	r.m.Start(simple(idA))
	waitFor(t, "a run", func() bool { return r.run.started() == 1 })
	r.m.Start(simple(idB))
	r.m.Start(simple(idB))
	if m := r.result(); m["task_id"] != idB || short(m) != "done----" {
		t.Fatal(m)
	}
	if r.run.started() != 2 {
		t.Fatal(r.run.started())
	}
}

func TestNothingIsSentThatCannotBeKept(t *testing.T) {
	r := newRig(t, func(context.Context, harness.Request) harness.Result { return finished(good) })
	os.Mkdir(filepath.Join(r.dir.Path, "crossings.jsonl"), 0o700) // the log cannot be written
	r.m.Start(simple(idA))
	r.result()
	if f := r.frames(); len(f) != 0 {
		t.Fatal("sent without a line in the crossing log", f)
	}
	os.Remove(filepath.Join(r.dir.Path, "crossings.jsonl"))
	os.Mkdir(filepath.Join(r.dir.Path, "x"), 0o700)
	os.Remove(filepath.Join(r.dir.Path, "outbox.json"))
	os.Mkdir(filepath.Join(r.dir.Path, "outbox.json"), 0o700) // nor the outbox
	r.m.Start(simple(idB))
	r.result()
	if len(r.frames()) != 0 || r.run.started() != 1 {
		t.Fatal("a task was accepted that a restart would forget")
	}
}

func TestAResultThatCouldNotBeLoggedIsTriedAgain(t *testing.T) {
	step := make(chan struct{})
	r := newRig(t, func(context.Context, harness.Request) harness.Result { <-step; return finished(good) })
	r.m.o.Timings.Retry = 10 * time.Millisecond
	log := filepath.Join(r.dir.Path, "crossings.jsonl")
	r.m.Start(simple(idA))
	waitFor(t, "a run", func() bool { return r.run.started() == 1 })
	os.Rename(log, log+".away")
	os.Mkdir(log, 0o700) // the log cannot be written when the task ends
	close(step)
	waitFor(t, "the end", func() bool { return !r.m.Busy() })
	time.Sleep(50 * time.Millisecond) // some tries
	if f := r.frames(); len(f) != 1 {
		t.Fatal("sent without a line in the crossing log", f)
	}
	os.Remove(log)
	waitFor(t, "the result, on the same connection", func() bool { return len(r.frames()) == 2 })
	time.Sleep(50 * time.Millisecond)
	if f := r.frames(); len(f) != 2 || !strings.Contains(f[1], `"state":"done"`) {
		t.Fatal(f)
	}
}

func TestATryAgainDoesNotSendTwice(t *testing.T) {
	step := make(chan struct{})
	r := newRig(t, func(context.Context, harness.Request) harness.Result { <-step; return finished(good) })
	r.m.o.Timings.Retry = 200 * time.Millisecond
	log := filepath.Join(r.dir.Path, "crossings.jsonl")
	r.m.Start(simple(idA))
	waitFor(t, "a run", func() bool { return r.run.started() == 1 })
	os.Rename(log, log+".away")
	os.Mkdir(log, 0o700)
	close(step)
	waitFor(t, "the end", func() bool { return !r.m.Busy() })
	os.Remove(log)
	r.m.mu.Lock()
	send := r.m.send
	r.m.mu.Unlock()
	r.m.Disconnected()
	r.m.Connected(send) // this sends the result, before the timer
	if f := r.frames(); len(f) != 2 {
		t.Fatal(f)
	}
	waitFor(t, "the timer", func() bool { r.m.mu.Lock(); defer r.m.mu.Unlock(); return r.m.retry == nil })
	if f := r.frames(); len(f) != 2 {
		t.Fatal("the timer sent the result again", f)
	}
}
