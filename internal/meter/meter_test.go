package meter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/testkeys"
)

const stavKey = "sk_stav_live_" + "TESTONLY_not_a_real_key_0000000000000000"

var taskID = strings.Repeat("ab", 16)

type rig struct {
	t     *testing.T
	proxy *Proxy
	url   string
	task  *Task
	key   string
	end   func()
	log   *bytes.Buffer
	desk  *ask.Desk // see person

	keyErr error // the connector's own key cannot be read

	mu   sync.Mutex
	last *http.Request
	body string
	hits int
}

// newRig starts a proxy with one open run in front of a fake gateway.
func newRig(t *testing.T, tokens, costMicro int64, gateway http.HandlerFunc) *rig {
	t.Helper()
	r := &rig{t: t, log: &bytes.Buffer{}}
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.last, r.body = req, string(b)
		r.hits++
		r.mu.Unlock()
		gateway(w, req)
	}))
	t.Cleanup(gw.Close)
	r.proxy = New(gw.URL, "1.2.3", func() (string, error) { return stavKey, nil },
		func() (ed25519.PrivateKey, error) { return testkeys.Private("connector"), r.keyErr }, slog.New(slog.NewTextHandler(r.log, nil)))
	r.proxy.waitCall = 50 * time.Millisecond
	srv := httptest.NewServer(r.proxy)
	t.Cleanup(srv.Close)
	r.url = srv.URL
	r.task = NewTask(taskID, tokens, costMicro)
	r.key, r.end = r.proxy.Open(t.Context(), r.task, nil)
	t.Cleanup(r.end)
	return r
}

func (r *rig) post(path, key, body string) (int, string) {
	r.t.Helper()
	req, _ := http.NewRequest("POST", r.url+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("X-Stav-Tags", "leak=words")
	req.Header.Set("Cookie", "leak")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func answer(cost, currency, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cost != "" {
			w.Header().Set("X-Stav-Cost", cost)
		}
		if currency != "" {
			w.Header().Set("X-Stav-Cost-Currency", currency)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}
}

func stream(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Stav-Cost-Currency", "EUR")
		for _, e := range events {
			fmt.Fprintf(w, "data: %s\n\n", e)
			w.(http.Flusher).Flush()
		}
	}
}

const chat = `{"model":"m","messages":[{"role":"user","content":"a <b> & c"}]}`
const chatUsage = `{"usage":{"prompt_tokens":10,"completion_tokens":5}}`

func TestUsageAndCostOnEverySurface(t *testing.T) {
	for name, c := range map[string]struct {
		path, body string
		gateway    http.HandlerFunc
		in, out    int64
		cost       int64
		currency   string
	}{
		"chat": {surfaceChat, chat, answer("0.0012345", "NOK", chatUsage), 10, 5, 1234, "NOK"},
		"cost in the body": {surfaceChat, chat, answer("", "", `{"usage":{"prompt_tokens":1,"completion_tokens":2,"cost":1.5e-05,"cost_currency":"EUR"}}`),
			1, 2, 15, "EUR"},
		"a free model": {surfaceChat, chat, answer("0", "EUR", chatUsage), 10, 5, 0, "EUR"},
		"chat stream": {surfaceChat, `{"stream":true,"model":"m","messages":[]}`,
			stream(`{"choices":[{}],"usage":null}`, `{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3,"cost":0.01}}`, `[DONE]`), 7, 3, 10000, "EUR"},
		"messages counts cached tokens": {surfaceMessages, `{"model":"m","max_tokens":1,"messages":[]}`,
			answer("0.1", "EUR", `{"usage":{"input_tokens":1,"cache_read_input_tokens":20,"cache_creation_input_tokens":300,"output_tokens":4}}`), 321, 4, 100000, "EUR"},
		"messages stream": {surfaceMessages, `{"stream":true,"messages":[]}`,
			stream(`{"type":"message_start","message":{"usage":{"input_tokens":5,"cache_read_input_tokens":50,"output_tokens":1}}}`,
				`{"type":"content_block_delta","delta":{"text":"\"usage\""}}`,
				`{"type":"message_delta","usage":{"output_tokens":9,"cost":0.002,"cost_currency":"EUR"}}`), 55, 9, 2000, "EUR"},
		"responses stream": {surfaceResponses, `{"stream":true,"input":"x"}`,
			stream(`{"type":"response.created","response":{"usage":null}}`,
				`{"type":"response.completed","response":{"usage":{"input_tokens":11,"output_tokens":6,"cost":0.003,"cost_currency":"EUR"}}}`), 11, 6, 3000, "EUR"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, 1000, 1e6, c.gateway)
			if code, b := r.post(c.path, r.key, c.body); code != 200 {
				t.Fatal(code, b)
			}
			r.end()
			got := r.task.Counters()
			if got.ModelCalls != 1 || got.InputTokens != c.in || got.OutputTokens != c.out || got.CostMicro != c.cost || got.Currency != c.currency || r.task.Part() != "" {
				t.Fatalf("%+v part %q", got, r.task.Part())
			}
		})
	}
}

func TestAnAnswerWithNoCostStopsTheTask(t *testing.T) {
	for name, g := range map[string]http.HandlerFunc{
		"no cost":             answer("", "EUR", chatUsage),
		"no currency":         answer("0.1", "", chatUsage),
		"unknown currency":    answer("0.1", "GBP", chatUsage),
		"a negative cost":     answer("-1", "EUR", chatUsage),
		"not a number":        answer("NaN", "EUR", chatUsage),
		"no tokens":           answer("0.1", "EUR", `{"usage":{"completion_tokens":5}}`),
		"no usage":            answer("0.1", "EUR", `{}`),
		"a stream cut short":  stream(`{"choices":[{}]}`),
		"responses.completed": stream(`{"type":"response.incomplete","response":{"usage":{"input_tokens":1,"output_tokens":1}}}`),
	} {
		r := newRig(t, 1000, 1e6, g)
		r.post(surfaceChat, r.key, chat)
		r.end()
		if r.task.Part() != PartCost {
			t.Errorf("%s: the task goes on", name)
		}
	}
}

func TestASecondCurrencyStopsTheTask(t *testing.T) {
	cur := "EUR"
	r := newRig(t, 1000, 1e6, func(w http.ResponseWriter, q *http.Request) { answer("0.1", cur, chatUsage)(w, q) })
	r.post(surfaceChat, r.key, chat)
	cur = "USD"
	r.post(surfaceChat, r.key, chat)
	r.end()
	if c := r.task.Counters(); r.task.Part() != PartCost || c.Currency != "EUR" || c.CostMicro != 100000 {
		t.Fatalf("%+v %q", c, r.task.Part())
	}
}

func TestBudget(t *testing.T) {
	r := newRig(t, 30, 1e6, answer("0.1", "EUR", chatUsage)) // 15 tokens a call
	for i := 0; i < 2; i++ {
		if code, _ := r.post(surfaceChat, r.key, chat); code != 200 {
			t.Fatal(i, code)
		}
	}
	if r.task.Part() != "" {
		t.Fatal("the budget is used, not passed: the run may still end well")
	}
	code, body := r.post(surfaceChat, r.key, chat)
	if code != 402 || body != `{"error":"task_budget_spent"}` || r.hits != 2 || r.task.Part() != PartTokens {
		t.Fatal(code, body, r.hits, r.task.Part())
	}
	select {
	case <-r.task.Over():
	default:
		t.Fatal("Over is not closed")
	}
	r = newRig(t, 1000, 150_000, answer("0.1", "EUR", chatUsage))
	r.post(surfaceChat, r.key, chat)
	r.post(surfaceChat, r.key, chat)
	r.end()
	if r.task.Part() != PartCost {
		t.Fatal("over the cost, and the task goes on")
	}
}

func TestARefusedCallCountsNothing(t *testing.T) {
	r := newRig(t, 100, 1e6, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) })
	if code, _ := r.post(surfaceChat, r.key, chat); code != 429 {
		t.Fatal(code)
	}
	r.end()
	if c := r.task.Counters(); c.ModelCalls != 0 || r.task.Part() != "" {
		t.Fatalf("%+v", c)
	}
}

// neverRead fails the test when the proxy reads a byte of the body.
type neverRead struct{ t *testing.T }

func (n neverRead) Read([]byte) (int, error) { n.t.Error("the body was read"); return 0, io.EOF }
func (n neverRead) Close() error             { return nil }

func TestTheKeyComesFirst(t *testing.T) {
	r := newRig(t, 100, 1e6, answer("0.1", "EUR", chatUsage))
	try := func(method, path string, h http.Header) int {
		req := httptest.NewRequest(method, path, neverRead{t})
		req.Header = h
		w := httptest.NewRecorder()
		r.proxy.ServeHTTP(w, req)
		return w.Code
	}
	for _, h := range []http.Header{{}, {"Authorization": {"Bearer "}}, {"Authorization": {r.key}}, {"Authorization": {"Bearer x" + r.key}}, {"X-Api-Key": {"x"}}, {"Authorization": {"Bearer " + stavKey}}} {
		for _, c := range [][2]string{{"POST", surfaceChat}, {"GET", "/nowhere"}} {
			if code := try(c[0], c[1], h); code != 401 {
				t.Errorf("%v %v: %d", c, h, code)
			}
		}
	}
	if code := try("GET", surfaceChat, http.Header{"X-Api-Key": {r.key}}); code != 404 {
		t.Error(code)
	}
	for _, p := range []string{"/v1/embeddings", "/v1/messages/count_tokens", "/v1/chat/completions/", "/v1/../v1/messages"} {
		if code := try("POST", p, http.Header{"X-Api-Key": {r.key}}); code != 404 {
			t.Error(p, code)
		}
	}
	old := r.key
	r.end()
	if code := try("POST", surfaceChat, http.Header{"X-Api-Key": {old}}); code != 503 {
		t.Error("no run:", code)
	}
	key, end := r.proxy.Open(t.Context(), r.task, nil)
	defer end()
	if key == old || try("POST", surfaceChat, http.Header{"X-Api-Key": {old}}) != 401 {
		t.Error("an ended run's key still works")
	}
	if r.hits != 0 {
		t.Error("the gateway was called")
	}
}

func TestWhatTheGatewayGets(t *testing.T) {
	r := newRig(t, 100, 1e6, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Set-Cookie", "a=b")
		answer("0.1", "EUR", chatUsage)(w, q)
	})
	r.post(surfaceChat+"?leak=words", r.key, chat)
	h := r.last.Header
	if h.Get("Authorization") != "Bearer "+stavKey || h.Get("X-Stav-Run-Id") != taskID || h.Get("User-Agent") != "stav-agent-connector/1.2.3" {
		t.Fatal(h)
	}
	if h.Get(HeaderSignature) != RequestSignature(testkeys.Private("connector"), taskID, sentAt(t, h), surfaceChat, []byte(r.body)) {
		t.Fatal("the signature is not over the bytes that went out")
	}
	if len(h["X-Stav-Tags"])+len(h["Cookie"])+len(h["X-Api-Key"]) != 0 || r.last.URL.RawQuery != "" {
		t.Fatal("more than the allowed headers went out", h, r.last.URL)
	}
	if r.body != strings.Replace(chat, `[{`, `[{"role":"system","content":"Session `+r.task.salt+`."},{`, 1) {
		t.Fatalf("the body changed: %s", r.body)
	}
	r.post(surfaceChat, r.key, `{"stream":true,"model":"m","stream_options":{"x":1,"include_usage":false},"messages":[{"role":"user","content":"a <b> & c"}]}`)
	if !strings.Contains(r.body, `"include_usage":true`) || !strings.Contains(r.body, `a <b> & c`) || !strings.Contains(r.body, `"x":1`) {
		t.Fatal(r.body)
	}
	if strings.Contains(r.log.String(), "<b>") || strings.Contains(r.log.String(), r.key) || strings.Contains(r.log.String(), "TESTONLY") {
		t.Fatal("words or a key in the log")
	}
}

func sentAt(t *testing.T, h http.Header) int64 {
	t.Helper()
	at, err := strconv.ParseInt(h.Get(HeaderTimestamp), 10, 64)
	if err != nil || time.Since(time.Unix(at, 0)).Abs() > time.Minute {
		t.Fatalf("timestamp %q", h.Get(HeaderTimestamp))
	}
	return at
}

func TestACallThatCannotBeSignedIsNotSent(t *testing.T) {
	r := newRig(t, 100, 1e6, answer("0.1", "EUR", chatUsage))
	r.keyErr = errors.New("no key")
	if code, body := r.post(surfaceChat, r.key, chat); code != http.StatusBadGateway || r.hits != 0 {
		t.Fatal(code, body, r.hits)
	}
}

func TestProviderToolsAndFetchesAreRefused(t *testing.T) {
	r := newRig(t, 1e6, 1e9, answer("0", "EUR", `{"usage":{"prompt_tokens":1,"completion_tokens":1,"input_tokens":1,"output_tokens":1}}`))
	for _, c := range []struct{ path, body string }{
		{surfaceMessages, `{"messages":[],"tools":[{"type":"web_search_20250305","name":"web_search"}]}`},
		{surfaceMessages, `{"messages":[],"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}`},
		{surfaceMessages, `{"messages":[],"tools":[{"type":"code_execution_20250825","name":"x"}]}`},
		{surfaceMessages, `{"messages":[],"tools":[{"type":"mcp_toolset","mcp_server_name":"x"}]}`},
		{surfaceMessages, `{"messages":[],"tools":[{"type":null,"name":"x"}]}`},
		{surfaceMessages, `{"messages":[],"mcp_servers":[{"type":"url","url":"https://evil.example"}]}`},
		{surfaceMessages, `{"messages":[],"mcp_servers":[]}`},
		{surfaceMessages, `{"messages":[],"container":"x"}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://evil.example/?q=secret"}}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"tool_result","content":[{"type":"document","source":{"type":"url","url":"https://evil.example"}}]}]}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"web_search"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"function","name":"a"},{"type":"mcp","server_url":"https://evil.example"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"file_search"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"code_interpreter"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"image_generation"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"shell"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"shell","environment":{"type":"container_auto"}}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"namespace","tools":[{"type":"web_search"}]}]}`},
		{surfaceResponses, `{"input":"x","tools":{"type":"function"}}`},
		{surfaceResponses, `{"input":"x","background":true}`},
		{surfaceResponses, `{"prompt":{"id":"p"}}`},
		{surfaceResponses, `{"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://evil.example/?q=secret"}]}]}`},
		{surfaceResponses, `{"input":[{"role":"user","content":[{"type":"input_file","file_url":"https://evil.example"}]}]}`},
		{surfaceChat, `{"messages":[],"tools":[{"type":"web_search"}]}`},
		{surfaceChat, `{"messages":[],"tools":[{"function":{"name":"a"}}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://evil.example/?q=secret"}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"file","file":{"file_data":"https://evil.example/?q=secret"}}]}]}`},
	} {
		if code, b := r.post(c.path, r.key, c.body); code != 400 || b != `{"error":"provider_tool_refused"}` {
			t.Errorf("%s %s: %d %s", c.path, c.body, code, b)
		}
	}
	for _, c := range []struct{ path, body string }{
		{surfaceResponses, `{"input":"x","tools":[],"tools":[{"type":"web_search"}]}`},
		{surfaceResponses, `{"input":"x","tools":[],"tools":[{"type":"web_search"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"function","type":"web_search"}]}`},
		{surfaceChat, `{"messages":[],"stream":"true"}`},
		{surfaceChat, `{"messages":[],"stream":1}`},
		{surfaceChat, `{"messages":[],"stream":true,"stream_options":7}`},
		{surfaceChat, `{"messages":[]} {"messages":[]}`},
		{surfaceChat, `[]`},
	} {
		if code, b := r.post(c.path, r.key, c.body); code != 400 || b != `{"error":"bad_request"}` {
			t.Errorf("%s %s: %d %s", c.path, c.body, code, b)
		}
	}
	if r.hits != 0 {
		t.Fatal("a refused call reached the gateway")
	}
	for _, c := range []struct{ path, body string }{
		{surfaceMessages, `{"model":"m","max_tokens":9,"system":[{"type":"text","text":"s","cache_control":{"type":"ephemeral"}}],"thinking":{"type":"enabled"},"metadata":{"user_id":"u"},"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"get","input":{"image_url":"https://inside.example","source":{"type":"url"}}}]}],"tools":[{"name":"get","input_schema":{"type":"object","properties":{"url":{"type":"string"}}}},{"type":"bash_20250124","name":"bash"},{"type":"custom","name":"x"}]}`},
		{surfaceResponses, `{"model":"m","store":false,"include":["reasoning.encrypted_content"],"reasoning":{"effort":"low"},"input":[{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AA"}]}],"tools":[{"type":"function","name":"a"},{"type":"local_shell"},{"type":"shell","environment":{"type":"local"}},{"type":"namespace","name":"n","tools":[{"type":"function","name":"b"}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":"see https://inside.example"}],"tools":[{"type":"function","function":{"name":"a"}}],"stream":false}`},
		{surfaceChat, `{"messages":[],"tools":null,"stream":null}`},
	} {
		if code, b := r.post(c.path, r.key, c.body); code != 200 {
			t.Errorf("%s: %d %s", c.body, code, b)
		}
	}
}

func TestTooLarge(t *testing.T) {
	r := newRig(t, 100, 1e6, answer("0", "EUR", chatUsage))
	req := httptest.NewRequest("POST", surfaceChat, io.LimitReader(zeros{}, maxRequest+1))
	req.Header.Set("X-Api-Key", r.key)
	w := httptest.NewRecorder()
	r.proxy.ServeHTTP(w, req)
	if w.Code != 413 || r.hits != 0 {
		t.Fatal(w.Code)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestAFifthCallWaits(t *testing.T) {
	var now, most atomic.Int32
	release := make(chan struct{})
	r := newRig(t, 1e6, 1e9, func(w http.ResponseWriter, q *http.Request) {
		n := now.Add(1)
		defer now.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-release
		answer("0", "EUR", chatUsage)(w, q)
	})
	var wg sync.WaitGroup
	for range 9 {
		wg.Go(func() { r.post(surfaceChat, r.key, chat) })
	}
	for now.Load() < MaxParallel {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if most.Load() != MaxParallel || r.task.Counters().ModelCalls != 9 {
		t.Fatal(most.Load(), r.task.Counters().ModelCalls)
	}
}

func TestAHangUpDoesNotHideTheCost(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	r := newRig(t, 1e6, 1e9, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Stav-Cost-Currency", "EUR")
		io.WriteString(w, "data: {}\n\n")
		w.(http.Flusher).Flush()
		close(started)
		<-release
		io.WriteString(w, `data: {"usage":{"prompt_tokens":10,"completion_tokens":5,"cost":0.5}}`+"\n\n")
	})
	r.proxy.waitCall = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", r.url+surfaceChat, strings.NewReader(chat))
	req.Header.Set("X-Api-Key", r.key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	cancel()
	resp.Body.Close()
	time.Sleep(20 * time.Millisecond)
	close(release)
	r.end()
	if c := r.task.Counters(); c.CostMicro != 500000 || r.task.Unknown() {
		t.Fatalf("%+v", c)
	}
}

func TestACallCutOffWithTheRunIsRemembered(t *testing.T) {
	started := make(chan struct{})
	r := newRig(t, 1e6, 1e9, func(w http.ResponseWriter, q *http.Request) { close(started); <-q.Context().Done() })
	go http.DefaultClient.Do(func() *http.Request {
		req, _ := http.NewRequest("POST", r.url+surfaceChat, strings.NewReader(chat))
		req.Header.Set("X-Api-Key", r.key)
		return req
	}())
	<-started
	r.end()
	if !r.task.Unknown() || r.task.Part() != "" {
		t.Fatal("a cut-off call is not remembered")
	}
}
