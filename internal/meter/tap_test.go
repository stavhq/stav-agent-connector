package meter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// watched is a rig with a feed.
func watched(t *testing.T, gateway http.HandlerFunc) (*rig, *feed.Reader) {
	t.Helper()
	r := newRig(t, 1e6, 1e9, gateway)
	f := feed.New()
	r.proxy.SetFeed(f)
	return r, f.Attach(0)
}

func nextStep(r *feed.Reader, wait time.Duration) (s feed.Step, ok bool) {
	ctx, stop := context.WithTimeout(context.Background(), wait)
	defer stop()
	b, err := r.Next(ctx)
	if err != nil {
		return s, false
	}
	json.Unmarshal(b, &s)
	return s, true
}

// steps returns what the feed has now, one line for each step, with streamed text put together.
func steps(t *testing.T, r *feed.Reader) string {
	t.Helper()
	var out []string
	open := ""
	for {
		s, ok := nextStep(r, 30*time.Millisecond)
		if !ok {
			break
		}
		if s.Task != taskID || s.Call == 0 {
			t.Errorf("%+v", s)
		}
		open += s.Text
		if s.More {
			continue
		}
		kind := s.Kind
		if s.Reasoning {
			kind = "reasoning"
		}
		if s.Error {
			kind += "!"
		}
		line := fmt.Sprintf("%d %s", s.Call, kind)
		for _, v := range []string{s.ID, s.Name} {
			if v != "" {
				line += " " + v
			}
		}
		if open != "" {
			line += ": " + open
		}
		if s.Kind == "usage" {
			count := func(n *int64) string {
				if n == nil {
					return "-"
				}
				return fmt.Sprint(*n)
			}
			line += " " + count(s.InputTokens) + " " + count(s.OutputTokens) + " " + s.Cost + " " + s.Currency
		}
		out = append(out, strings.TrimSpace(line))
		open = ""
	}
	return strings.Join(out, "\n")
}

func same(t *testing.T, got string, want ...string) {
	t.Helper()
	if w := strings.Join(want, "\n"); got != w {
		t.Errorf("got\n%s\nwant\n%s", got, w)
	}
}

func TestTheFeedHasEveryCall(t *testing.T) {
	const usage = `"usage":{"prompt_tokens":7,"completion_tokens":3,"input_tokens":7,"output_tokens":3,"cost":1.50e-05,"cost_currency":"EUR"}`
	for name, c := range map[string]struct {
		path, body string
		gateway    http.HandlerFunc
		want       []string
	}{
		"chat": {surfaceChat, `{"model":"m","messages":[{"role":"system","content":"be good"},
			{"role":"user","content":[{"type":"text","text":"look"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AA"}},{"type":"file","file":{"file_data":"AA"}}]},
			{"role":"assistant","content":"old","tool_calls":[{"id":"c0","type":"function","function":{"name":"ls","arguments":"{}"}}]},
			{"role":"tool","tool_call_id":"c0","content":"a.txt\nb.txt"}]}`,
			answer("", "", `{"choices":[{"index":0,"message":{"role":"assistant","reasoning":"hmm","reasoning_content":"hmm","content":"two\nlines",
				"tool_calls":[{"id":"c1","type":"function","function":{"name":"cat","arguments":"{\"f\": 1.0}"}},{"id":"c2","type":"function","function":{"name":"ps","arguments":""}}]}}],`+usage+`}`),
			[]string{"1 prompt: be good", "1 prompt: look", "1 prompt: [image]", "1 prompt: [file]", "1 tool_result c0: a.txt\nb.txt",
				"1 reasoning: hmm", "1 text: two\nlines", `1 tool_call c1 cat: {"f": 1.0}`, "1 tool_call c2 ps", "1 usage 7 3 0.000015 EUR"}},
		"chat stream": {surfaceChat, `{"stream":true,"model":"m","messages":[{"role":"user","content":"go"}]}`,
			stream(`{"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}`,
				`{"choices":[{"index":0,"delta":{"reasoning_content":"think"}}]}`, `{"choices":[{"index":0,"delta":{"reasoning_content":"ing"}}]}`,
				`{"choices":[{"index":0,"delta":{"content":"one\n"}}]}`, `{"choices":[{"index":0,"delta":{"content":"two 🙂"}}]}`,
				`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"cat","arguments":""}}]}}]}`,
				`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"f\":"}}]}}]}`,
				`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}`,
				`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"c2","function":{"name":"ps"}}]}}]}`,
				`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, `{"choices":[],`+usage+`}`, `[DONE]`),
			[]string{"1 prompt: go", "1 reasoning: thinking", "1 text: one\ntwo 🙂", `1 tool_call c1 cat: {"f":1}`, "1 tool_call c2 ps", "1 usage 7 3 0.000015 EUR"}},
		"messages": {surfaceMessages, `{"model":"m","system":[{"type":"text","text":"be good"}],"messages":[{"role":"user","content":"go"},
			{"role":"assistant","content":[{"type":"tool_use","id":"t0","name":"ls","input":{}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"t0","is_error":true,"content":[{"type":"text","text":"no"},{"type":"image","source":{"type":"base64","data":"AA"}}]},{"type":"text","text":"go on"}]}]}`,
			answer("", "", `{"type":"message","content":[{"type":"thinking","thinking":"hmm","signature":"s"},{"type":"redacted_thinking","data":"x"},{"type":"text","text":"hi"},
				{"type":"tool_use","id":"t1","name":"cat","input":{"z":1.0,"a":"<b>"}}],`+usage+`}`),
			[]string{"1 prompt: be good", "1 prompt: go", "1 tool_result! t0: no\n[image]", "1 prompt: go on",
				"1 reasoning: hmm", "1 text: hi", `1 tool_call t1 cat: {"z":1.0,"a":"<b>"}`, "1 usage 7 3 0.000015 EUR"}},
		"messages stream": {surfaceMessages, `{"stream":true,"messages":[{"role":"user","content":"go"}]}`,
			stream(`{"type":"message_start","message":{"content":[],"usage":{"input_tokens":7,"output_tokens":1}}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"s"}}`, `{"type":"content_block_stop","index":0}`,
				`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
				`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"h"}}`, `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"i"}}`,
				`{"type":"content_block_stop","index":1}`,
				`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t1","name":"cat","input":{}}}`,
				`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":""}}`,
				`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"f\":1}"}}`, `{"type":"content_block_stop","index":2}`,
				`{"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"t2","name":"ps","input":{}}}`, `{"type":"content_block_stop","index":3}`,
				`{"type":"message_delta",`+usage+`}`, `{"type":"message_stop"}`),
			[]string{"1 prompt: go", "1 reasoning: hmm", "1 text: hi", `1 tool_call t1 cat: {"f":1}`, "1 tool_call t2 ps: {}", "1 usage 7 3 0.000015 EUR"}},
		"responses": {surfaceResponses, `{"instructions":"be good","input":[{"role":"user","content":[{"type":"input_text","text":"go"},{"type":"input_image","image_url":"data:image/png;base64,AA"}]},
			{"type":"function_call","call_id":"f0","name":"ls","arguments":"{}"},{"type":"function_call_output","call_id":"f0","output":"a.txt"},
			{"type":"shell_call_output","call_id":"f1","output":[{"stdout":"x","stderr":""}]}]}`,
			answer("", "", `{"object":"response","error":null,"output":[{"type":"reasoning","summary":[{"type":"summary_text","text":"hmm"}]},
				{"type":"message","content":[{"type":"output_text","text":"hi"}]},{"type":"function_call","call_id":"f2","name":"cat","arguments":"{\"f\":1}"},
				{"type":"local_shell_call","call_id":"f3","action":{"command":["ls"]}}],`+usage+`}`),
			[]string{"1 prompt: be good", "1 prompt: go", "1 prompt: [image]", "1 tool_result f0: a.txt", `1 tool_result f1: {"stdout":"x","stderr":""}`,
				"1 reasoning: hmm", "1 text: hi", `1 tool_call f2 cat: {"f":1}`, `1 tool_call f3 local_shell: {"command":["ls"]}`, "1 usage 7 3 0.000015 EUR"}},
		"responses stream": {surfaceResponses, `{"stream":true,"input":"go"}`,
			stream(`{"type":"response.created","response":{"output":[]}}`,
				`{"type":"response.reasoning_summary_text.delta","output_index":0,"summary_index":0,"delta":"hmm"}`,
				`{"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","summary":[{"type":"summary_text","text":"hmm"}]}}`,
				`{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"h"}`, `{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"i"}`,
				`{"type":"response.output_text.done","output_index":1,"content_index":0,"text":"hi"}`,
				`{"type":"response.output_item.done","output_index":1,"item":{"type":"message","content":[{"type":"output_text","text":"hi"}]}}`,
				`{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","call_id":"f1","name":"cat","arguments":""}}`,
				`{"type":"response.function_call_arguments.delta","output_index":2,"delta":"{\"f\":"}`, `{"type":"response.function_call_arguments.delta","output_index":2,"delta":"1}"}`,
				`{"type":"response.output_item.done","output_index":2,"item":{"type":"function_call","call_id":"f1","name":"cat","arguments":"{\"f\":1}"}}`,
				`{"type":"response.output_item.done","output_index":3,"item":{"type":"function_call","call_id":"f2","name":"ps","arguments":"{}"}}`,
				`{"type":"response.completed","response":{"error":null,"output":[{"type":"message","content":[{"type":"output_text","text":"hi"}]}],`+usage+`}}`),
			[]string{"1 prompt: go", "1 reasoning: hmm", "1 text: hi", `1 tool_call f1 cat: {"f":1}`, "1 tool_call f2 ps: {}", "1 usage 7 3 0.000015 EUR"}},
		"a responses stream with one event": {surfaceResponses, `{"stream":true,"input":"go"}`,
			stream(`{"type":"response.completed","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"hi"}]}],` + usage + `}}`),
			[]string{"1 prompt: go", "1 text: hi", "1 usage 7 3 0.000015 EUR"}},
		"an error in a stream": {surfaceChat, `{"stream":true,"messages":[]}`,
			stream(`{"choices":[{"index":0,"delta":{"content":"half"}}]}`, `{"error":{"code":"upstream_error","message":"words"}}`),
			[]string{"1 text: half", "1 refused: upstream_error", "1 usage - -"}},
		"no usage": {surfaceChat, `{"messages":[]}`, answer("0.5", "", `{"choices":[],"usage":{"prompt_tokens":0}}`), []string{"1 usage 0 -"}},
		"not JSON": {surfaceChat, `{"messages":[]}`, answer("0.5", "SEK", `{"choices":`), []string{"1 usage - - 0.5 SEK"}},
		"odd shapes": {surfaceChat, `{"messages":[{"role":"user","content":"a"}]}`,
			answer("", "", `{"choices":[3,{"index":{},"message":[]},{"message":{"content":{},"tool_calls":[null,{"function":7}]}}]}`),
			[]string{"1 prompt: a", "1 usage - -"}},
	} {
		t.Run(name, func(t *testing.T) {
			r, seen := watched(t, c.gateway)
			r.post(c.path, r.key, c.body)
			r.end()
			got := steps(t, seen)
			same(t, got, c.want...)
			if strings.Contains(got, r.task.salt) {
				t.Error("the salt is in the feed")
			}
			for _, secret := range []string{"think", "cat", "go", "hmm"} {
				if strings.Contains(strings.ReplaceAll(r.log.String(), "gateway", ""), secret) {
					t.Errorf("the log has %q: %s", secret, r.log)
				}
			}
		})
	}
}

func TestTheSaltIsNotInTheFeed(t *testing.T) {
	var r *rig
	r, seen := watched(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"output":[{"type":"message","content":[{"type":"output_text","text":"it is %s"}]}]}`, r.task.salt)
	})
	r.post(surfaceResponses, r.key, `{"instructions":"be good","input":"go"}`)
	same(t, steps(t, seen), "1 prompt: be good", "1 prompt: go", "1 text: it is "+strings.Repeat("0", 32), "1 usage - -")
}

// A model that repeats its instructions sends the salt in pieces the hider cannot put together.
func TestTheSaltInPiecesIsNotInTheFeed(t *testing.T) {
	var r *rig
	r, seen := watched(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		text := "Session " + r.task.salt + ".\nand " + r.task.salt[:7]
		for len(text) > 0 {
			n := min(4, len(text))
			fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", text[:n])
			w.(http.Flusher).Flush()
			if text = text[n:]; len(text)%16 == 0 {
				time.Sleep(groupWait + 50*time.Millisecond) // the timer tells what it has, in the middle too
			}
		}
	})
	r.post(surfaceChat, r.key, `{"stream":true,"messages":[]}`)
	same(t, steps(t, seen), "1 text: Session "+strings.Repeat("0", 32)+".\nand "+r.task.salt[:7], "1 usage - -")
}

func TestOnlyWhatIsNewInACall(t *testing.T) {
	r, seen := watched(t, answer("0", "EUR", `{"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	ask := func(messages ...string) string {
		t.Helper()
		if code, b := r.post(surfaceChat, r.key, `{"messages":[`+strings.Join(messages, ",")+`]}`); code != 200 {
			t.Fatal(code, b)
		}
		lines := strings.Split(steps(t, seen), "\n")
		return strings.Join(lines[:len(lines)-1], "\n")
	}
	const (
		sys  = `{"role":"system","content":"s"}`
		on   = `{"role":"user","content":"go on"}`
		did  = `{"role":"assistant","content":"did"}`
		res  = `{"role":"tool","tool_call_id":"1","content":"ok"}`
		res2 = `{"role":"tool","tool_call_id":"2","content":"ok"}`
	)
	same(t, ask(sys, on), "1 prompt: s", "1 prompt: go on")
	same(t, ask(sys, on, did, res), "2 tool_result 1: ok")
	same(t, ask(sys, on, did, res, did, res2, on), "3 tool_result 2: ok", "3 prompt: go on")
	same(t, ask(sys, on, did, res, did, res2, on)) // sent again
	// A sub-agent with its own history, then the first one again, with a shorter history.
	same(t, ask(sys, `{"role":"user","content":"sub"}`), "5 prompt: sub")
	same(t, ask(sys, `{"role":"user","content":[{"type":"text","text":"a summary"}]}`, on, did, res2), "6 prompt: a summary")
	// The repair run has the same task.
	r.end()
	r.key, r.end = r.proxy.Open(t.Context(), r.task, nil)
	defer r.end()
	same(t, ask(sys, `{"role":"user","content":"repair"}`), "7 prompt: repair")
}

func TestAPreviousResponse(t *testing.T) {
	r, seen := watched(t, answer("0", "EUR", `{"usage":{"input_tokens":1,"output_tokens":1}}`))
	for i, c := range []struct{ after, want string }{
		{`null`, "1 prompt: be good\n1 prompt: go\n1 usage 1 1 0 EUR"},
		{`"r1"`, "2 prompt: go\n2 usage 1 1 0 EUR"},
		{`"r1"`, "3 usage 1 1 0 EUR"}, // sent again
		{`"r2"`, "4 prompt: go\n4 usage 1 1 0 EUR"},
	} {
		r.post(surfaceResponses, r.key, `{"instructions":"be good","input":"go","previous_response_id":`+c.after+`}`)
		if got := steps(t, seen); got != c.want {
			t.Errorf("%d: %s", i, got)
		}
	}
}

func TestTheMemoryOfWhatWasSaidIsBounded(t *testing.T) {
	s := newSaid()
	system := item{kind: "prompt", text: "system"}
	for i := range 3 * maxSaid {
		got := s.fresh([]item{system, {kind: "prompt", text: fmt.Sprint(i)}}, "")
		if want := 1; i > 0 && len(got) != want {
			t.Fatal(i, got)
		}
	}
	if len(s.now) > maxSaid || len(s.before) > maxSaid {
		t.Error(len(s.now), len(s.before))
	}
}

func TestRefusedCallsAreInTheFeed(t *testing.T) {
	code, body := 429, `{"error":{"code":"rate_limit_exceeded","message":"words of the gateway"}}`
	r, seen := watched(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); io.WriteString(w, body) })
	for i, c := range []struct {
		code       int
		body, want string
	}{
		{429, body, "rate_limit_exceeded"},
		{400, `{"type":"error","error":{"type":"invalid_request_error","message":"m"}}`, "invalid_request_error"},
		{403, `{"detail":{"code":"agent_task_required"}}`, "agent_task_required"},
		{502, `<html>`, "http_502"},
		{400, `{"error":{"code":"words that are no code"}}`, "http_400"},
		{302, ``, "http_302"},
	} {
		code, body = c.code, c.body
		r.post(surfaceChat, r.key, `{"messages":[]}`)
		same(t, steps(t, seen), fmt.Sprintf("%d refused: %s", i+1, c.want))
	}
	r.post(surfaceMessages, r.key, `{"messages":[{"role":"user","content":"x"}],"mcp_servers":[]}`)
	r.post(surfaceChat, r.key, `{`)
	r.post(surfaceChat, r.key, `{"messages":[{"role":"user","content":"x"}],"user":7}`) // refused when the salt goes in
	r.proxy.gateway = "http://127.0.0.1:1"
	r.post(surfaceChat, r.key, `{"messages":[{"role":"user","content":"x"}]}`)
	r.post(surfaceChat, "wrong", chat)
	r.post("/v1/models", r.key, chat)
	same(t, steps(t, seen), "7 refused: provider_tool_refused", "8 refused: bad_request", "9 refused: bad_request",
		"10 prompt: x", "10 refused: gateway_unreachable")
	r.task.in = 1e9
	r.post(surfaceChat, r.key, chat)
	same(t, steps(t, seen), "11 refused: task_budget_spent")
}

// Text comes while the model writes, also when the stream stands still in the middle of a line.
func TestStreamedTextComesAsItIsWritten(t *testing.T) {
	more := make(chan string)
	r, seen := watched(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for s := range more {
			fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", s)
			w.(http.Flusher).Flush()
		}
	})
	over := make(chan struct{})
	go func() { r.post(surfaceChat, r.key, `{"stream":true,"messages":[]}`); close(over) }()
	want := func(text string, part bool) {
		t.Helper()
		if s, ok := nextStep(seen, 5*time.Second); !ok || s.Text != text || s.More != part {
			t.Errorf("got %+v, want %q", s, text)
		}
	}
	more <- "ab"
	more <- "cd"
	want("abc", true) // by the timer
	more <- "e\nf"
	want("de\n", true)
	for range 200 {
		more <- "123456"
	}
	s, _ := nextStep(seen, 5*time.Second)
	if len(s.Text) < groupBytes/2 || len(s.Text) > 2*groupBytes || !s.More {
		t.Errorf("%d bytes", len(s.Text))
	}
	more <- "\nz"
	for s.Text[len(s.Text)-1] != '\n' {
		s, _ = nextStep(seen, 5*time.Second)
	}
	close(more)
	<-over
	want("z", false)
}

// The harness and the gateway get the same bytes with the feed as without.
func TestTheFeedChangesNothing(t *testing.T) {
	long := strings.Repeat(`{"choices":[{"index":0,"delta":{"content":"x\n"}}]}`+"\x00", 300)
	for _, c := range []struct {
		path, body string
		gateway    http.HandlerFunc
	}{
		{surfaceChat, `{ "stream":true,"messages":[{"role":"user","content":[{"text":"a","type":"text"}]},{"role":"tool","content":null}],"tools":[{"type":"function","function":{"name":"f"}}]}`,
			stream(strings.Split(long, "\x00")...)},
		{surfaceMessages, `{"system":"s","messages":[{"role":"user","content":[{"type":"tool_result","content":"x","tool_use_id":"1"}]}],"max_tokens":1.0}`,
			answer("0.1", "EUR", `{"content":[{"type":"text","text":"æ"}], "n":1.0 }`)},
		{surfaceResponses, `{"input":[{"role":"user","content":"x"}],"instructions":"i","previous_response_id":"p"}`, answer("", "", "\xff\x00 not json")},
		{surfaceResponses, `{"input":"x"}`, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(418); io.WriteString(w, "tea") }},
	} {
		var sent, got [2]string
		var task *Task
		for i := range 2 {
			r := newRig(t, 1e6, 1e9, c.gateway)
			if i == 0 {
				task = r.task
			} else {
				r.proxy.SetFeed(feed.New())
				r.task.salt = task.salt
			}
			code, b := r.post(c.path, r.key, c.body)
			sent[i], got[i] = r.body, fmt.Sprint(code, b)
		}
		if sent[0] != sent[1] || sent[0] == "" {
			t.Errorf("the gateway got\n%s\nand with the feed\n%s", sent[0], sent[1])
		}
		if got[0] != got[1] {
			t.Errorf("the harness got\n%s\nand with the feed\n%s", got[0], got[1])
		}
	}
}

func TestAFaultInTheTapBreaksNoCall(t *testing.T) {
	r, seen := watched(t, answer("0.1", "EUR", `{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	good := r.task.said
	r.task.said = &said{} // no maps: its first use panics
	for range 2 {
		if code, b := r.post(surfaceChat, r.key, chat); code != 200 || !strings.Contains(b, "hi") {
			t.Fatal(code, b)
		}
	}
	if c := r.task.Counters(); c.ModelCalls != 2 || c.CostMicro != 200000 {
		t.Errorf("%+v", c)
	}
	if n := strings.Count(r.log.String(), "watch_feed_fault"); n != 1 {
		t.Errorf("%d log lines", n)
	}
	same(t, steps(t, seen))
	good.calls = 2
	r.task.said = good
	r.post(surfaceChat, r.key, chat)
	same(t, steps(t, seen), "3 prompt: a <b> & c", "3 text: hi", "3 usage 10 5 0.1 EUR")
}

func TestParallelCalls(t *testing.T) {
	r, seen := watched(t, stream(`{"choices":[{"index":0,"delta":{"content":"a\nb"}}]}`, `{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"cost":0.1}}`))
	var all sync.WaitGroup
	for i := range 12 {
		all.Go(func() {
			r.post(surfaceChat, r.key, fmt.Sprintf(`{"stream":true,"messages":[{"role":"system","content":"s"},{"role":"user","content":"%d"}]}`, i))
		})
	}
	all.Wait()
	calls, texts, prompts := map[int64]string{}, 0, 0
	for {
		s, ok := nextStep(seen, 30*time.Millisecond)
		if !ok {
			break
		}
		switch s.Kind {
		case "text":
			calls[s.Call] += s.Text
			texts++
		case "prompt":
			prompts++
		}
	}
	for _, s := range calls {
		if s != "a\nb" {
			t.Errorf("%q", s)
		}
	}
	if len(calls) != 12 || prompts != 13 {
		t.Error(len(calls), texts, prompts)
	}
}

func TestATooLongAnswerIsLeftOut(t *testing.T) {
	var got []string
	r := reader{sse: true}
	event := func(o *strictjson.Object) { got = append(got, anyText(o)) }
	part := []byte(strings.Repeat("x", 1<<20))
	r.feed([]byte("data: {\"a\":1}\n\ndata: \""), event)
	for range 10 {
		r.feed(part, event)
	}
	r.feed([]byte("\"\n\nevent: e\ndata: {\"a\":\r\ndata: 2}\r\n\r\n"), event)
	r.end(event)
	if !slices.Equal(got, []string{`{"a":1}`, `{"a":2}`}) || cap(r.line)+cap(r.buf) > 4*maxTapped {
		t.Error(got, cap(r.line))
	}
	whole := reader{}
	for range 10 {
		whole.feed(part, event)
	}
	if len(whole.buf) != 0 {
		t.Error("a whole answer that is too long is kept")
	}
}
