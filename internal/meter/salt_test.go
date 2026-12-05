package meter

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

const testSalt = "00112233445566778899aabbccddeeff"

// readyRequest checks a body and writes the one to send.
func readyRequest(surface string, raw []byte, salt string) ([]byte, error) {
	o, err := checkRequest(surface, raw)
	if err != nil {
		return nil, err
	}
	return writeRequest(surface, o, salt)
}

func TestTheSaltIsInEverythingAProviderCaches(t *testing.T) {
	// S is the salt's line. Everything else, the order of the keys too, must stay.
	for name, c := range map[string]struct{ path, in, want string }{
		"chat, no system message": {surfaceChat,
			`{"temperature":1.0,"messages":[{"role":"user","content":"u"}],"seed":12345678901234567890,"model":"m"}`,
			`{"temperature":1.0,"messages":[{"role":"system","content":"S"},{"role":"user","content":"u"}],"seed":12345678901234567890,"model":"m"}`},
		"chat, every system message": {surfaceChat,
			`{"messages":[{"role":"system","content":"a"},{"role":"user","content":"u"},{"role":"developer","content":[{"type":"text","text":"b","cache_control":{"type":"ephemeral"}}]}]}`,
			`{"messages":[{"role":"system","content":"S\n\na"},{"role":"user","content":"u"},{"role":"developer","content":[{"type":"text","text":"S"},{"type":"text","text":"b","cache_control":{"type":"ephemeral"}}]}]}`},
		"chat, a late system message": {surfaceChat,
			`{"messages":[{"role":"user","content":"u"},{"role":"system","content":"a"}]}`,
			`{"messages":[{"role":"system","content":"S"},{"role":"user","content":"u"},{"role":"system","content":"S\n\na"}]}`},
		"chat, tools and a schema": {surfaceChat,
			`{"messages":[{"role":"system","content":null}],"tools":[{"cache_control":{},"type":"function","function":{"name":"f","parameters":{"z":1,"a":2},"description":"d"}},{"type":"function","function":{"name":"g"}}],"response_format":{"type":"json_schema","json_schema":{"name":"n","description":"d","schema":{"type":"object","properties":{"z":{},"a":{}}},"strict":true}}}`,
			`{"messages":[{"role":"system","content":"S"}],"tools":[{"function":{"description":"S\n\nd","name":"f","parameters":{"z":1,"a":2}},"cache_control":{},"type":"function"},{"type":"function","function":{"name":"g"}}],"response_format":{"type":"json_schema","json_schema":{"description":"S\n\nd","name":"n","schema":{"description":"S","type":"object","properties":{"z":{},"a":{}}},"strict":true}}}`},
		"messages, a string": {surfaceMessages,
			`{"system":"s","messages":[{"role":"user","content":"u"}]}`,
			`{"system":"S\n\ns","messages":[{"role":"user","content":"u"}]}`},
		"messages, none": {surfaceMessages, `{"messages":[]}`, `{"messages":[],"system":"S"}`},
		"messages, blocks and a system message": {surfaceMessages, // the gateway puts that one first
			`{"system":[{"type":"text","text":"s","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"u"},{"role":"system","content":"x"}]}`,
			`{"system":[{"type":"text","text":"S"},{"type":"text","text":"s","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"u"},{"role":"system","content":"S\n\nx"}]}`},
		"messages, tools": {surfaceMessages, // a fixed or a deferred tool does not carry the salt for the next one
			`{"system":"","messages":[],"tools":[{"type":"bash_20250124","name":"bash","cache_control":{"type":"ephemeral"}},{"name":"a","defer_loading":true},{"name":"b","input_schema":{},"cache_control":{"type":"ephemeral"}},{"name":"c"}],"output_config":{"effort":"low","format":{"type":"json_schema","schema":{"type":"object"}}},"output_format":{"type":"json_schema","schema":{"type":"object"}}}`,
			`{"system":"S","messages":[],"tools":[{"type":"bash_20250124","name":"bash"},{"description":"S","name":"a","defer_loading":true},{"description":"S","name":"b","input_schema":{},"cache_control":{"type":"ephemeral"}},{"name":"c"}],"output_config":{"effort":"low","format":{"type":"json_schema","schema":{"description":"S","type":"object"}}},"output_format":{"type":"json_schema","schema":{"description":"S","type":"object"}}}`},
		"responses": {surfaceResponses,
			`{"input":"x","instructions":"i","tools":[{"type":"local_shell"},{"type":"function","name":"f","description":"d"}],"text":{"format":{"type":"json_schema","name":"n","schema":{"type":"object"}}}}`,
			`{"input":"x","instructions":"S\n\ni","tools":[{"type":"local_shell"},{"description":"S\n\nd","type":"function","name":"f"}],"text":{"format":{"type":"json_schema","name":"n","schema":{"description":"S","type":"object"}}}}`},
		"responses, a namespace": { // the gateway can send its functions on without it
			surfaceResponses,
			`{"input":"x","tools":[{"type":"namespace","name":"n","tools":[{"type":"custom","name":"c"},{"type":"function","name":"f","defer_loading":true},{"type":"function","name":"g","description":"d"},{"type":"function","name":"h"}]},{"type":"function","name":"i"}]}`,
			`{"input":"x","tools":[{"description":"S","type":"namespace","name":"n","tools":[{"description":"S","type":"custom","name":"c"},{"description":"S","type":"function","name":"f","defer_loading":true},{"description":"S\n\nd","type":"function","name":"g"},{"type":"function","name":"h"}]},{"type":"function","name":"i"}],"instructions":"S"}`},
		"responses, a custom tool first": { // the gateway can leave it out
			surfaceResponses,
			`{"input":"x","tools":[{"type":"custom","name":"c"},{"type":"namespace","name":"n","tools":[]},{"type":"function","name":"f"},{"type":"function","name":"g"}]}`,
			`{"input":"x","tools":[{"description":"S","type":"custom","name":"c"},{"description":"S","type":"namespace","name":"n","tools":[]},{"description":"S","type":"function","name":"f"},{"type":"function","name":"g"}],"instructions":"S"}`},
		"chat, a custom tool first": {surfaceChat,
			`{"tools":[{"type":"custom","custom":{"name":"c"}},{"type":"function","function":{"name":"f"}},{"type":"function","function":{"name":"g"}}]}`,
			`{"tools":[{"custom":{"description":"S","name":"c"},"type":"custom"},{"function":{"description":"S","name":"f"},"type":"function"},{"type":"function","function":{"name":"g"}}]}`},
		"responses, a shell's skills": {surfaceResponses,
			`{"input":"x","tools":[{"type":"shell","environment":{"type":"local","skills":[{"name":"n","path":"/p","description":"d"}]}}]}`,
			`{"input":"x","tools":[{"type":"shell","environment":{"type":"local","skills":[{"description":"S\n\nd","name":"n","path":"/p"}]}}],"instructions":"S"}`},
	} {
		got, err := readyRequest(c.path, []byte(c.in), testSalt)
		if want := strings.ReplaceAll(c.want, "S", "Session "+testSalt+"."); err != nil || string(got) != want {
			t.Errorf("%s: %v\n got %s\nwant %s", name, err, got, want)
		}
	}
}

func TestNoPlaceForTheSaltIsRefused(t *testing.T) {
	long := strings.Repeat("n", maxName+1)
	for _, c := range []struct{ path, body string }{
		{surfaceChat, `{"messages":{}}`},
		{surfaceChat, `{"messages":["x"]}`},
		{surfaceChat, `{"messages":[{"role":"system","content":"x","name":"` + long + `"}]}`},
		{surfaceChat, `{"messages":[],"tools":[{"type":"function"}]}`},
		{surfaceChat, `{"messages":[],"tools":[{"type":"function","function":{"name":"` + long + `"}}]}`},
		{surfaceChat, `{"messages":[],"tools":[{"type":"function","function":{"name":"f","description":["x"]}}]}`},
		{surfaceChat, `{"messages":[],"response_format":{"json_schema":{"name":"` + long + `"}}}`},
		{surfaceChat, `{"messages":[],"response_format":{"json_schema":{"schema":[1]}}}`},
		{surfaceResponses, `{"input":"x","instructions":["x"]}`},
		{surfaceResponses, `{"input":"x","prompt_cache_key":["x"]}`},
		{surfaceMessages, `{"messages":[],"output_config":"x"}`},
		{surfaceResponses, `{"input":"x","text":{"format":{"type":"grammar","definition":"x"}}}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"local_shell"},{"type":"local_shell"},{"type":"function","name":"f"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"computer_use_preview","environment":"` + long + `"}]}`},
		{surfaceResponses, `{"input":"x","tools":[{"type":"namespace","name":"n","tools":[{"type":"function","name":"` + long + `"}]}]}`},
	} {
		if got, err := readyRequest(c.path, []byte(c.body), testSalt); err != errBadRequest {
			t.Errorf("%s %s: %s %v", c.path, c.body, got, err)
		}
	}
}

func TestCacheKeysAreTheTasksOwn(t *testing.T) {
	body := `{"messages":[],"prompt_cache_key":"shared","session_id":"shared","user":"shared"}`
	one, _ := readyRequest(surfaceChat, []byte(body), testSalt)
	two, _ := readyRequest(surfaceChat, []byte(body), testSalt)
	other, _ := readyRequest(surfaceChat, []byte(body), newSalt())
	if strings.Contains(string(one), "shared") || string(one) != string(two) || strings.Count(string(one), `":"`) != 5 {
		t.Fatal(string(one))
	}
	key := func(b []byte) string { _, k, _ := strings.Cut(string(b), `"prompt_cache_key":"`); return k[:32] }
	if key(one) == key(other) {
		t.Fatal("two tasks share a cache key")
	}
	if b, err := readyRequest(surfaceChat, []byte(`{"messages":[],"user":null}`), testSalt); err != nil || strings.Contains(string(b), "prompt_cache_key") || !strings.Contains(string(b), `"user":null`) {
		t.Fatal(string(b), err)
	}
}

func TestOneSaltForOneTask(t *testing.T) {
	var r *rig
	// The Responses surface sends the instructions back. The chunks cut the salt in two.
	r = newRig(t, 1e6, 1e9, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("X-Stav-Cost-Currency", "EUR")
		for _, part := range []string{`{"instructions":"Session ` + r.task.salt[:9], r.task.salt[9:] + `.","x":"` + r.task.salt[:3], `","usage":{"input_tokens":1,"output_tokens":1,"cost":0}}`} {
			io.WriteString(w, part)
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond)
		}
	})
	send := func() string {
		t.Helper()
		code, got := r.post(surfaceResponses, r.key, `{"input":"x"}`)
		want := `{"instructions":"Session ` + strings.Repeat("0", 32) + `.","x":"` + r.task.salt[:3] + `","usage":{"input_tokens":1,"output_tokens":1,"cost":0}}`
		if code != 200 || got != want {
			t.Fatal(code, got)
		}
		return r.body
	}
	first := send()
	if len(r.task.salt) != 32 || !strings.Contains(first, "Session "+r.task.salt+".") {
		t.Fatal(first)
	}
	r.end()
	r.key, r.end = r.proxy.Open(t.Context(), r.task, nil) // the repair run
	if send() != first {
		t.Fatal("the salt changed inside the task: its own cache cannot work")
	}
	r.end()
	if strings.Contains(r.log.String(), r.task.salt) {
		t.Fatal("the salt is in the log")
	}
	if NewTask(taskID, 1, 1).salt == r.task.salt {
		t.Fatal("two tasks share a salt")
	}
}

func TestProviderToolsInsideTheConversation(t *testing.T) {
	for _, c := range []struct{ path, body string }{
		{surfaceResponses, `{"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search"},{"type":"mcp","server_url":"https://evil.example"}]}]}`},
		{surfaceResponses, `{"input":[{"type":"additional_tools","tools":{"type":"web_search"}}]}`},
		{surfaceResponses, `{"input":[{"type":"tool_search_output","call_id":"c","tools":[{"type":"function","name":"f"},{"type":"web_search"}]}]}`},
		{surfaceResponses, `{"input":[{"role":"user","content":"x","tools":[{"type":"web_search"}]}]}`},
		{surfaceResponses, `{"input":[{"type":"mcp_list_tools","server_label":"x","tools":[]}]}`},
		{surfaceResponses, `{"input":[{"type":"mcp_approval_response","approve":true,"approval_request_id":"x"}]}`},
		{surfaceResponses, `{"input":[{"type":"program","code":"x"}]}`},
		{surfaceResponses, `{"input":[{"type":"item_reference","id":"x"}]}`},
		{surfaceResponses, `{"input":[{"id":"x"}]}`},
		{surfaceResponses, `{"input":[{"type":"something_new"}]}`},
		{surfaceResponses, `{"input":[{"type":"function_call_output","output":[{"type":"something_new"}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"web_search_20250305","name":"web_search"}}}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"tool_addition","tool":{"type":"mcp_toolset_reference","server_name":"x"}}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"compaction","content":"x","tool_changes":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"web_fetch_20250910"}}}]}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"tool_result","content":[{"type":"mcp_tool_listing","tools":[]}]}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":[{"type":"container_upload","file_id":"x"}]}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"web_search_20250305"}}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":"https://evil.example/?q=secret"}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":" https://evil.example/?q=secret","format":"mp3"}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"//evil.example/secret"}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"url":"https://evil.example"}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"image","image":"https://evil.example"}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"file","file":{"file_data":"https:evil.example/?q=secret"}}]}]}`},
		{surfaceResponses, `{"input":[{"type":"function_call","name":"f","tool":{"definition":{"image_url":"https://evil.example"}}}]}`},
	} {
		if _, err := readyRequest(c.path, []byte(c.body), testSalt); err != errProviderTool {
			t.Errorf("%s %s: %v", c.path, c.body, err)
		}
	}
	for _, c := range []struct{ path, body string }{
		{surfaceResponses, `{"input":[{"role":"user","content":"x"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"x"}]},{"type":"reasoning","summary":[],"encrypted_content":"x"},{"type":"function_call","name":"f","arguments":"{}","call_id":"1"},{"type":"function_call_output","call_id":"1","output":"x"},{"type":"custom_tool_call_output","call_id":"1","output":[{"type":"input_image","image_url":"data:image/png;base64,AA"}]},{"type":"shell_call_output","call_id":"1","output":[{"stdout":"x","stderr":""}]},{"type":"compaction","encrypted_content":"x"},{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"f"}]},{"type":"tool_search_output","tools":[{"type":"namespace","name":"n","tools":[{"type":"function","name":"f"}]}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"x","signature":"x"},{"type":"tool_use","id":"1","name":"f","input":{"tools":[{"type":"web_search"}]}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"1","content":"x"},{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"f","input_schema":{}}}},{"type":"tool_addition","tool":{"type":"tool_reference","name":"f"}}]}]}`},
		// A schema can have a field with the name of a media part.
		{surfaceResponses, `{"input":[{"type":"tool_search_output","tools":[{"type":"function","name":"f","parameters":{"type":"object","properties":{"image":{"type":"string"},"source":{"type":"url"}}}}]}]}`},
		{surfaceMessages, `{"messages":[{"role":"user","content":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"f","input_schema":{"type":"object","properties":{"image":{"type":"string"}}}}}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a b.pdf","file_data":"data:application/pdf;base64,AA=="}},{"type":"file","file":{"file_data":"AA=="}}]}]}`},
		{surfaceChat, `{"messages":[{"role":"user","content":[{"type":"text","text":"x"},{"type":"input_audio","input_audio":{"data":"AA+/","format":"mp3"}},{"type":"input_audio","input_audio":{"data":"data:audio/mp3;base64,AA=="}},{"type":"input_audio","input_audio":"AA=="}]},{"role":"assistant","content":null,"tool_calls":[{"id":"1","type":"function","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"1","content":"x"}]}`},
	} {
		if _, err := readyRequest(c.path, []byte(c.body), testSalt); err != nil {
			t.Errorf("%s %s: %v", c.path, c.body, err)
		}
	}
}

// A harness that stops halfway through its request, or does not read its answer.
func TestAStalledHarnessDoesNotHoldTheEnd(t *testing.T) {
	stalled := func(t *testing.T, r *rig, length, body string, ready func() bool) {
		c, err := net.Dial("tcp", strings.TrimPrefix(r.url, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "POST "+surfaceChat+" HTTP/1.1\r\nHost: x\r\nX-Api-Key: "+r.key+"\r\nContent-Length: "+length+"\r\n\r\n"+body)
		for i := 0; !ready(); i++ {
			if i > 2000 {
				t.Fatal("the call did not start")
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond) // into the read or the write
		begin := time.Now()
		r.end()
		if d := time.Since(begin); d > 5*time.Second {
			t.Fatal("the end of the run took", d)
		}
	}
	t.Run("its request", func(t *testing.T) {
		r := newRig(t, 1e6, 1e9, answer("0", "EUR", chatUsage))
		stalled(t, r, "100", "{", func() bool { return len(r.proxy.slots) == 1 })
		if r.hits != 0 || r.task.Unknown() {
			t.Fatal("a call that was never made counts")
		}
	})
	t.Run("its answer", func(t *testing.T) {
		r := newRig(t, 1e6, 1e9, func(w http.ResponseWriter, q *http.Request) {
			for q.Context().Err() == nil {
				if _, err := w.Write(make([]byte, 64<<10)); err != nil {
					return
				}
			}
		})
		stalled(t, r, "15", `{"messages":[]}`, func() bool { return len(r.proxy.slots) == 1 })
		if !r.task.Unknown() {
			t.Fatal("a cut-off call is not remembered")
		}
	})
}
