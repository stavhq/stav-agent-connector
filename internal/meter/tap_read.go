package meter

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// maxTapped is the longest answer, or the longest event of a streamed one, the feed gets.
const maxTapped = 8 << 20

// maxPlaces bounds what the tap remembers of one answer.
const maxPlaces = 4096

func obj(v any) *strictjson.Object {
	if o, ok := v.(*strictjson.Object); ok {
		return o
	}
	return &strictjson.Object{}
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// scalar returns a text or a number as text.
func scalar(v any) string {
	if n, ok := v.(json.Number); ok {
		return string(n)
	}
	return str(v)
}

// anyText returns a text as it is and anything else as JSON.
func anyText(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	}
	b, _ := strictjson.Write(v)
	return string(b)
}

func parse(raw []byte) (*strictjson.Object, bool) {
	tree, err := strictjson.Parse(raw)
	o, ok := tree.(*strictjson.Object)
	return o, ok && err == nil
}

// partText is what a person sees of one part of a message.
func partText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	p := obj(v)
	switch typ := str(p.Values["type"]); typ {
	case "text", "input_text", "output_text":
		return str(p.Values["text"])
	case "refusal":
		return str(p.Values["refusal"])
	case "search_result":
		return contentText(p.Values["content"])
	case "image", "image_url", "input_image", "computer_screenshot":
		return "[image]"
	case "file", "document", "document_url", "input_file":
		return "[file]"
	case "input_audio", "audio_url":
		return "[audio]"
	case "video_url":
		return "[video]"
	case "":
		return ""
	default:
		return "[" + typ + "]"
	}
}

// contentText is a message's content, or a tool's result, as one text.
func contentText(v any) string {
	parts, ok := v.([]any)
	if !ok {
		if o, is := v.(*strictjson.Object); is && o.Values["type"] == "computer_screenshot" {
			return partText(o)
		}
		return anyText(v)
	}
	var texts []string
	for _, p := range parts {
		s := partText(p)
		if s == "" && obj(p).Values["type"] == nil {
			s = anyText(p) // the output of a shell
		}
		if s != "" {
			texts = append(texts, s)
		}
	}
	return strings.Join(texts, "\n")
}

// requestItems returns what a request says that the model did not write: the feed had the model's
// own words when they came.
func requestItems(surface string, o *strictjson.Object) []item {
	var out []item
	add := func(it item) {
		if it.text != "" || it.kind == "tool_result" {
			out = append(out, it)
		}
	}
	prompt := func(content any, instructions bool) {
		parts, ok := content.([]any)
		if !ok {
			parts = []any{content}
		}
		for _, v := range parts {
			p := obj(v)
			if p.Values["type"] == "tool_result" {
				add(item{kind: "tool_result", id: str(p.Values["tool_use_id"]), text: contentText(p.Values["content"]),
					failed: p.Values["is_error"] == true})
				continue
			}
			add(item{kind: "prompt", text: partText(v), instructions: instructions})
		}
	}
	message := func(m *strictjson.Object) {
		switch str(m.Values["role"]) {
		case "assistant":
		case "tool", "function":
			add(item{kind: "tool_result", id: str(m.Values["tool_call_id"]), text: contentText(m.Values["content"])})
		default:
			prompt(m.Values["content"], false)
		}
	}
	if surface == surfaceResponses {
		prompt(o.Values["instructions"], true)
		if s, ok := o.Values["input"].(string); ok {
			prompt(s, false)
		}
		for _, v := range list(o.Values["input"]) {
			in := obj(v)
			switch typ := str(in.Values["type"]); {
			case typ == "" || typ == "message":
				message(in)
			case typ != "tool_search_output" && strings.HasSuffix(typ, "_output"):
				add(item{kind: "tool_result", id: str(in.Values["call_id"]), text: contentText(in.Values["output"]),
					failed: in.Values["status"] == "failed"})
			}
		}
		return out
	}
	if surface == surfaceMessages {
		prompt(o.Values["system"], false)
	}
	for _, v := range list(o.Values["messages"]) {
		message(obj(v))
	}
	return out
}

// reader cuts an answer into its events. A whole answer is one event.
type reader struct {
	sse  bool
	buf  []byte // the answer so far, or the event so far
	line []byte
	big  bool // too long: left out
}

func (r *reader) feed(b []byte, event func(*strictjson.Object)) {
	if !r.sse {
		r.buf = r.grow(r.buf, b)
		return
	}
	for {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			r.line = r.grow(r.line, b)
			return
		}
		r.line = r.grow(r.line, b[:i])
		r.endLine(event)
		b = b[i+1:]
	}
}

func (r *reader) grow(dst, b []byte) []byte {
	if len(dst)+len(b) > maxTapped {
		r.big = true
	}
	if r.big {
		return dst[:0]
	}
	return append(dst, b...)
}

func (r *reader) endLine(event func(*strictjson.Object)) {
	line := bytes.TrimSuffix(r.line, []byte("\r"))
	r.line = r.line[:0]
	if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
		r.buf = r.grow(append(r.buf, '\n'), data)
	}
	if len(line) > 0 {
		return
	}
	raw, big := r.buf, r.big
	r.buf, r.big = r.buf[:0], false
	if big {
		return
	}
	if o, ok := parse(raw); ok {
		event(o)
	}
}

// end reads a last event with no empty line after it.
func (r *reader) end(event func(*strictjson.Object)) {
	r.endLine(event)
	r.endLine(event)
}

// event reads one event of a streamed answer, or a whole answer.
func (t *tap) event(o *strictjson.Object) {
	switch t.surface {
	case surfaceChat:
		t.chatEvent(o)
	case surfaceMessages:
		t.messagesEvent(o)
	case surfaceResponses:
		t.responsesEvent(o)
	}
}

var (
	modelText = feed.Step{Kind: "text"}
	reasoning = feed.Step{Kind: "text", Reasoning: true}
)

func (t *tap) chatEvent(o *strictjson.Object) {
	t.failed(o)
	for _, v := range list(o.Values["choices"]) {
		c := obj(v)
		at := scalar(c.Values["index"])
		for _, k := range []string{"delta", "message"} {
			t.chatMessage(at, obj(c.Values[k]))
		}
	}
}

func (t *tap) chatMessage(at string, m *strictjson.Object) {
	thought := str(m.Values["reasoning_content"])
	if thought == "" { // some providers give both, with the same words
		thought = str(m.Values["reasoning"])
	}
	t.write("reasoning/"+at, reasoning, thought)
	if parts, ok := m.Values["content"].([]any); ok {
		for _, v := range parts {
			if p := obj(v); p.Values["type"] == "thinking" {
				t.write("reasoning/"+at, reasoning, contentText(p.Values["thinking"]))
			} else {
				t.write("text/"+at, modelText, partText(v))
			}
		}
	} else {
		t.write("text/"+at, modelText, str(m.Values["content"]))
	}
	t.write("text/"+at, modelText, str(m.Values["refusal"]))
	for i, v := range list(m.Values["tool_calls"]) {
		c := obj(v)
		index := scalar(c.Values["index"])
		if index == "" {
			index = strconv.Itoa(i)
		}
		f, args := obj(c.Values["function"]), "arguments"
		if c.Values["custom"] != nil {
			f, args = obj(c.Values["custom"]), "input"
		}
		key, s := t.tool("tool/"+at+"/"+index, str(c.Values["id"]), str(f.Values["name"]))
		if s.ID+s.Name != "" {
			t.open(key, s) // it can be a call with no arguments
		}
		t.write(key, s, anyText(f.Values[args]))
	}
}

// tool returns a tool call's block and step. The id and the name come with its first part only; a
// new id at the same place is a new call.
func (t *tap) tool(place, id, name string) (string, feed.Step) {
	s := t.tools[place]
	if s == nil || id != "" && id != s.ID {
		s = &feed.Step{Kind: "tool_call", ID: id, Name: name}
		if len(t.tools) < maxPlaces {
			t.tools[place] = s
		}
	}
	return place + "/" + s.ID, *s
}

func (t *tap) messagesEvent(o *strictjson.Object) {
	at := scalar(o.Values["index"])
	switch o.Values["type"] {
	case "message":
		for i, v := range list(o.Values["content"]) {
			t.messagesBlock(strconv.Itoa(i), obj(v))
		}
	case "content_block_start":
		t.messagesBlock(at, obj(o.Values["content_block"]))
	case "content_block_delta":
		d := obj(o.Values["delta"])
		switch d.Values["type"] {
		case "text_delta":
			t.write("text/"+at, modelText, str(d.Values["text"]))
		case "thinking_delta":
			t.write("reasoning/"+at, reasoning, str(d.Values["thinking"]))
		case "input_json_delta":
			key, s := t.tool("tool/"+at, "", "")
			t.write(key, s, str(d.Values["partial_json"]))
		}
	case "content_block_stop":
		t.close()
	case "error":
		t.failed(o)
	}
}

func (t *tap) messagesBlock(at string, b *strictjson.Object) {
	switch b.Values["type"] {
	case "text":
		t.write("text/"+at, modelText, str(b.Values["text"]))
	case "thinking":
		t.write("reasoning/"+at, reasoning, str(b.Values["thinking"]))
	case "tool_use":
		key, s := t.tool("tool/"+at, str(b.Values["id"]), str(b.Values["name"]))
		t.open(key, s)
		t.cur.whole = anyText(b.Values["input"]) // streamed arguments come after an empty one
	}
}

func (t *tap) responsesEvent(o *strictjson.Object) {
	at := scalar(o.Values["output_index"])
	typ, streamed := o.Values["type"].(string)
	if !streamed { // a whole answer is the response itself
		t.response(o)
		return
	}
	delta := str(o.Values["delta"])
	part := at + "/" + scalar(o.Values["content_index"]) + "/" + scalar(o.Values["summary_index"])
	switch typ {
	case "response.output_text.delta", "response.refusal.delta":
		t.write("text/"+part, modelText, delta)
	case "response.reasoning_text.delta", "response.reasoning_summary_text.delta":
		t.write("reasoning/"+part, reasoning, delta)
	case "response.output_item.added":
		if item := obj(o.Values["item"]); item.Values["type"] == "function_call" || item.Values["type"] == "custom_tool_call" {
			t.tool("tool/"+at, str(item.Values["call_id"]), str(item.Values["name"]))
		}
		return
	case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
		key, s := t.tool("tool/"+at, "", "")
		t.write(key, s, delta)
	case "response.output_item.done":
		t.responseItem(at, obj(o.Values["item"]))
		t.close()
		return
	case "response.completed", "response.incomplete", "response.failed":
		t.response(obj(o.Values["response"]))
		return
	case "error":
		t.failed(o)
		return
	default:
		return
	}
	if delta != "" {
		t.mark(at)
	}
}

// mark remembers that the text of one place has come, and reports whether it was new.
func (t *tap) mark(at string) bool {
	if t.told[at] || len(t.told) >= maxPlaces {
		return false
	}
	t.told[at] = true
	return true
}

// response tells a whole response. After a stream that told its parts there is only an error left.
func (t *tap) response(r *strictjson.Object) {
	if len(t.told) == 0 {
		for i, v := range list(r.Values["output"]) {
			t.responseItem(strconv.Itoa(i), obj(v))
		}
	}
	t.failed(r)
}

func (t *tap) responseItem(at string, o *strictjson.Object) {
	typ := str(o.Values["type"])
	if !t.mark(at) {
		return
	}
	call := func(args any) {
		key, s := t.tool("tool/"+at, str(o.Values["call_id"]), str(o.Values["name"]))
		if s.Name == "" {
			s.Name = strings.TrimSuffix(typ, "_call")
		}
		t.open(key, s)
		t.cur.whole = anyText(args)
	}
	switch typ {
	case "message":
		for i, v := range list(o.Values["content"]) {
			t.write("text/"+at+"/"+strconv.Itoa(i), modelText, partText(v))
		}
	case "reasoning":
		for _, k := range []string{"summary", "content"} {
			for i, v := range list(o.Values[k]) {
				t.write("reasoning/"+at+"/"+k+strconv.Itoa(i), reasoning, str(obj(v).Values["text"]))
			}
		}
	case "function_call":
		call(o.Values["arguments"])
	case "custom_tool_call":
		call(o.Values["input"])
	case "local_shell_call", "shell_call", "apply_patch_call", "computer_call":
		for _, k := range []string{"action", "actions", "operation"} {
			if v := o.Values[k]; v != nil {
				call(v)
				return
			}
		}
		call(nil)
	}
}

// failed tells the code of an error inside an answer.
func (t *tap) failed(o *strictjson.Object) {
	if o.Values["error"] == nil && o.Values["type"] != "error" {
		return
	}
	code := errorCode(o)
	if code == "" {
		code = "error"
	}
	t.close()
	t.add(feed.Step{Kind: "refused", Text: code})
}
