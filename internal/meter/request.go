package meter

import (
	"errors"
	"regexp"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// The three model surfaces, by path.
const (
	surfaceChat      = "/v1/chat/completions"
	surfaceMessages  = "/v1/messages"
	surfaceResponses = "/v1/responses"
)

var (
	errBadRequest   = errors.New("bad_request")
	errProviderTool = errors.New("provider_tool_refused")
)

// checkRequest reads a request body strictly and refuses what would make the model provider act:
// run a tool, or fetch an address. Either is a way for data to leave past the connector. Every
// rule lists what may pass, so something new is refused until it is known.
func checkRequest(surface string, raw []byte) (*strictjson.Object, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, errBadRequest
	}
	o, ok := tree.(*strictjson.Object)
	if !ok {
		return nil, errBadRequest
	}
	if allowed := topLevel[surface]; allowed != nil {
		for _, k := range o.Keys {
			if !allowed[k] {
				return nil, errProviderTool
			}
		}
	}
	if !toolsOK(surface, o.Values["tools"]) {
		return nil, errProviderTool
	}
	if !itemsOK(o.Values["input"]) || !messagesOK(o.Values["messages"]) || !partsOK(o.Values["system"]) {
		return nil, errProviderTool
	}
	for _, k := range []string{"messages", "input", "system"} {
		if remote(o.Values[k]) {
			return nil, errProviderTool
		}
	}
	// The gateway also reads 1 and "true" as true; those would stream without the usage below.
	switch o.Values["stream"] {
	case nil, false:
	case true:
		if surface == surfaceChat {
			// The usage and the cost at the end. Without it the gateway sends none.
			opts, ok := o.Values["stream_options"].(*strictjson.Object)
			if !ok {
				if o.Values["stream_options"] != nil {
					return nil, errBadRequest
				}
				opts = &strictjson.Object{Values: map[string]any{}}
				o.Set("stream_options", opts)
			}
			opts.Set("include_usage", true)
		}
	default:
		return nil, errBadRequest
	}
	return o, nil
}

// writeRequest returns the body to send, written from the tree that was checked, with the task's
// salt in it.
func writeRequest(surface string, o *strictjson.Object, salt string) ([]byte, error) {
	if err := addSalt(surface, o, salt); err != nil {
		return nil, err
	}
	out, err := strictjson.Write(o)
	if err != nil {
		return nil, errBadRequest
	}
	return out, nil
}

func keys(s string) map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Fields(s) {
		m[k] = true
	}
	return m
}

// topLevel lists the request keys that may pass. The gateway sends these two surfaces on as they
// are, so a key such as mcp_servers would reach the provider. On the chat surface the gateway
// itself refuses every key it does not know.
//
// Not here on purpose: mcp_servers and container (the provider runs tools), background (the answer
// and its cost come later), prompt and conversation (the provider holds the request).
var topLevel = map[string]map[string]bool{
	surfaceMessages: keys(`model max_tokens messages system stream temperature top_p top_k stop_sequences tools
		tool_choice thinking metadata service_tier output_config output_format context_management cache_control
		speed inference_geo session_id provider models cost_tier reasoning_effort`),
	surfaceResponses: keys(`model input instructions stream stream_options tools tool_choice parallel_tool_calls
		reasoning text max_output_tokens max_tool_calls temperature top_p top_logprobs metadata client_metadata store
		include previous_response_id prompt_cache_key prompt_cache_retention safety_identifier service_tier
		truncation user context_management session_id provider models cost_tier`),
}

// messagesClientTool is a tool Anthropic defines and the harness runs.
var messagesClientTool = regexp.MustCompile(`^(bash|text_editor|computer|memory)_[0-9]{8}$`)

func toolsOK(surface string, v any) bool {
	if v == nil {
		return true
	}
	tools, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range tools {
		t, ok := item.(*strictjson.Object)
		if !ok || !toolOK(surface, t) {
			return false
		}
	}
	return true
}

func toolOK(surface string, t *strictjson.Object) bool {
	typ, typed := t.Values["type"].(string)
	_, hasType := t.Values["type"]
	switch surface {
	case surfaceMessages:
		if !hasType {
			_, named := t.Values["name"].(string)
			return named
		}
		return typed && (typ == "custom" || messagesClientTool.MatchString(typ))
	case surfaceResponses:
		switch typ {
		case "function", "custom", "local_shell", "apply_patch", "computer", "computer_use_preview":
			return true
		case "shell":
			env, _ := t.Values["environment"].(*strictjson.Object)
			return env != nil && env.Values["type"] == "local"
		case "namespace":
			inner, ok := t.Values["tools"].([]any)
			if !ok {
				return false
			}
			for _, item := range inner {
				c, ok := item.(*strictjson.Object)
				if !ok || c.Values["type"] != "function" && c.Values["type"] != "custom" {
					return false
				}
			}
			return true
		}
		return false
	}
	return typ == "function" || typ == "custom"
}

// responseItems are the input items of the Responses surface that may pass, beside messages and
// items that bring tools. Not here on purpose: the calls of tools the provider runs, mcp_* and
// program (the provider acts), and item_reference (the provider holds the item, and it can be
// another caller's).
var responseItems = keys(`function_call function_call_output custom_tool_call custom_tool_call_output reasoning
	computer_call computer_call_output local_shell_call local_shell_call_output shell_call shell_call_output
	apply_patch_call apply_patch_call_output tool_search_call compaction compaction_trigger`)

func itemsOK(v any) bool {
	items, ok := v.([]any)
	if !ok {
		_, text := v.(string)
		return text || v == nil
	}
	for _, item := range items {
		o, ok := item.(*strictjson.Object)
		if !ok {
			return false
		}
		tools, brings := o.Values["tools"]
		typ, _ := o.Values["type"].(string)
		if o.Values["type"] == nil {
			if _, ok := o.Values["role"].(string); !ok {
				return false // an item_reference may leave its type out
			}
			typ = "message"
		}
		switch typ {
		case "additional_tools", "tool_search_output":
			if !toolsOK(surfaceResponses, tools) {
				return false
			}
			continue
		case "message":
			ok = partsOK(o.Values["content"])
		case "function_call_output", "custom_tool_call_output":
			ok = partsOK(o.Values["output"])
		default:
			ok = responseItems[typ]
		}
		if !ok || brings {
			return false
		}
	}
	return true
}

func messagesOK(v any) bool {
	list, _ := v.([]any)
	for _, item := range list {
		if m, ok := item.(*strictjson.Object); ok && !partsOK(m.Values["content"]) {
			return false
		}
	}
	return true
}

// partTypes are the parts of a message's content that may pass, on every surface: the gateway can
// send a chat message's parts on to a provider of another surface as they are.
var partTypes = keys(`text image_url video_url audio_url input_audio file document_url refusal
	input_text output_text input_image input_file
	image document search_result thinking redacted_thinking tool_use tool_result tool_reference
	compaction tool_addition tool_removal`)

func partsOK(v any) bool {
	parts, ok := v.([]any)
	if !ok {
		_, text := v.(string)
		return text || v == nil
	}
	for _, item := range parts {
		if _, text := item.(string); text {
			continue
		}
		p, ok := item.(*strictjson.Object)
		if !ok {
			return false
		}
		typ, _ := p.Values["type"].(string)
		if _, brings := p.Values["tools"]; brings || !partTypes[typ] {
			return false
		}
		switch typ {
		case "tool_result":
			ok = partsOK(p.Values["content"])
		case "document":
			if s, is := p.Values["source"].(*strictjson.Object); is {
				ok = partsOK(s.Values["content"])
			}
		case "compaction":
			ok = partsOK(p.Values["tool_changes"])
		case "tool_addition":
			ok = additionOK(p.Values["tool"])
		}
		if !ok {
			return false
		}
	}
	return true
}

// additionOK checks a tool that a message adds: one named in tools, or a whole definition.
func additionOK(v any) bool {
	t, ok := v.(*strictjson.Object)
	if !ok {
		return false
	}
	if t.Values["type"] == "tool_definition" {
		d, ok := t.Values["definition"].(*strictjson.Object)
		return ok && toolOK(surfaceMessages, d)
	}
	return t.Values["type"] == "tool_reference"
}

// anAddress is text that starts as scheme://.
var anAddress = regexp.MustCompile(`^\s*[A-Za-z][A-Za-z0-9+.-]*://`)

// remote reports whether a message names content the provider would fetch itself. The address it
// fetches can hold data. Content must be in the request, as data.
func remote(v any) bool {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			if remote(item) {
				return true
			}
		}
	case *strictjson.Object:
		for _, k := range v.Keys {
			val := v.Values[k]
			switch k {
			case "image_url", "video_url", "audio_url", "document_url", "file_url":
				if o, ok := val.(*strictjson.Object); ok {
					val = o.Values["url"]
				}
				if s, ok := val.(string); ok && !isData(s) {
					return true
				}
				continue
			case "input_audio", "image", "video", "audio", "file_data":
				if !inline(val) {
					return true
				}
				continue
			case "tools", "definition":
				// A tool the conversation adds is checked as a tool. Its schema can have any of
				// these names.
				switch v.Values["type"] {
				case "additional_tools", "tool_search_output", "tool_definition":
					continue
				}
			case "file_id":
				if s, ok := val.(string); ok && anAddress.MatchString(s) {
					return true
				}
				continue
			case "source":
				if o, ok := val.(*strictjson.Object); ok {
					if u, has := o.Values["url"]; has && u != nil || o.Values["type"] == "url" {
						return true
					}
				}
			case "input":
				// The arguments of an earlier tool call: the harness's own words, never fetched.
				if v.Values["type"] == "tool_use" || v.Values["type"] == "server_tool_use" {
					continue
				}
			}
			if remote(val) {
				return true
			}
		}
	}
	return false
}

// inline reports whether media is in the request: base64 or a data: address, alone or with its
// format.
func inline(v any) bool {
	if o, ok := v.(*strictjson.Object); ok {
		for _, k := range o.Keys {
			if k != "data" && k != "format" {
				return false
			}
		}
		v = o.Values["data"]
	}
	s, ok := v.(string)
	return v == nil || ok && (isData(s) || strings.IndexFunc(s, notBase64) < 0)
}

func notBase64(r rune) bool {
	return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("+/-_= \r\n", r)
}

func isData(s string) bool { return len(s) >= 5 && strings.EqualFold(s[:5], "data:") }
