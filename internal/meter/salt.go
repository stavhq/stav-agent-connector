package meter

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// A model provider keeps the start of a prompt in a cache and tells the next caller how much of its
// own prompt was found there. Other callers of the workspace can share that cache, so a harness
// could send them bits by which texts it has put in it. A secret of the task near the start of
// everything the provider caches makes the task's entries its own. Within the task the text is the
// same each time, so its own cache works.

func newSalt() string {
	b := make([]byte, 16)
	rand.Read(b) // never fails (crypto/rand)
	return hex.EncodeToString(b)
}

// maxName bounds the harness's own text in front of the salt: the name of a tool or a schema, and a
// whole tool that has no description.
const maxName = 256

// addSalt puts the task's line into a checked request. A place for it that does not have the right
// shape is refused: the request may not go out without the line.
func addSalt(surface string, o *strictjson.Object, salt string) error {
	line := "Session " + salt + "."
	if err := saltTools(surface, o.Values["tools"], line); err != nil {
		return err
	}
	var err error
	switch surface {
	case surfaceChat:
		if err = saltMessages(o, line, true); err == nil {
			err = saltFormat(o, line, "response_format", "json_schema")
		}
	case surfaceMessages:
		if err = saltText(o, "system", line); err == nil {
			// The gateway puts system messages in front of the system text.
			err = saltMessages(o, line, false)
		}
		if err == nil {
			err = saltFormat(o, line, "output_config", "format")
		}
		if err == nil {
			err = saltFormat(o, line, "output_format")
		}
	case surfaceResponses:
		var text string
		if text, err = withLine(line, o.Values["instructions"]); err == nil {
			o.Set("instructions", text)
			err = saltFormat(o, line, "text", "format")
		}
	}
	if err != nil {
		return err
	}
	// These choose the cache, or the machine it is on.
	for _, k := range []string{"prompt_cache_key", "session_id", "user"} {
		switch v := o.Values[k].(type) {
		case nil:
		case string:
			m := hmac.New(sha256.New, []byte(salt))
			m.Write([]byte(v))
			o.Set(k, hex.EncodeToString(m.Sum(nil)[:16]))
		default:
			return errBadRequest
		}
	}
	return nil
}

func withLine(line string, v any) (string, error) {
	switch v := v.(type) {
	case nil:
		return line, nil
	case string:
		if v == "" {
			return line, nil
		}
		return line + "\n\n" + v, nil
	}
	return "", errBadRequest
}

// saltText puts the line first in a text that is a string or a list of parts, and keeps its shape.
func saltText(o *strictjson.Object, key, line string) error {
	if parts, ok := o.Values[key].([]any); ok {
		first := &strictjson.Object{Keys: []string{"type", "text"}, Values: map[string]any{"type": "text", "text": line}}
		o.Set(key, append([]any{first}, parts...))
		return nil
	}
	text, err := withLine(line, o.Values[key])
	if err == nil {
		o.Set(key, text)
	}
	return err
}

// saltMessages salts every system message, because the gateway may move one to the front. lead also
// makes the first message a system message.
func saltMessages(o *strictjson.Object, line string, lead bool) error {
	if o.Values["messages"] == nil {
		return nil // the gateway refuses it
	}
	list, ok := o.Values["messages"].([]any)
	if !ok {
		return errBadRequest
	}
	for i, item := range list {
		m, ok := item.(*strictjson.Object)
		if !ok {
			return errBadRequest
		}
		if r := m.Values["role"]; r != "system" && r != "developer" {
			continue
		}
		if !shortNames(m) {
			return errBadRequest
		}
		if err := saltText(m, "content", line); err != nil {
			return err
		}
		lead = lead && i > 0
	}
	if lead {
		first := &strictjson.Object{Keys: []string{"role", "content"}, Values: map[string]any{"role": "system", "content": line}}
		o.Set("messages", append([]any{first}, list...))
	}
	return nil
}

// saltTools salts the tools up to the first function that is in the prompt from the start. Custom
// tools and shells do not count as that one, and a namespace counts by its functions, because the
// gateway leaves the rest out for a provider of another surface. A tool the provider describes
// itself has no place for the line, so in front of it there may be one of each type, with little of
// the harness's own in it, and no cache entry may end there.
func saltTools(surface string, v any, line string) error {
	tools, _ := v.([]any)
	fixed := map[any]bool{}
	for _, item := range tools {
		t := item.(*strictjson.Object) // toolsOK
		d, err := described(surface, t)
		if err != nil {
			return err
		}
		if d == nil {
			t.Delete("cache_control")
			typ := t.Values["type"]
			if b, err := strictjson.Write(t); err != nil || len(b) > maxName || fixed[typ] {
				return errBadRequest
			}
			fixed[typ] = true
			continue
		}
		if err := saltDescription(d, line); err != nil {
			return err
		}
		switch typ := t.Values["type"]; {
		case typ == "namespace":
			inner := t.Values["tools"].([]any) // toolOK
			for _, item := range inner {
				f := item.(*strictjson.Object) // toolOK
				if err := saltDescription(f, line); err != nil {
					return err
				}
				if f.Values["type"] == "function" && f.Values["defer_loading"] != true {
					return nil
				}
			}
		case (typ == "function" || surface == surfaceMessages) && t.Values["defer_loading"] != true:
			return nil
		}
	}
	return nil
}

// described returns the part of a tool that holds its description, or nil for a tool that has none.
func described(surface string, t *strictjson.Object) (*strictjson.Object, error) {
	typ, _ := t.Values["type"].(string)
	switch surface {
	case surfaceChat:
		d, ok := t.Values[typ].(*strictjson.Object) // function or custom
		if !ok {
			return nil, errBadRequest
		}
		t.SetFirst(typ, d)
		return d, nil
	case surfaceMessages:
		if typ == "" || typ == "custom" {
			return t, nil
		}
	case surfaceResponses:
		switch typ {
		case "function", "custom", "namespace":
			return t, nil
		case "shell":
			env := t.Values["environment"].(*strictjson.Object) // toolOK
			if env.Values["skills"] == nil {
				return nil, nil
			}
			skills, ok := env.Values["skills"].([]any)
			if !ok {
				return nil, errBadRequest
			}
			if len(skills) == 0 {
				return nil, nil
			}
			d, ok := skills[0].(*strictjson.Object)
			if !ok {
				return nil, errBadRequest
			}
			return d, nil
		}
	}
	return nil, nil
}

func saltDescription(o *strictjson.Object, line string) error {
	if !shortNames(o) {
		return errBadRequest
	}
	text, err := withLine(line, o.Values["description"])
	if err == nil {
		o.SetFirst("description", text)
	}
	return err
}

func shortNames(o *strictjson.Object) bool {
	for _, k := range []string{"name", "path"} {
		if v := o.Values[k]; v != nil {
			if s, ok := v.(string); !ok || len(s) > maxName {
				return false
			}
		}
	}
	return true
}

// saltFormat salts the answer's schema, which providers put in front of the system text. path leads
// to the object with the key schema.
func saltFormat(o *strictjson.Object, line string, path ...string) error {
	for _, k := range path {
		if o.Values[k] == nil {
			return nil
		}
		next, ok := o.Values[k].(*strictjson.Object)
		if !ok {
			return errBadRequest
		}
		switch next.Values["type"] {
		case nil, "text", "json_object", "json_schema":
		default:
			return errBadRequest // a grammar has no place for the line
		}
		o = next
	}
	if !shortNames(o) {
		return errBadRequest
	}
	if o.Values["description"] != nil {
		if err := saltDescription(o, line); err != nil {
			return err
		}
	}
	if o.Values["schema"] == nil {
		return nil
	}
	schema, ok := o.Values["schema"].(*strictjson.Object)
	if !ok {
		return errBadRequest
	}
	text, err := withLine(line, schema.Values["description"])
	if err == nil {
		schema.SetFirst("description", text)
	}
	return err
}

// hider takes the salt out of an answer: the Responses surface sends the instructions and the tools
// back. It holds back an end that may be the start of the salt.
type hider struct {
	salt string
	held []byte
}

func (h *hider) next(b []byte) []byte {
	all := hide(append(h.held, b...), h.salt)
	keep := saltStart(all, h.salt)
	h.held = bytes.Clone(all[len(all)-keep:])
	return all[:len(all)-keep]
}

func hide(b []byte, salt string) []byte {
	return bytes.ReplaceAll(b, []byte(salt), bytes.Repeat([]byte("0"), len(salt)))
}

// saltStart returns how many bytes at the end of b may be the start of the salt.
func saltStart(b []byte, salt string) int {
	keep := min(len(b), len(salt)-1)
	for !strings.HasPrefix(salt, string(b[len(b)-keep:])) {
		keep--
	}
	return keep
}
