package task

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/answer"
	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// Codes for an answer that could not be used (definitions/v1.json error_codes).
const (
	codeNotJSON = "result_not_json"
	codeInvalid = "result_invalid"
)

// harnessReasons are the cannot reasons a harness may give (HARNESS.md § The answer).
var harnessReasons = []string{"no_access", "not_found", "does_not_fit", "unclear", "needs_approval", "refused"}

// maxScan bounds the work of looking for the answer: output full of open brackets would otherwise
// be read again from each one.
const maxScan = 32 << 20

// lastAnswer returns the text of the last JSON object in output that has the key "outcome". An
// object that reads is skipped whole, so one inside another is never the answer.
func lastAnswer(output string) (string, bool) {
	found, ok := "", false
	work := 0
	for at := 0; work < maxScan; {
		i := strings.IndexByte(output[at:], '{')
		if i < 0 {
			break
		}
		at += i
		if next := strings.TrimLeft(output[at+1:min(len(output), at+256)], " \t\r\n"); next != "" && next[0] != '"' {
			at++ // a bracket in code or prose: not an object with a key
			continue
		}
		rd := strings.NewReader(output[at:])
		dec := json.NewDecoder(rd)
		var o map[string]json.RawMessage
		err := dec.Decode(&o)
		work += len(output) - at - rd.Len()
		if err != nil {
			at++
			continue
		}
		end := at + int(dec.InputOffset())
		if _, has := o["outcome"]; has {
			found, ok = output[at:end], true
		}
		at = end
	}
	return found, ok
}

// reply is a checked answer.
type reply struct {
	done    bool
	fields  answer.Fields
	reason  string
	missing string
	report  string // stays on this machine
}

// readAnswer finds and checks the answer. code is "" when it can be used.
func readAnswer(output string, form bits.Form, idx *codeindex.Index) (r reply, code string) {
	raw, ok := lastAnswer(output)
	if !ok {
		return r, codeNotJSON
	}
	tree, err := strictjson.Parse([]byte(raw))
	if err != nil {
		return r, codeInvalid
	}
	o, ok := tree.(*strictjson.Object)
	if !ok {
		return r, codeInvalid
	}
	allowed := []string{"outcome", "report"}
	switch o.Values["outcome"] {
	case "done":
		allowed = append(allowed, "fields")
		if r.fields, err = answer.ValidateTree(o.Values["fields"], form, idx); err != nil {
			return reply{}, codeInvalid
		}
		r.done = true
	case "cannot":
		allowed = append(allowed, "reason", "missing")
		if r.reason, _ = o.Values["reason"].(string); !slices.Contains(harnessReasons, r.reason) {
			return reply{}, codeInvalid
		}
		missing, has := o.Values["missing"]
		s, isText := missing.(string)
		if has && missing != nil && (!isText || r.reason != "no_access") {
			return reply{}, codeInvalid
		}
		// Anything but a code from the list stays here: the reason still tells what happened.
		if frames.MissingOK(s) {
			r.missing = s
		}
	default:
		return reply{}, codeInvalid
	}
	for _, k := range o.Keys {
		if !slices.Contains(allowed, k) {
			return reply{}, codeInvalid
		}
	}
	if v, has := o.Values["report"]; has && v != nil {
		if r.report, ok = v.(string); !ok {
			return reply{}, codeInvalid
		}
	}
	return r, ""
}
