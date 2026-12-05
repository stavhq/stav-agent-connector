package vectorgen

import (
	"slices"

	"github.com/stavhq/stav-agent-connector/internal/answer"
	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

var counterKeys = []string{"model_calls", "tool_calls", "sub_agents", "input_tokens", "output_tokens", "cost_micro", "currency"}

// connectorFrameOK is check 2 for one accepted, progress or result frame on its own, as PROTOCOL.md
// § Frames says. The connector never runs it: the broker does, in Python. It is here so that Go
// also works out every answer in frames.json.
func connectorFrameOK(raw []byte, def *definition.Definition, form bits.Form, idx *codeindex.Index) bool {
	if len(raw) > frames.MaxConnectorFrame {
		return false
	}
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return false
	}
	o, ok := tree.(*strictjson.Object)
	if !ok {
		return false
	}
	if id, ok := o.Values["task_id"].(string); !ok || !frames.TaskIDOK(id) {
		return false
	}
	switch o.Values["type"] {
	case "accepted":
		return o.HasExactKeys("type", "task_id")
	case "progress":
		return progressOK(o, def)
	case "result":
		return o.HasExactKeys(append([]string{"type", "task_id", "state", "fields", "reason", "missing",
			"budget_part", "error_code"}, counterKeys...)...) && countersOK(o) && outcomeOK(o, def, form, idx)
	}
	return false
}

// progressOK checks the keys and the wait: `waits` and `waited_s` come together, from the first wait on,
// and `waiting` is there exactly while `waits` is odd.
func progressOK(o *strictjson.Object, def *definition.Definition) bool {
	keys := append([]string{"type", "task_id", "waiting"}, counterKeys...)
	waits := int64(0)
	if _, has := o.Values["waits"]; has {
		keys = append(keys, "waits", "waited_s")
		var ok1, ok2 bool
		waits, ok1 = strictjson.Int64In(o.Values["waits"], 1, 2*int64(def.Waits.MaxPerTask))
		_, ok2 = strictjson.Int64In(o.Values["waited_s"], 0, def.Waits.MaxTotalSeconds)
		if !ok1 || !ok2 {
			return false
		}
	}
	if !o.HasExactKeys(keys...) || !countersOK(o) {
		return false
	}
	if waits%2 == 0 {
		return o.Values["waiting"] == nil
	}
	s, ok := o.Values["waiting"].(string)
	return ok && slices.Contains(def.WaitingReasons, s)
}

func outcomeOK(o *strictjson.Object, def *definition.Definition, form bits.Form, idx *codeindex.Index) bool {
	null := func(keys ...string) bool {
		return !slices.ContainsFunc(keys, func(k string) bool { return o.Values[k] != nil })
	}
	oneOf := func(key string, list []string) bool {
		s, ok := o.Values[key].(string)
		return ok && slices.Contains(list, s)
	}
	switch o.Values["state"] {
	case "done":
		_, err := answer.ValidateTree(o.Values["fields"], form, idx)
		return err == nil && null("reason", "missing", "budget_part", "error_code")
	case "failed":
		return oneOf("error_code", def.ErrorCodes) && null("fields", "reason", "missing", "budget_part")
	case "cannot":
		if !oneOf("reason", def.CannotReasons) || !null("fields", "error_code") {
			return false
		}
		switch o.Values["reason"] {
		case "offline":
			return false // only the broker says it
		case "no_access":
			return (null("missing") || oneOf("missing", def.AllowedAccessCodes())) && null("budget_part")
		case "budget":
			return oneOf("budget_part", def.BudgetParts) && null("missing")
		}
		return null("missing", "budget_part")
	}
	return false
}

func countersOK(o *strictjson.Object) bool {
	for key, max := range map[string]int64{"model_calls": 100000, "tool_calls": 100000, "sub_agents": 1000,
		"input_tokens": 1000000000, "output_tokens": 1000000000, "cost_micro": 1000000000000} {
		if _, ok := strictjson.Int64In(o.Values[key], 0, max); !ok {
			return false
		}
	}
	if o.Values["currency"] == nil {
		_, zero := strictjson.Int64In(o.Values["cost_micro"], 0, 0) // null: no cost is known
		return zero
	}
	s, ok := o.Values["currency"].(string)
	return ok && slices.Contains([]string{"EUR", "USD", "NOK", "SEK", "DKK"}, s)
}
