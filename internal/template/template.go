// Package template checks a task template (PROTOCOL.md § The task template). The broker makes the
// same check first; the connector makes it again against its own definition and code index.
package template

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stavhq/stav-agent-connector/internal/answer"
	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// The refusals. Their Error() is the exact code string, the same the broker gives; a refused form
// is bits.ErrFormInvalid or bits.ErrUnknownFieldType.
var (
	ErrTemplateInvalid = errors.New("template_invalid")
	ErrNeedsRefused    = errors.New("needs_refused")
	ErrBudgetRefused   = errors.New("budget_refused")
)

// ResultCode is the error code of the `failed` result a refused template ends its task with.
func ResultCode(err error) string {
	if errors.Is(err, ErrNeedsRefused) {
		return "needs_refused"
	}
	return "template_refused"
}

// Template is a checked task template.
type Template struct {
	Task   string
	Inputs []Input
	Code   []string
	Needs  []string
	Form   bits.Form
	Budget Budget
}

// Input is one input, in document order. Value is a bool, an int64, a string or nil.
type Input struct {
	Name  string
	Value any
}

// Budget holds the limits of a task. A limit the template leaves out is 0 and Complete is false:
// the broker fills in all five before it sends a task.
type Budget struct {
	Tokens, CostMicro, Minutes, ToolCalls, SubAgents int64
	Complete                                         bool
}

// Check checks raw and stops at the first failure: the template, task, inputs and code; then
// needs; then answer; then budget. idx is nil when the two sides share no code index.
func Check(raw []byte, def *definition.Definition, idx *codeindex.Index) (*Template, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, ErrTemplateInvalid
	}
	o, ok := tree.(*strictjson.Object)
	if !ok {
		return nil, ErrTemplateInvalid
	}
	for _, k := range o.Keys {
		if !slices.Contains(def.Template.Keys, k) {
			return nil, ErrTemplateInvalid
		}
	}
	for _, k := range def.Template.Required {
		if _, has := o.Values[k]; !has {
			return nil, ErrTemplateInvalid
		}
	}

	t := &Template{}
	if t.Task, ok = o.Values["task"].(string); !ok {
		return nil, ErrTemplateInvalid
	}
	if n := utf8.RuneCountInString(t.Task); n < def.Template.Task.MinChars || n > def.Template.Task.MaxChars {
		return nil, ErrTemplateInvalid
	}
	if v, has := o.Values["inputs"]; has {
		if t.Inputs, ok = checkInputs(v, def, idx); !ok {
			return nil, ErrTemplateInvalid
		}
	}
	if v, has := o.Values["code"]; has {
		if t.Code, ok = stringList(v, def.Template.Code.MaxItems); !ok {
			return nil, ErrTemplateInvalid
		}
		for _, s := range t.Code {
			if !idx.ValueOK("file", s) && !idx.ValueOK("symbol", s) && !idx.ValueOK("location", s) {
				return nil, ErrTemplateInvalid
			}
		}
	}
	if v, has := o.Values["needs"]; has {
		if t.Needs, ok = stringList(v, def.Template.Needs.MaxItems); !ok || !needsOK(t.Needs, def) {
			return nil, ErrNeedsRefused
		}
	}
	if t.Form, err = bits.CheckFormTree(o.Values["answer"], def, idx.Counts()); err != nil {
		return nil, err
	}
	if v, has := o.Values["budget"]; has {
		if t.Budget, ok = checkBudget(v, def); !ok {
			return nil, ErrBudgetRefused
		}
	}
	return t, nil
}

func checkInputs(v any, def *definition.Definition, idx *codeindex.Index) ([]Input, bool) {
	o, ok := v.(*strictjson.Object)
	if !ok || len(o.Keys) > def.Template.Inputs.MaxItems {
		return nil, false
	}
	var out []Input
	for _, name := range o.Keys {
		in, ok := o.Values[name].(*strictjson.Object)
		if !ok || !def.InputNameOK(name) {
			return nil, false
		}
		value, has := in.Values["value"]
		if !has {
			return nil, false
		}
		// The input without its value is a field object.
		spec := &strictjson.Object{Values: map[string]any{}}
		for _, k := range in.Keys {
			if k != "value" {
				spec.Keys = append(spec.Keys, k)
				spec.Values[k] = in.Values[k]
			}
		}
		f, err := bits.CheckField(name, spec, def, idx.Counts())
		if err != nil || !slices.Contains(def.Template.Inputs.Types, f.Type) {
			return nil, false
		}
		checked, ok := answer.Value(value, f, idx)
		if !ok {
			return nil, false
		}
		out = append(out, Input{Name: name, Value: checked})
	}
	return out, true
}

func needsOK(needs []string, def *definition.Definition) bool {
	for i, c := range needs {
		a, known := def.AccessCode(c)
		if !known || a.Forbidden || strings.HasSuffix(c, ".write") || slices.Contains(needs[:i], c) {
			return false
		}
	}
	return true
}

func checkBudget(v any, def *definition.Definition) (Budget, bool) {
	var b Budget
	o, ok := v.(*strictjson.Object)
	if !ok {
		return b, false
	}
	limits := map[string]*int64{"tokens": &b.Tokens, "cost_micro": &b.CostMicro, "minutes": &b.Minutes,
		"tool_calls": &b.ToolCalls, "sub_agents": &b.SubAgents}
	for _, k := range o.Keys {
		limit, known := limits[k]
		if !known || !slices.Contains(def.Template.Budget.Keys, k) {
			return Budget{}, false
		}
		least := int64(0)
		if k == "minutes" {
			least = 1
		}
		if *limit, ok = strictjson.Int64In(o.Values[k], least, strictjson.MaxSafeInt); !ok {
			return Budget{}, false
		}
	}
	b.Complete = len(o.Keys) == len(limits)
	return b, true
}

func stringList(v any, max int) ([]string, bool) {
	arr, ok := v.([]any)
	if !ok || len(arr) > max {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// Text is the task with each {name} replaced by the value of the input name, in one pass. Every
// other brace stays. A null value reads null, a bool true or false.
func (t *Template) Text() string {
	var pairs []string
	for _, in := range t.Inputs {
		s := "null"
		switch v := in.Value.(type) {
		case bool:
			s = strconv.FormatBool(v)
		case int64:
			s = strconv.FormatInt(v, 10)
		case string:
			s = v
		}
		pairs = append(pairs, "{"+in.Name+"}", s)
	}
	return strings.NewReplacer(pairs...).Replace(t.Task)
}
