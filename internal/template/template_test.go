package template

import (
	"errors"
	"reflect"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/definition"
)

// The refusals are pinned by testdata/vectors/frames.json (internal/vectorgen).

func parse(t *testing.T, raw, index string) (*Template, error) {
	t.Helper()
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	var idx *codeindex.Index
	if index != "" {
		if idx, err = codeindex.Parse([]byte(index), def); err != nil {
			t.Fatal(err)
		}
	}
	return Check([]byte(raw), def, idx)
}

func TestCheckReturnsTheTemplate(t *testing.T) {
	tpl, err := parse(t, `{"task":"Look at {since}, {on}, {env}, {at}, {none}; not {other}, {{env}}, {env, env}",
		"inputs":{"since":{"type":"int","min":0,"max":10,"value":-0},"on":{"type":"bool","value":false},
		"env":{"type":"enum","values":["prod","test"],"value":"prod"},"at":{"type":"code","kind":"location","value":"a.py:2"},
		"none":{"type":"bool","nullable":true,"value":null}},
		"code":["a.py","debit","a.py:3"],"needs":["logs.read"],
		"answer":{"b":{"type":"bool"},"a":{"type":"bool"}},
		"budget":{"tokens":1,"cost_micro":2,"minutes":3,"tool_calls":4,"sub_agents":0}}`,
		`{"repo":"r","files":{"a.py":3},"symbols":["debit"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Look at 0, false, prod, a.py:2, null; not {other}, {prod}, {env, env}"; tpl.Text() != want {
		t.Errorf("text %q", tpl.Text())
	}
	if !reflect.DeepEqual(tpl.Code, []string{"a.py", "debit", "a.py:3"}) || !reflect.DeepEqual(tpl.Needs, []string{"logs.read"}) {
		t.Errorf("%v %v", tpl.Code, tpl.Needs)
	}
	if len(tpl.Form) != 2 || tpl.Form[0].Name != "b" {
		t.Error("the form lost its order")
	}
	if tpl.Budget != (Budget{Tokens: 1, CostMicro: 2, Minutes: 3, ToolCalls: 4, Complete: true}) {
		t.Errorf("%+v", tpl.Budget)
	}
}

func TestBudgetLeftOut(t *testing.T) {
	for _, b := range []string{``, `,"budget":{}`, `,"budget":{"tokens":5,"cost_micro":5,"minutes":5,"tool_calls":5}`} {
		tpl, err := parse(t, `{"task":"x","answer":{"a":{"type":"bool"}}`+b+`}`, "")
		if err != nil || tpl.Budget.Complete {
			t.Errorf("%q: %v", b, err)
		}
	}
}

// An input cannot put another placeholder into the text: the values are replaced in one pass.
func TestTextIsOnePass(t *testing.T) {
	tpl := Template{Task: "{a}{b}", Inputs: []Input{{"a", "{b}"}, {"b", "x"}}}
	if got := tpl.Text(); got != "{b}x" {
		t.Errorf("%q", got)
	}
}

func TestCodeInputOnAnEmptyIndex(t *testing.T) {
	const empty = `{"repo":"r","files":{},"symbols":[]}`
	head, tail := `{"task":"x","inputs":{"f":{"type":"code","kind":"file"`, `}},"answer":{"a":{"type":"bool"}}}`
	if _, err := parse(t, head+`,"value":null`+tail, empty); !errors.Is(err, ErrTemplateInvalid) {
		t.Errorf("a code input with no possible value: %v", err)
	}
	if _, err := parse(t, head+`,"nullable":true,"value":null`+tail, empty); err != nil {
		t.Errorf("a nullable one: %v", err)
	}
}

func TestResultCode(t *testing.T) {
	for err, want := range map[error]string{
		ErrNeedsRefused: "needs_refused", ErrTemplateInvalid: "template_refused", ErrBudgetRefused: "template_refused",
		bits.ErrFormInvalid: "template_refused", bits.ErrUnknownFieldType: "template_refused",
	} {
		if got := ResultCode(err); got != want {
			t.Errorf("%v: %s", err, got)
		}
	}
}
