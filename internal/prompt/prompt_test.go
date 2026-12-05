package prompt

import (
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/template"
)

func TestPrompt(t *testing.T) {
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := template.Check([]byte(`{"task":"Did {kind} come?","inputs":{"kind":{"type":"enum","values":["refill","debit"],"value":"refill"}},
		"needs":["postgres.read"],"answer":{"seen":{"type":"bool"},"errors":{"type":"int","min":0,"max":99},"why":{"type":"enum","values":["late","lost"],"nullable":true}},
		"budget":{"tokens":10000,"cost_micro":1000000,"minutes":7,"tool_calls":50,"sub_agents":3}}`), def, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := Build(tpl, false)
	for _, want := range []string{"Did refill come?", "postgres.read", "7 minutes", "50 tool calls", "3 sub-agents",
		`- "seen": true or false` + "\n", `- "errors": a whole number from 0 to 99` + "\n", `- "why": one of "late", "lost", or null` + "\n"} {
		if !strings.Contains(first, want) {
			t.Errorf("the prompt lacks %q\n%s", want, first)
		}
	}
	if strings.Contains(first, "Asking a person") || !strings.Contains(first, "needs_approval (a person must decide), refused") {
		t.Error("the prompt tells how to ask, and nobody can be asked")
	}
	asks := Build(tpl, true)
	for _, want := range []string{"# Asking a person", "stav-agent-connector ask --reason", "needs_approval", "needs_login", "needs_access", "needs_answer",
		"two questions", "could not ask), refused", `A "no" wins over the task and over the form`} {
		if !strings.Contains(asks, want) {
			t.Errorf("the prompt lacks %q\n%s", want, asks)
		}
	}
	if strings.Contains(asks, "(a person must decide),") || strings.Index(asks, "# Asking a person") > strings.Index(asks, "# Answer") ||
		!strings.HasPrefix(Repair(asks, "x", true, nil, 2), asks) {
		t.Error("the model is told to end instead of asking, or the parts are in the wrong order")
	}
	long := "START" + strings.Repeat("é", maxEcho) + "END"
	repair := Repair(first, long, true, nil, 0)
	if !strings.HasPrefix(repair, first) || strings.Contains(repair, "START") || !strings.Contains(repair, "éEND") ||
		strings.Contains(repair, "�") || len(repair) > len(first)+maxEcho+1024 {
		t.Error("the repair prompt does not hold the first one and the end of the output")
	}
	if Repair(first, "x", true, nil, 0) == Repair(first, "x", false, nil, 0) {
		t.Error("the repair prompt does not say what was wrong")
	}
	if strings.Contains(repair, "already asked") || strings.Contains(repair, "any more questions") {
		t.Error("the repair prompt names questions, and nobody can be asked")
	}
	if used := Repair(asks, "x", true, nil, 1); strings.Contains(used, "already asked") || !strings.Contains(used, "still ask: 1.") {
		t.Error("the repair run is not told that a question was used without an answer")
	}
	one := Repair(asks, "x", false, []Asked{{"Which town?", "Oslo"}}, 1)
	if !strings.Contains(one, "You asked: Which town?\nThe person answered: Oslo\n") || !strings.Contains(one, "still ask: 1.") ||
		!strings.Contains(one, `A "no" still wins over the form`) {
		t.Error("the repair run does not know the answer", one)
	}
	if none := Repair(asks, "x", false, []Asked{{"a", "b"}, {"c", "d"}}, 0); !strings.Contains(none, "You cannot ask any more questions.") {
		t.Error("the repair run is not told that nobody can be asked", none)
	}
}
