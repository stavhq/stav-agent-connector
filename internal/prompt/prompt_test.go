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
	first := Build(tpl)
	for _, want := range []string{"Did refill come?", "postgres.read", "7 minutes", "50 tool calls", "3 sub-agents",
		`- "seen": true or false` + "\n", `- "errors": a whole number from 0 to 99` + "\n", `- "why": one of "late", "lost", or null` + "\n"} {
		if !strings.Contains(first, want) {
			t.Errorf("the prompt lacks %q\n%s", want, first)
		}
	}
	long := "START" + strings.Repeat("é", maxEcho) + "END"
	repair := Repair(first, long, true)
	if !strings.HasPrefix(repair, first) || strings.Contains(repair, "START") || !strings.Contains(repair, "éEND") ||
		strings.Contains(repair, "�") || len(repair) > len(first)+maxEcho+1024 {
		t.Error("the repair prompt does not hold the first one and the end of the output")
	}
	if Repair(first, "x", true) == Repair(first, "x", false) {
		t.Error("the repair prompt does not say what was wrong")
	}
}
