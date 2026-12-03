// Package prompt writes what the harness is told: the task, the form to fill and how to answer
// (HARNESS.md § The answer).
package prompt

import (
	"fmt"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/template"
)

const maxEcho = 64 << 10 // of the last output, in the repair prompt

// Build is the prompt of a task's first run.
func Build(t *template.Template) string {
	var b strings.Builder
	b.WriteString("# Task\n\n")
	b.WriteString(t.Text())
	b.WriteString("\n\n")
	if len(t.Code) > 0 {
		b.WriteString("Places in the code this is about: " + strings.Join(t.Code, ", ") + "\n\n")
	}
	if len(t.Needs) > 0 {
		b.WriteString("Access this needs: " + strings.Join(t.Needs, ", ") + "\n\n")
	}
	fmt.Fprintf(&b, "Limits: %d minutes, %d model tokens, %d tool calls, %d sub-agents. The task stops when one is used up.\n",
		t.Budget.Minutes, t.Budget.Tokens, t.Budget.ToolCalls, t.Budget.SubAgents)
	b.WriteString(`
# Answer

Read only: change nothing. When you are done, end with one JSON object and nothing after it. Either

{"outcome": "done", "fields": {…}, "report": "what you did and saw"}

with exactly these fields and no others:

`)
	for _, f := range t.Form {
		b.WriteString(fieldLine(f))
	}
	b.WriteString(`
or, when you cannot do it,

{"outcome": "cannot", "reason": "…", "missing": "…", "report": "why"}

- reason is one of: no_access (you cannot reach something), not_found (what the task names is not
  there), does_not_fit (the answer does not fit the fields), unclear (the task can mean several
  things), needs_approval (a person must decide), refused (you will not do this).
- missing is an access code such as postgres.read, only with no_access. Leave it out when you do not
  know it.

The fields go to the person who asked. The report stays on this machine. Do not guess: a field you
could not find out is null when it may be, else answer "cannot".
`)
	return b.String()
}

func fieldLine(f bits.Field) string {
	var what string
	switch f.Type {
	case "bool":
		what = "true or false"
	case "int":
		what = fmt.Sprintf("a whole number from %d to %d", f.Min, f.Max)
	case "enum":
		q := make([]string, len(f.Values))
		for i, v := range f.Values {
			q[i] = `"` + v + `"`
		}
		what = "one of " + strings.Join(q, ", ")
	case "code":
		switch f.Kind {
		case "file":
			what = "the path of a file in the repository, as text"
		case "symbol":
			what = "the name of a symbol in the repository, as text"
		case "location":
			what = `a place in the repository, as "path:line"`
		}
	}
	if f.Nullable {
		what += ", or null"
	}
	return fmt.Sprintf("- %q: %s\n", f.Name, what)
}

// Repair is the prompt of the one repair run, after an answer that could not be used.
func Repair(first, lastOutput string, notJSON bool) string {
	problem := "The JSON object did not follow the rules above: a key, a value or the fields were not right."
	if notJSON {
		problem = `There was no JSON object with "outcome" in the answer.`
	}
	if len(lastOutput) > maxEcho {
		lastOutput = strings.ToValidUTF8(lastOutput[len(lastOutput)-maxEcho:], "")
	}
	return first + "\n# You tried this once\n\n" + problem + " Give the answer again, in the right form. Do not start over.\n\nYour last output ended with:\n\n" + lastOutput + "\n"
}
