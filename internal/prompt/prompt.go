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

const asking = `
# Asking a person

A person may be watching and can answer you while you work. Ask only when you cannot go on without
them: they must say yes or no, sign in somewhere, give you access, or say which of several things the
task means. Never ask for what you can find out yourself. You can ask two questions, not more.

Run this command. It waits and prints the answer. Use a tool instead only when its description says
that it asks through the Stav Agent Connector: any other question tool reaches nobody.

stav-agent-connector ask --reason needs_approval "Reading table payouts takes a lock for about 10 s. May I?"

- --reason is one of: needs_approval (a person must say yes or no), needs_login (a person must sign in
  somewhere), needs_access (a person must give access), needs_answer (anything else).
- With --choice "…" before the text, once for each, the person picks one of those answers.
- The person sees only the text of the question. Write in it all they need to decide.
- It can take minutes. If the command is stopped before it prints an answer, run exactly the same
  command again.
- Exit code 3 means that nobody can be asked any more. Go on without.
- A "no" wins over the task and over the form. Do not do what the person refused, do not put it in a
  field, and do not ask about it again. The form does not change either: when a field that may not be null needs what they refused,
  end with "cannot".
`

// Build is the prompt of a task's first run. person: a person can be asked.
func Build(t *template.Template, person bool) string {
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
	needsApproval := "a person must decide"
	if person {
		b.WriteString(asking)
		needsApproval = "a person must decide, and you asked and got no yes, or\n  could not ask"
	}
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
  things), needs_approval (` + needsApproval + `), refused (you will not do this).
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

// Asked is a question the first run asked, and the person's answer.
type Asked struct{ Question, Answer string }

// Repair is the prompt of the one repair run, after an answer that could not be used. That run knows
// nothing of the first one, so it is told what a person answered: they must not be asked again.
// more is how many questions are left.
func Repair(first, lastOutput string, notJSON bool, asked []Asked, more int64) string {
	problem := "The JSON object did not follow the rules above: a key, a value or the fields were not right."
	if notJSON {
		problem = `There was no JSON object with "outcome" in the answer.`
	}
	if len(lastOutput) > maxEcho {
		lastOutput = strings.ToValidUTF8(lastOutput[len(lastOutput)-maxEcho:], "")
	}
	var b strings.Builder
	b.WriteString(first + "\n# You tried this once\n\n" + problem + " Give the answer again, in the right form. Do not start over.\n")
	if len(asked) > 0 {
		b.WriteString("\nYou already asked a person. Use these answers and do not ask the same again.\n" +
			"A \"no\" still wins over the form: never fill in a field with what the person refused. End with \"cannot\"\ninstead.\n")
		for _, a := range asked {
			fmt.Fprintf(&b, "\nYou asked: %s\nThe person answered: %s\n", a.Question, a.Answer)
		}
	}
	if !strings.Contains(first, asking) {
		// Nobody can be asked.
	} else if more > 0 {
		fmt.Fprintf(&b, "\nQuestions you can still ask: %d.\n", more)
	} else {
		b.WriteString("\nYou cannot ask any more questions.\n")
	}
	b.WriteString("\nYour last output ended with:\n\n" + lastOutput + "\n")
	return b.String()
}
