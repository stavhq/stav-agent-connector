// Package ask lets the harness ask a person while a task runs (HARNESS.md § Asking a person), and keeps
// the task's clock, which stands still while the person is asked (PROTOCOL.md § Waiting for a person).
//
// The question and the answer are text of the data side. They go to the viewers, to the harness and
// into the task's report, never into a frame to the broker and never into a log line.
package ask

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// Limits of a question and an answer, in Unicode code points.
const (
	MaxText       = 8000
	MaxChoices    = 8
	MaxChoice     = 200
	MaxAnswerText = 4000
	// MaxBody is the most bytes of the body of a question.
	MaxBody = 64 << 10
)

// Reasons are the definition's waiting_reasons.
const (
	NeedsApproval = "needs_approval"
	NeedsLogin    = "needs_login"
	NeedsAnswer   = "needs_answer"
	NeedsAccess   = "needs_access"
)

// Reasons a harness may give.
var Reasons = []string{NeedsApproval, NeedsLogin, NeedsAnswer, NeedsAccess}

// ErrQuestion is a question that breaks a rule. It says nothing about it.
var ErrQuestion = errors.New("the question is not valid")

// Question is a checked question.
type Question struct {
	Reason  string
	Text    string
	Choices []string // nil: the person writes text
}

// Parse reads the body of POST /v1/ask.
func Parse(raw []byte) (Question, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return Question{}, ErrQuestion
	}
	o, ok := tree.(*strictjson.Object)
	if !ok {
		return Question{}, ErrQuestion
	}
	list, has := o.Values["choices"]
	keys := []string{"reason", "text"}
	if has {
		keys = append(keys, "choices")
	}
	if !o.HasExactKeys(keys...) {
		return Question{}, ErrQuestion
	}
	var q Question
	q.Reason, _ = o.Values["reason"].(string)
	q.Text, _ = o.Values["text"].(string)
	if !slices.Contains(Reasons, q.Reason) || !textOK(q.Text, MaxText) {
		return Question{}, ErrQuestion
	}
	if !has {
		q.Choices = defaults(q.Reason)
		return q, nil
	}
	items, ok := list.([]any)
	if !ok || len(items) < 1 || len(items) > MaxChoices {
		return Question{}, ErrQuestion
	}
	for _, it := range items {
		s, ok := it.(string)
		if !ok || !textOK(s, MaxChoice) || slices.Contains(q.Choices, s) {
			return Question{}, ErrQuestion
		}
		q.Choices = append(q.Choices, s)
	}
	return q, nil
}

func defaults(reason string) []string {
	switch reason {
	case NeedsApproval:
		return []string{"yes", "no"}
	case NeedsLogin, NeedsAccess:
		return []string{"done", "no"}
	}
	return nil
}

// textOK reports whether s has 1 to most characters and not only white space.
func textOK(s string, most int) bool {
	return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= most
}

func (q Question) same(p Question) bool {
	return q.Reason == p.Reason && q.Text == p.Text && slices.Equal(q.Choices, p.Choices)
}

// Reply is what a viewer answered: Choice for a question with choices, else Text.
type Reply struct {
	Choice *int64
	Text   *string
}

// Answer returns the text the harness gets, and false when the reply does not fit the question.
func (q Question) Answer(r Reply) (string, bool) {
	if q.Choices != nil {
		if r.Text != nil || r.Choice == nil || *r.Choice < 0 || *r.Choice >= int64(len(q.Choices)) {
			return "", false
		}
		return q.Choices[*r.Choice], true
	}
	if r.Choice != nil || r.Text == nil || !textOK(*r.Text, MaxAnswerText) {
		return "", false
	}
	return strings.TrimSpace(*r.Text), true
}
