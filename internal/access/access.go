// Package access makes an access code from each tool the harness says it has (HARNESS.md § GET
// /v1/tools). Plain code decides, from the definition's closed list; the harness never names a
// code itself.
package access

import (
	"errors"
	"slices"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// ErrTools is a tool list that could not be read.
var ErrTools = errors.New("the runner's tool list is not valid")

// Set is what an agent can reach.
type Set struct {
	// Codes are the allowed codes, sorted, no repeats.
	Codes []string
	// Forbidden are the forbidden codes, sorted, no repeats. Not empty: the agent may not be online.
	Forbidden []string
	// Unclassified is how many tools have no code. Not 0: the agent may not be online.
	Unclassified int
}

// FromTools reads the answer of GET /v1/tools. A tool that cannot be read is unclassified, so it
// keeps the agent offline rather than going unseen.
func FromTools(raw []byte, def *definition.Definition) (Set, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return Set{}, ErrTools
	}
	o, ok := tree.(*strictjson.Object)
	if !ok || !o.HasExactKeys("tools") {
		return Set{}, ErrTools
	}
	tools, ok := o.Values["tools"].([]any)
	if !ok {
		return Set{}, ErrTools
	}
	var s Set
	for _, v := range tools {
		code, ok := classify(v, def)
		if !ok {
			s.Unclassified++
			continue
		}
		if code != "" {
			s.add(def, code)
		}
	}
	s.sort()
	return s, nil
}

// person is the system of a tool that only asks a person through the connector. It reaches nothing.
const person = "person"

// classify returns a tool's access code, "" for one that needs none, and false for one it cannot place.
func classify(tool any, def *definition.Definition) (string, bool) {
	t, ok := tool.(*strictjson.Object)
	if !ok || !t.HasExactKeys("name", "system", "read_only") {
		return "", false
	}
	name, ok1 := t.Values["name"].(string)
	system, ok2 := t.Values["system"].(string)
	if !ok1 || !ok2 || name == "" || system == "" {
		return "", false
	}
	if system == person {
		return "", true
	}
	if t.Values["read_only"] == true {
		if _, has := def.AccessCode(system + ".read"); has {
			return system + ".read", true
		}
	}
	if _, has := def.AccessCode(system + ".write"); has {
		return system + ".write", true
	}
	// A tool that may change things is never a `.read`, so a system with nothing else (logs, git)
	// has no code for it.
	var other []string
	allForbidden := true
	for _, a := range def.AccessCodes {
		if sys, rest, _ := strings.Cut(a.Code, "."); sys == system && rest != "read" {
			other = append(other, a.Code)
			allForbidden = allForbidden && a.Forbidden
		}
	}
	// With several, any forbidden one gives the same answer: the agent stays offline.
	if len(other) == 1 || len(other) > 1 && allForbidden {
		return other[0], true
	}
	return "", false
}

// With adds codes to s and returns the union. It never removes one.
func (s Set) With(def *definition.Definition, codes ...string) Set {
	out := Set{Codes: slices.Clone(s.Codes), Forbidden: slices.Clone(s.Forbidden), Unclassified: s.Unclassified}
	for _, c := range codes {
		out.add(def, c)
	}
	out.sort()
	return out
}

func (s *Set) add(def *definition.Definition, code string) {
	if a, ok := def.AccessCode(code); !ok || a.Forbidden {
		s.Forbidden = append(s.Forbidden, code)
		return
	}
	s.Codes = append(s.Codes, code)
}

func (s *Set) sort() {
	slices.Sort(s.Codes)
	s.Codes = slices.Compact(s.Codes)
	slices.Sort(s.Forbidden)
	s.Forbidden = slices.Compact(s.Forbidden)
}

// Lacks returns the first of needs the agent does not have, or "".
func (s Set) Lacks(needs []string) string {
	for _, n := range needs {
		if !slices.Contains(s.Codes, n) {
			return n
		}
	}
	return ""
}
