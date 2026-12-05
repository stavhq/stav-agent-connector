package access

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/definition"
)

func set(t *testing.T, tools string) Set {
	t.Helper()
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	s, err := FromTools([]byte(`{"tools":[`+tools+`]}`), def)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestClassify(t *testing.T) {
	const unclassified = "?"
	for _, c := range []struct{ system, readOnly, want string }{
		{"postgres", "true", "postgres.read"},
		{"postgres", "false", "postgres.write"},
		{"postgres", `"true"`, "postgres.write"}, // only exactly true
		{"postgres", "null", "postgres.write"},
		{"postgres", "1", "postgres.write"},
		{"shell", "true", "shell.exec"},
		{"shell", "false", "shell.exec"},
		{"logs", "true", "logs.read"},
		{"logs", "false", unclassified}, // never a read code for a tool that may write
		{"email", "true", "email.read"},
		{"email", "false", "email.send"},
		{"web", "true", "web.fetch"},
		{"stav", "true", "stav.admin"},
		{"github", "false", "github.write"},
		{"ssh", "true", unclassified},
		{"Postgres", "true", unclassified},
		{"postgres.read", "true", unclassified},
		{"", "true", unclassified},
	} {
		s := set(t, fmt.Sprintf(`{"name":"x","system":%q,"read_only":%s}`, c.system, c.readOnly))
		got := unclassified
		if all := append(slices.Clone(s.Codes), s.Forbidden...); len(all) == 1 && s.Unclassified == 0 {
			got = all[0]
		}
		if got != c.want {
			t.Errorf("%s read_only=%s: got %s, want %s", c.system, c.readOnly, got, c.want)
		}
	}
}

func TestAToolThatAsksAPerson(t *testing.T) {
	for _, readOnly := range []string{"true", "false", "null"} {
		s := set(t, `{"name":"ask","system":"person","read_only":`+readOnly+`},{"name":"q","system":"git","read_only":true}`)
		if s.Unclassified != 0 || len(s.Forbidden) != 0 || !slices.Equal(s.Codes, []string{"git.read"}) {
			t.Errorf("read_only=%s: %+v", readOnly, s)
		}
	}
	if s := set(t, `{"name":"ask","system":"person"},{"name":"","system":"person","read_only":true},{"name":"ask","system":"Person","read_only":true}`); s.Unclassified != 3 {
		t.Errorf("%+v", s)
	}
}

func TestForbiddenAndBadTools(t *testing.T) {
	if s := set(t, `{"name":"a","system":"web","read_only":true},{"name":"b","system":"github","read_only":false}`); !slices.Equal(s.Forbidden, []string{"github.write", "web.fetch"}) || len(s.Codes) != 0 {
		t.Fatalf("%+v", s)
	}
	if s := set(t, `"x",{"name":"a"},{"name":"a","system":"git","read_only":true,"more":1},{"name":"","system":"git","read_only":true}`); s.Unclassified != 4 {
		t.Fatalf("%+v", s)
	}
	def, _ := definition.V1()
	for _, raw := range []string{``, `[]`, `{}`, `{"tools":null}`, `{"tools":[],"tools":[]}`, `{"tools":[{"name":"a","system":"git","system":"web","read_only":true}]}`} {
		if _, err := FromTools([]byte(raw), def); err == nil {
			t.Errorf("%s: accepted", raw)
		}
	}
}

func TestUnionAddsAndNeverRemoves(t *testing.T) {
	def, _ := definition.V1()
	s := set(t, `{"name":"a","system":"postgres","read_only":true}`).With(def, "git.read", "postgres.read")
	if !slices.Equal(s.Codes, []string{"git.read", "postgres.read"}) {
		t.Fatalf("%+v", s)
	}
	if s.Lacks([]string{"git.read"}) != "" || s.Lacks([]string{"git.read", "logs.read"}) != "logs.read" {
		t.Fatal("Lacks")
	}
}
