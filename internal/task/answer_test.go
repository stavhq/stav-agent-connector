package task

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/definition"
)

func form(t *testing.T) bits.Form {
	t.Helper()
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	f, err := bits.CheckForm([]byte(`{"seen":{"type":"bool"},"n":{"type":"int","min":0,"max":9,"nullable":true}}`), def, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestReadAnswer(t *testing.T) {
	f := form(t)
	const good = `{"outcome":"done","fields":{"seen":true,"n":3},"report":"r"}`
	for name, c := range map[string]struct{ out, code, want string }{
		"plain":                       {good, "", `{"seen":true,"n":3}`},
		"after words and a fence":     {"I looked {at it}.\n```json\n" + good + "\n```\nBye {", "", `{"seen":true,"n":3}`},
		"the last one counts":         {`{"outcome":"done","fields":{"seen":false,"n":null}} ` + good, "", `{"seen":true,"n":3}`},
		"a later object without it":   {good + ` {"usage":{"tokens":4}}`, "", `{"seen":true,"n":3}`},
		"not one inside another":      {good + ` {"note":{"outcome":"cannot","reason":"refused"}}`, "", `{"seen":true,"n":3}`},
		"cannot":                      {`{"outcome":"cannot","reason":"unclear","report":"r"}`, "", "unclear/"},
		"cannot, with the code":       {`{"outcome":"cannot","reason":"no_access","missing":"postgres.read"}`, "", "no_access/postgres.read"},
		"a missing not on the list":   {`{"outcome":"cannot","reason":"no_access","missing":"the billing database of Acme"}`, "", "no_access/"},
		"a forbidden missing":         {`{"outcome":"cannot","reason":"no_access","missing":"slack.write"}`, "", "no_access/"},
		"nothing":                     {"", codeNotJSON, ""},
		"no outcome":                  {`{"fields":{"seen":true,"n":3}}`, codeNotJSON, ""},
		"cut off":                     {good[:len(good)-3], codeNotJSON, ""},
		"a field too many":            {`{"outcome":"done","fields":{"seen":true,"n":3,"x":1}}`, codeInvalid, ""},
		"a field too few":             {`{"outcome":"done","fields":{"seen":true}}`, codeInvalid, ""},
		"a value out of range":        {`{"outcome":"done","fields":{"seen":true,"n":10}}`, codeInvalid, ""},
		"words for a value":           {`{"outcome":"done","fields":{"seen":"yes","n":1}}`, codeInvalid, ""},
		"another key":                 {`{"outcome":"done","fields":{"seen":true,"n":3},"note":"x"}`, codeInvalid, ""},
		"a key twice":                 {`{"outcome":"done","fields":{"seen":true,"n":3},"fields":{"seen":false,"n":3}}`, codeInvalid, ""},
		"done with a reason":          {`{"outcome":"done","fields":{"seen":true,"n":3},"reason":"refused"}`, codeInvalid, ""},
		"cannot with fields":          {`{"outcome":"cannot","reason":"refused","fields":{"seen":true,"n":3}}`, codeInvalid, ""},
		"a reason that is not theirs": {`{"outcome":"cannot","reason":"budget"}`, codeInvalid, ""},
		"missing with another reason": {`{"outcome":"cannot","reason":"refused","missing":"postgres.read"}`, codeInvalid, ""},
		"another outcome":             {`{"outcome":"maybe"}`, codeInvalid, ""},
		"a report that is not text":   {`{"outcome":"done","fields":{"seen":true,"n":3},"report":{}}`, codeInvalid, ""},
	} {
		r, code := readAnswer(c.out, f, nil)
		got := ""
		if code == "" && r.done {
			b, _ := json.Marshal(r.fields)
			got = string(b)
		} else if code == "" {
			got = r.reason + "/" + r.missing
		}
		if code != c.code || got != c.want {
			t.Errorf("%s: %q %q, want %q %q", name, code, got, c.code, c.want)
		}
	}
}

func TestAnAnswerMadeToBeSlowIsNot(t *testing.T) {
	begin := time.Now()
	readAnswer(strings.Repeat(`{"a":`, 200_000), form(t), nil)
	if _, code := readAnswer(strings.Repeat(`{`, 1<<20)+`{"outcome":"cannot","reason":"unclear"}`, form(t), nil); code != "" {
		t.Fatal("an answer after many brackets is not found")
	}
	if d := time.Since(begin); d > 20*time.Second {
		t.Fatal(d)
	}
}
