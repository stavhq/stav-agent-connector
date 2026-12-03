package answer

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/definition"
)

func TestValidateFields(t *testing.T) {
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	idx, err := codeindex.Parse([]byte(`{"repo":"r","files":{"a.py":3},"symbols":["debit"]}`), def)
	if err != nil {
		t.Fatal(err)
	}
	form, err := bits.CheckForm([]byte(`{"z":{"type":"bool"},"n":{"type":"int","min":-2,"max":2},
		"e":{"type":"enum","values":["x","y"],"nullable":true},"c":{"type":"code","kind":"location"}}`), def, idx.Counts())
	if err != nil {
		t.Fatal(err)
	}

	// Written in form order, whatever order the harness used, with each value one way only.
	f, err := ValidateFields([]byte(`{"c":"a.py:3","e":null, "n":-0,"z":true}`), form, idx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(f)
	if err != nil || string(b) != `{"z":true,"n":0,"e":null,"c":"a.py:3"}` || f.Empty() {
		t.Fatalf("%s %v", b, err)
	}

	good := `{"z":true,"n":1,"e":"x","c":"a.py:1"}`
	for name, raw := range map[string]string{
		"text in a bool":       strings.Replace(good, `true`, `"secret"`, 1),
		"int out of range":     strings.Replace(good, `1,`, `3,`, 1),
		"int with a fraction":  strings.Replace(good, `1,`, `1.0,`, 1),
		"not in the enum":      strings.Replace(good, `"x"`, `"secret"`, 1),
		"null, not nullable":   strings.Replace(good, `true`, `null`, 1),
		"not in the index":     strings.Replace(good, `a.py:1`, `a.py:4`, 1),
		"extra field":          strings.Replace(good, `{`, `{"note":"secret",`, 1),
		"missing field":        `{"z":true,"n":1,"e":"x"}`,
		"another field's name": strings.Replace(good, `"c"`, `"d"`, 1),
		"key given twice":      strings.Replace(good, `{`, `{"z":true,`, 1),
		"not an object":        `[true]`,
		"not JSON":             good + good,
	} {
		_, err := ValidateFields([]byte(raw), form, idx)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error quotes the answer", name)
		}
	}
	if _, err := ValidateFields([]byte(good), form, nil); err == nil {
		t.Error("a code value was accepted with no index")
	}
	if _, err := ValidateFields([]byte(`{}`), nil, idx); err == nil {
		t.Error("an empty form was accepted")
	}
}
