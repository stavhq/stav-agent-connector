package strictjson

import (
	"strings"
	"testing"
)

func TestParseRefuses(t *testing.T) {
	for name, raw := range map[string]string{
		"duplicate key":        `{"a":1,"a":1}`,
		"nested duplicate key": `{"a":{"b":1,"b":2}}`,
		"trailing value":       `{} {}`,
		"not JSON":             `{"a":}`,
		"NaN":                  `NaN`,
		"invalid utf-8":        "\"\xff\"",
		"too deep":             strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1),
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth))); err != nil {
		t.Errorf("depth %d refused: %v", MaxDepth, err)
	}
}

func TestInt(t *testing.T) {
	for s, ok := range map[string]bool{"0": true, "-0": true, "12": true, "1.0": false, "1e2": false, "01": false, "99999999999999999999": true} {
		v, err := Parse([]byte(s))
		if err != nil {
			if ok {
				t.Errorf("%s: %v", s, err)
			}
			continue
		}
		if _, got := Int(v); got != ok {
			t.Errorf("%s: got %v", s, got)
		}
	}
	v, _ := Parse([]byte("9007199254740992"))
	if _, ok := Int64In(v, 0, MaxSafeInt); ok {
		t.Error("2^53 accepted as a safe int")
	}
}
