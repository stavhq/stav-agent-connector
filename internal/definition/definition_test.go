package definition

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/definitions"
)

func TestV1Parses(t *testing.T) {
	d, err := V1()
	if err != nil {
		t.Fatal(err)
	}
	if d.Version != "1" || d.Protocol != 3 {
		t.Fatalf("version %q protocol %d", d.Version, d.Protocol)
	}
	if got := len(d.AllowedAccessCodes()); got != 32 {
		t.Fatalf("allowed access codes: got %d, want 32", got)
	}
	if got := len(d.AccessCodes); got != 45 {
		t.Fatalf("access codes: got %d, want 45", got)
	}
	sum := sha256.Sum256(definitions.V1)
	if d.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("SHA256 is not the hash of the exact bytes")
	}
	if !bytes.Equal(d.Raw(), definitions.V1) {
		t.Fatal("Raw differs from the file")
	}
	if !d.FieldNameOK("refill_seen") || d.FieldNameOK("Refill") || d.FieldNameOK("a\n") {
		t.Fatal("field name pattern")
	}
	for path, ok := range map[string]bool{
		"billing/wallet.py": true, "src/app/(admin)/[id]/[...slug]/page.tsx": true, "(..)x/y.tsx": true, "a..b": true,
		"a/../b": false, "..": false, "../a": false, "a/..": false, "a:b": false, "a b": false, `a\b`: false, "å": false, "": false,
	} {
		if d.CodeFileOK(path) != ok {
			t.Errorf("CodeFileOK(%q) is not %v", path, ok)
		}
	}
}

func mutate(t *testing.T, old, new string) []byte {
	t.Helper()
	s := string(definitions.V1)
	if !strings.Contains(s, old) {
		t.Fatalf("test setup: %q not in v1.json", old)
	}
	return []byte(strings.Replace(s, old, new, 1))
}

func TestParseRefuses(t *testing.T) {
	cases := map[string][]byte{
		"extra top-level key": mutate(t, `"version": "1",`, `"version": "1", "extra": 1,`),
		"missing key":         mutate(t, `"protocol": 3,`, ``),
		"duplicate key":       mutate(t, `"version": "1",`, `"version": "1", "version": "1",`),
		"case-folded key":     mutate(t, `"protocol": 3,`, `"Protocol": 3,`),
		"null":                mutate(t, `"protocol": 3,`, `"protocol": null,`),
		"float":               mutate(t, `"protocol": 3,`, `"protocol": 3.0,`),
		"wrong protocol":      mutate(t, `"protocol": 3,`, `"protocol": 2,`),
		"wrong format":        mutate(t, `"format": "stav-agent-definition"`, `"format": "x"`),
		"version not digits":  mutate(t, `"version": "1"`, `"version": "v1"`),
		"extra field type":    mutate(t, `"bool": {"keys": [], "values": "2"},`, `"bool": {"keys": [], "values": "2"}, "text": {"keys": [], "values": "2"},`),
		"repeated access":     mutate(t, `{"code": "git.read", "forbidden": false},`, `{"code": "git.read", "forbidden": false}, {"code": "git.read", "forbidden": true},`),
		"forbidden not bool":  mutate(t, `{"code": "git.read", "forbidden": false}`, `{"code": "git.read", "forbidden": 0}`),
		"three waits":         mutate(t, `"max_per_task": 2`, `"max_per_task": 3`),
		"edges not rising":    mutate(t, `[30, 60, 120, 300]`, `[30, 60, 60, 300]`),
		"view not rising":     mutate(t, `"sub_agents": [0, 1, 2]`, `"sub_agents": [0, 2, 1]`),
		"no budget reason":    mutate(t, `"needs_approval", "budget", "refused"`, `"needs_approval", "refused"`),
		"max_fields mismatch": mutate(t, `"max_fields": 32`, `"max_fields": 31`),
		"unanchored pattern":  mutate(t, `"symbol_pattern": "^[A-Za-z_$][A-Za-z0-9_$]{0,199}$"`, `"symbol_pattern": "[A-Za-z_]"`),
		"escape in pattern":   mutate(t, `"symbol_pattern": "^[A-Za-z_$][A-Za-z0-9_$]{0,199}$"`, `"symbol_pattern": "^\\\\w{1,80}$"`),
		"group in pattern":    mutate(t, `"symbol_pattern": "^[A-Za-z_$][A-Za-z0-9_$]{0,199}$"`, `"symbol_pattern": "^(a|b)$"`),
		"trailing data":       append(append([]byte{}, definitions.V1...), []byte(" {}")...),
		"invalid utf-8":       mutate(t, `"Only fixed fields cross.`, "\"Only fixed \xff fields cross."),
	}
	for name, raw := range cases {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
