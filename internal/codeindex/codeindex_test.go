package codeindex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/definition"
)

func v1(t *testing.T) *definition.Definition {
	t.Helper()
	d, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestParse(t *testing.T) {
	raw := []byte(` {"repo": "demo", "files": {"b/w.py": 48, "a.md": 0}, "symbols": ["Wallet", "debit"]}` + "\n")
	x, err := Parse(raw, v1(t))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if x.SHA256() != hex.EncodeToString(sum[:]) {
		t.Error("the id is not the hash of the exact bytes")
	}
	if *x.Counts() != (bits.CodeCounts{Files: 2, Symbols: 2, Lines: 48}) {
		t.Errorf("counts %+v", *x.Counts())
	}
	for _, c := range []struct {
		kind, value string
		ok          bool
	}{
		{"file", "b/w.py", true}, {"file", "b/w.py:1", false}, {"file", "Wallet", false}, {"file", "", false},
		{"symbol", "Wallet", true}, {"symbol", "wallet", false}, {"symbol", "a.md", false},
		{"location", "b/w.py:1", true}, {"location", "b/w.py:48", true}, {"location", "b/w.py:49", false},
		{"location", "b/w.py:0", false}, {"location", "b/w.py:01", false}, {"location", "b/w.py:+1", false},
		{"location", "b/w.py: 1", false}, {"location", "b/w.py:1\n", false}, {"location", "b/w.py:١", false},
		{"location", "b/w.py:1_0", false}, {"location", "b/w.py:", false}, {"location", "b/w.py", false},
		{"location", "b/w.py:1:2", false}, {"location", "b/w.py:18446744073709551617", false},
		{"location", "a.md:1", false}, {"location", "c.py:1", false}, {"line", "b/w.py", false},
	} {
		if x.ValueOK(c.kind, c.value) != c.ok {
			t.Errorf("ValueOK(%q, %q) is not %v", c.kind, c.value, c.ok)
		}
	}
}

func TestNilIndex(t *testing.T) {
	var x *Index
	if x.Counts() != nil || x.SHA256() != "" || x.ValueOK("file", "a") || x.ValueOK("symbol", "a") || x.ValueOK("location", "a:1") {
		t.Error("a nil index holds something")
	}
}

// The limits on files and symbols, too large for the shared vectors file.
func TestMaxItems(t *testing.T) {
	build := func(files, symbols int) []byte {
		var f, s []string
		for i := range files {
			f = append(f, fmt.Sprintf(`"f%d":1`, i))
		}
		for i := range symbols {
			s = append(s, fmt.Sprintf(`"s%06d"`, i))
		}
		return []byte(`{"repo":"","files":{` + strings.Join(f, ",") + `},"symbols":[` + strings.Join(s, ",") + `]}`)
	}
	if x, err := Parse(build(20000, 100000), v1(t)); err != nil || x.Counts().Files != 20000 || x.Counts().Symbols != 100000 {
		t.Fatalf("the largest index was refused: %v", err)
	}
	if _, err := Parse(build(20001, 0), v1(t)); !errors.Is(err, ErrInvalid) {
		t.Error("20001 files accepted")
	}
	if _, err := Parse(build(0, 100001), v1(t)); !errors.Is(err, ErrInvalid) {
		t.Error("100001 symbols accepted")
	}
}
