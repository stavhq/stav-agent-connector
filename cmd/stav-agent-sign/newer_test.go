package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/trust"
)

func TestNewer(t *testing.T) {
	c := newCeremony(t)
	make := func(now string) []byte {
		t.Helper()
		raw, errOut := c.bundle(now)
		if raw == nil {
			t.Fatal(errOut)
		}
		return raw
	}
	// check wants the start of the one line, on stdout when the new bundle may go out.
	check := func(name string, raw, published []byte, ok bool, want string) {
		t.Helper()
		dir := t.TempDir()
		old := filepath.Join(dir, "published")
		if published != nil {
			write(t, old, string(published))
		}
		code, stdout, errOut := runCmd(t, "newer", "-root", c.rootPub, "-new", write(t, filepath.Join(dir, "new"), string(raw)), "-published", old)
		if (code == 0) != ok || !strings.Contains(stdout+errOut, want) || strings.HasPrefix(stdout, "warning:") != strings.HasPrefix(want, "warning:") {
			t.Errorf("%s: exit %d, %q %q", name, code, stdout, errOut)
		}
	}

	first, second := make("2026-12-07T06:00:00Z"), make("2026-12-10T06:00:00Z")
	check("a renewal", second, first, true, "newer:")
	check("the same", first, first, false, "not newer")
	check("an older one", first, second, false, "not newer")
	check("weeks after the last one ran out", make("2027-03-01T06:00:00Z"), first, true, "newer:")
	check("the new one is damaged", []byte("{}"), first, false, "does not verify")

	// What no reader takes cannot hold a new list back.
	check("nothing there", second, nil, true, "warning: no bundle")
	for _, junk := range []string{"", "x", "{}", "null", `{"revocation":1}`} {
		check("junk "+junk, second, []byte(junk), true, "warning: the published file")
	}
	other := newCeremony(t)
	other.keyList("9007199254740991", other.revPub)
	raw, _ := other.bundle("2026-12-12T06:00:00Z")
	check("another root with the highest number", second, raw, true, "warning: the published file")

	// A withdrawal stays.
	c.withdraw(`["1"]`)
	gone := make("2026-12-14T06:00:00Z")
	check("a withdrawal", gone, second, true, "newer:")
	c.withdraw(`[]`)
	check("it is taken out", make("2026-12-17T06:00:00Z"), gone, false, `"1" was withdrawn`)

	// A leaked revocation key withdraws a version that does not exist. A new key list gets past it.
	priv, err := readSeed(c.revKey, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		KeyList string `json:"keylist"`
	}
	if err := json.Unmarshal(second, &b); err != nil {
		t.Fatal(err)
	}
	leak := func(seq string) []byte {
		return trust.BuildBundle([]byte(b.KeyList), trust.Sign(trust.ContextRevocation, "rev-1", priv, []byte(
			`{"format":"stav-agent-revocation","seq":`+seq+`,"issued_at":"2026-12-18T06:00:00Z","expires_at":"2026-12-30T06:00:00Z","withdrawn":["2"]}`)), nil)
	}
	leaked := leak("9007199254740991")
	check("the old key list", make("2026-12-21T06:00:00Z"), leaked, false, "not newer")
	check("the old key list, a low number", make("2026-12-21T06:00:00Z"), leak("7"), false, "has leaked")
	c.revKey, c.revPub = newKey(t, c.dir, "rev2")
	c.keyList("2", c.revPub)
	after := make("2026-12-21T06:00:00Z")
	check("the new key list", after, leaked, true, `warning: "2" was withdrawn`)
	check("a new key list does not bring definition 1 back", after, gone, false, `"1" was withdrawn`)
}
