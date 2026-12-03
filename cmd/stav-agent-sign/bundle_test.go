package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/definitions"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// ceremony makes three keys and a directory of signed files, as the first key ceremony does.
type ceremony struct {
	t                         *testing.T
	dir, signed               string
	rootSeed, defSeed, revKey string
	rootPub, defPub, revPub   string
}

func newCeremony(t *testing.T) *ceremony {
	c := &ceremony{t: t, dir: t.TempDir()}
	c.signed = filepath.Join(c.dir, "signed")
	if err := os.Mkdir(c.signed, 0o755); err != nil {
		t.Fatal(err)
	}
	c.rootSeed, c.rootPub = newKey(t, c.dir, "root")
	c.defSeed, c.defPub = newKey(t, c.dir, "def")
	c.revKey, c.revPub = newKey(t, c.dir, "rev")
	c.keyList("1", c.revPub)
	c.sign("sign-definition", c.defSeed, "def-1", string(definitions.V1), "definition-1.json")
	c.withdraw(`[]`)
	return c
}

func (c *ceremony) sign(command, seed, keyID, payload, name string) {
	c.t.Helper()
	in, out := write(c.t, filepath.Join(c.dir, name+".payload"), payload), filepath.Join(c.signed, name)
	os.Remove(out)
	if code, _, e := runCmd(c.t, command, "-key", seed, "-key-id", keyID, "-in", in, "-out", out); code != 0 {
		c.t.Fatalf("%s: %s", command, e)
	}
}

func (c *ceremony) keyList(seq, revPub string) {
	c.t.Helper()
	c.sign("sign-keylist", c.rootSeed, "root", `{"format":"stav-agent-keylist","seq":`+seq+`,"issued_at":"2026-12-02T10:00:00Z","keys":[`+
		`{"id":"def-1","role":"definition","public_key":"`+c.defPub+`"},{"id":"rev-`+seq+`","role":"revocation","public_key":"`+revPub+`"}]}`, "keylist.json")
}

func (c *ceremony) withdraw(list string) { write(c.t, filepath.Join(c.signed, "withdrawn.json"), list) }

// bundle runs the command and returns the file's bytes, or the error text.
func (c *ceremony) bundle(now string, args ...string) ([]byte, string) {
	c.t.Helper()
	out := filepath.Join(c.t.TempDir(), "bundle.json")
	all := append([]string{"bundle", "-root", c.rootPub, "-signed", c.signed, "-key", c.revKey, "-now", now, "-out", out}, args...)
	code, stdout, errOut := runCmd(c.t, all...)
	raw, err := os.ReadFile(out)
	if (code == 0) != (err == nil) {
		c.t.Fatalf("exit %d, file: %v", code, err)
	}
	if seed, _ := os.ReadFile(c.revKey); strings.Contains(stdout+errOut+string(raw), strings.TrimSpace(string(seed))) {
		c.t.Fatal("the seed is in the output")
	}
	return raw, errOut
}

// reader remembers what it took, as a connector does.
type reader struct {
	c       *ceremony
	kl, rev *trust.Seen
}

func (r *reader) read(raw []byte, now string) (*trust.Bundle, error) {
	r.c.t.Helper()
	pub, _ := trust.DecodeBase64(r.c.rootPub)
	at, _ := time.Parse(trust.TimeLayout, now)
	def, err := definition.V1()
	if err != nil {
		r.c.t.Fatal(err)
	}
	b, err := trust.VerifyBundle(raw, []ed25519.PublicKey{pub}, at, r.kl, r.rev, map[string]string{"1": def.SHA256()})
	if err == nil {
		kl, rev := b.KeyList.Seen(), b.Revocation.Seen()
		r.kl, r.rev = &kl, &rev
	}
	return b, err
}

// A first run, a renewal, a run after the last list expired, a replaced key and a withdrawal: the
// same command each time, and a reader that saw every earlier bundle takes each new one.
func TestBundleThroughItsLife(t *testing.T) {
	c := newCeremony(t)
	r := &reader{c: c}
	take := func(now string, want error) *trust.Bundle {
		t.Helper()
		raw, errOut := c.bundle(now)
		if raw == nil {
			t.Fatal(errOut)
		}
		b, err := r.read(raw, now)
		if err != nil || !errors.Is(b.Definitions["1"], want) {
			t.Fatalf("%s: %v %+v", now, err, b)
		}
		return b
	}
	b := take("2026-12-07T06:00:00Z", nil)
	if b.Revocation.ExpiresAt.Sub(b.Revocation.IssuedAt) != 14*24*time.Hour || b.Revocation.Seq != uint64(b.Revocation.IssuedAt.Unix()) {
		t.Fatalf("%+v", b.Revocation)
	}
	first, _ := c.bundle("2026-12-07T06:00:00Z")
	take("2026-12-10T06:00:00Z", nil)
	if _, err := r.read(first, "2026-12-10T06:00:00Z"); !errors.Is(err, trust.ErrSeqOlder) {
		t.Errorf("the older bundle: %v", err)
	}
	take("2027-02-01T06:00:00Z", nil) // weeks after the last one expired

	oldKey := c.revKey
	c.revKey, c.revPub = newKey(t, c.dir, "rev2")
	if _, errOut := c.bundle("2027-02-02T06:00:00Z"); !strings.Contains(errOut, "not a revocation key") {
		t.Errorf("a new key before its key list: %s", errOut)
	}
	c.keyList("2", c.revPub)
	if b := take("2027-02-02T06:00:00Z", nil); b.KeyList.Seq != 2 {
		t.Errorf("%+v", b.KeyList)
	}
	if _, errOut := c.bundle("2027-02-02T07:00:00Z", "-key", oldKey); !strings.Contains(errOut, "not a revocation key") {
		t.Errorf("the replaced key: %s", errOut)
	}

	c.withdraw(`["1"]`)
	take("2027-02-03T06:00:00Z", trust.ErrWithdrawn)
	c.withdraw(`[]`) // taking it out again brings nothing back for a reader that saw it
	take("2027-02-04T06:00:00Z", trust.ErrWithdrawn)
}

func TestBundleRefuses(t *testing.T) {
	const now = "2026-12-07T06:00:00Z"
	for name, tc := range map[string]struct {
		spoil func(*ceremony)
		want  string
	}{
		"withdraws a version nobody signed": {func(c *ceremony) { c.withdraw(`["v1"]`) }, "no definition-v1.json"},
		"withdraws a number":                {func(c *ceremony) { c.withdraw(`[1]`) }, "is a string"},
		"withdraws one twice":               {func(c *ceremony) { c.withdraw(`["1","1"]`) }, "once"},
		"withdrawn is not a list":           {func(c *ceremony) { c.withdraw(`{}`) }, "not a JSON list"},
		"withdrawn is not JSON":             {func(c *ceremony) { c.withdraw(``) }, "not a JSON list"},
		"no withdrawn file":                 {func(c *ceremony) { os.Remove(filepath.Join(c.signed, "withdrawn.json")) }, "withdrawn.json"},
		"no key list":                       {func(c *ceremony) { os.Remove(filepath.Join(c.signed, "keylist.json")) }, "keylist.json"},
		"no definition 1":                   {func(c *ceremony) { os.Remove(filepath.Join(c.signed, "definition-1.json")) }, "missing"},
		"another root":                      {func(c *ceremony) { _, c.rootPub = newKey(t, c.dir, "other") }, "bad_signature"},
		"the definition key signs the list": {func(c *ceremony) { c.revKey = c.defSeed }, "not a revocation key"},
		"definition 1 with other bytes": {func(c *ceremony) {
			c.sign("sign-definition", c.defSeed, "def-1", string(definitions.V1)+"\n", "definition-1.json")
		}, "other_bytes"},
		"definition 2 signed by another key": {func(c *ceremony) {
			c.sign("sign-definition", c.rootSeed, "def-1", strings.Replace(string(definitions.V1), `"version": "1"`, `"version": "2"`, 1), "definition-2.json")
		}, "definition 2: bad_signature"},
		"definition 2 holds version 1": {func(c *ceremony) {
			c.sign("sign-definition", c.defSeed, "def-1", string(definitions.V1), "definition-2.json")
		}, "version_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCeremony(t)
			tc.spoil(c)
			if raw, errOut := c.bundle(now); raw != nil || !strings.Contains(errOut, tc.want) {
				t.Errorf("got %q, want %q", errOut, tc.want)
			}
		})
	}
	c := newCeremony(t)
	if code, _, errOut := runCmd(t, "bundle", "-signed", c.signed, "-key", c.revKey, "-out", filepath.Join(c.dir, "b.json"), "-root", "AAAA"); code != 1 || !strings.Contains(errOut, "32-byte public key") {
		t.Errorf("a bad root: %s", errOut)
	}
}
