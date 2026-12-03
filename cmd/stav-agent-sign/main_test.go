package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/definitions"
)

func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func newKey(t *testing.T, dir, name string) (seedPath, pub string) {
	t.Helper()
	seedPath = filepath.Join(dir, name+".seed")
	code, out, errOut := runCmd(t, "keygen", "-out", seedPath)
	if code != 0 {
		t.Fatalf("keygen: %d %s", code, errOut)
	}
	pub = strings.TrimSpace(out)
	return seedPath, pub
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	seedPath, pub := newKey(t, dir, "k")
	info, err := os.Stat(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("seed file mode %o, want 600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(seedPath)
	seed := strings.TrimSpace(string(raw))
	if b, err := base64.StdEncoding.DecodeString(seed); err != nil || len(b) != 32 {
		t.Fatal("seed file is not 32 bytes of base64")
	}
	if b, err := base64.StdEncoding.DecodeString(pub); err != nil || len(b) != 32 {
		t.Fatalf("printed %q, want only a public key", pub)
	}
	if strings.Contains(pub, seed) {
		t.Fatal("keygen printed the seed")
	}
	// Never overwrites.
	if code, _, _ := runCmd(t, "keygen", "-out", seedPath); code == 0 {
		t.Fatal("keygen overwrote a seed file")
	}
	raw2, _ := os.ReadFile(seedPath)
	if !bytes.Equal(raw, raw2) {
		t.Fatal("seed file changed")
	}
}

func write(t *testing.T, path, s string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSignAndVerifyChain(t *testing.T) {
	dir := t.TempDir()
	rootSeed, rootPub := newKey(t, dir, "root")
	defSeed, defPub := newKey(t, dir, "def")
	revSeed, revPub := newKey(t, dir, "rev")
	_, otherPub := newKey(t, dir, "other")

	kl := write(t, filepath.Join(dir, "keylist.json"), `{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-12-02T10:00:00Z","keys":[`+
		`{"id":"def-1","role":"definition","public_key":"`+defPub+`"},{"id":"rev-1","role":"revocation","public_key":"`+revPub+`"}]}`)
	rev := write(t, filepath.Join(dir, "revocation.json"), `{"format":"stav-agent-revocation","seq":1,"issued_at":"2026-12-02T10:00:00Z","expires_at":"2026-12-16T10:00:00Z","withdrawn":[]}`)
	def := write(t, filepath.Join(dir, "v1.json"), string(definitions.V1))

	steps := [][]string{
		{"sign-keylist", "-key", rootSeed, "-in", kl, "-out", filepath.Join(dir, "keylist.env")},
		{"sign-revocation", "-key", revSeed, "-key-id", "rev-1", "-in", rev, "-out", filepath.Join(dir, "revocation.env")},
		{"sign-definition", "-key", defSeed, "-key-id", "def-1", "-in", def, "-out", filepath.Join(dir, "v1.env")},
	}
	for _, s := range steps {
		if code, _, errOut := runCmd(t, s...); code != 0 {
			t.Fatalf("%v: %s", s, errOut)
		}
	}
	args := func(root, now string) []string {
		return []string{"verify", "-root", root, "-keylist", filepath.Join(dir, "keylist.env"),
			"-revocation", filepath.Join(dir, "revocation.env"), "-definition", filepath.Join(dir, "v1.env"), "-now", now}
	}
	code, out, errOut := runCmd(t, args(rootPub, "2026-12-03T00:00:00Z")...)
	if code != 0 || !strings.Contains(out, "definition: ok, version 1") {
		t.Fatalf("verify: %d %s %s", code, out, errOut)
	}
	if code, _, errOut := runCmd(t, args(otherPub, "2026-12-03T00:00:00Z")...); code == 0 || !strings.Contains(errOut, "bad_signature") {
		t.Fatalf("verify with another root: %d %s", code, errOut)
	}
	if code, _, errOut := runCmd(t, args(rootPub, "2026-12-16T10:00:00Z")...); code == 0 || !strings.Contains(errOut, "expired") {
		t.Fatalf("verify at expiry: %d %s", code, errOut)
	}
	// Output never holds a seed.
	for _, seedPath := range []string{rootSeed, defSeed, revSeed} {
		raw, _ := os.ReadFile(seedPath)
		if strings.Contains(out+errOut, strings.TrimSpace(string(raw))) {
			t.Fatal("a seed was printed")
		}
	}
}

func TestSignRefuses(t *testing.T) {
	dir := t.TempDir()
	seed, _ := newKey(t, dir, "k")
	good := write(t, filepath.Join(dir, "rev.json"), `{"format":"stav-agent-revocation","seq":1,"issued_at":"2026-12-02T10:00:00Z","expires_at":"2026-12-16T10:00:00Z","withdrawn":[]}`)
	bad := write(t, filepath.Join(dir, "bad.json"), `{"format":"stav-agent-revocation","seq":1,"seq":1}`)
	badDef := write(t, filepath.Join(dir, "baddef.json"), `{"format":"stav-agent-definition","version":"1"}`)
	cases := map[string][]string{
		"keylist with another key id": {"sign-keylist", "-key", seed, "-key-id", "def-1", "-in", good, "-out", filepath.Join(dir, "a.env")},
		"broken payload":              {"sign-revocation", "-key", seed, "-key-id", "rev-1", "-in", bad, "-out", filepath.Join(dir, "b.env")},
		"incomplete definition":       {"sign-definition", "-key", seed, "-key-id", "def-1", "-in", badDef, "-out", filepath.Join(dir, "c.env")},
		"root key id for revocation":  {"sign-revocation", "-key", seed, "-key-id", "root", "-in", good, "-out", filepath.Join(dir, "d.env")},
		"bad key id":                  {"sign-revocation", "-key", seed, "-key-id", "Rev 1", "-in", good, "-out", filepath.Join(dir, "e.env")},
		"missing flags":               {"sign-revocation", "-key", seed},
		"unknown command":             {"sign"},
	}
	for name, args := range cases {
		if code, _, _ := runCmd(t, args...); code == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// The envelope file is never overwritten.
	out := filepath.Join(dir, "rev.env")
	if code, _, errOut := runCmd(t, "sign-revocation", "-key", seed, "-key-id", "rev-1", "-in", good, "-out", out); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, _ := runCmd(t, "sign-revocation", "-key", seed, "-key-id", "rev-1", "-in", good, "-out", out); code == 0 {
		t.Fatal("overwrote an envelope")
	}
}

func TestSignRefusesSeedOthersCanRead(t *testing.T) {
	dir := t.TempDir()
	seed, _ := newKey(t, dir, "loose")
	if err := os.Chmod(seed, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSeed(seed, io.Discard); err == nil {
		t.Fatal("readSeed accepted a seed file other users can read")
	}
}
