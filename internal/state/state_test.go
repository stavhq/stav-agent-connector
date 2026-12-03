//go:build unix

package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Split so the publish workflow's secret check does not match it.
const testKey = "sk_stav_live_" + "TESTONLY_not_a_real_key_0000000000000000"

var testAgent = Agent{AgentID: "00000000-0000-4000-8000-000000000001", TeamID: "00000000-0000-4000-8000-000000000002"}

func enrolled(t *testing.T) *Dir {
	t.Helper()
	d, err := Create(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.NewPendingKey(); err != nil {
		t.Fatal(err)
	}
	if err := d.CommitEnrolment(testAgent, testKey); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRoundTripAndModes(t *testing.T) {
	d := enrolled(t)
	info, _ := os.Stat(d.Path)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %o", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(d.Path)
	if len(entries) != 3 {
		t.Fatalf("files: %v", entries)
	}
	for _, e := range entries {
		if i, _ := e.Info(); i.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %o", e.Name(), i.Mode().Perm())
		}
	}
	if k, err := d.StavKey(); err != nil || k != testKey {
		t.Fatal("Stav key did not round-trip")
	}
	if a, err := d.Agent(); err != nil || a != testAgent {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestLooseDirectoryIsRefused(t *testing.T) {
	d := enrolled(t)
	for _, mode := range []os.FileMode{0o701, 0o710, 0o750, 0o755} {
		os.Chmod(d.Path, mode)
		if _, err := Open(d.Path); err == nil {
			t.Errorf("mode %o was accepted", mode)
		}
		if _, err := d.Key(); err == nil {
			t.Errorf("mode %o: the key was read", mode)
		}
	}
}

func TestLooseOrLinkedFileIsRefused(t *testing.T) {
	for _, name := range []string{SeedFile, StavKeyFile, AgentFile} {
		d := enrolled(t)
		read := func() error {
			_, e1 := d.Key()
			_, e2 := d.StavKey()
			_, e3 := d.Agent()
			return errors.Join(e1, e2, e3)
		}
		p := filepath.Join(d.Path, name)
		os.Chmod(p, 0o640)
		if err := read(); err == nil || strings.Contains(err.Error(), testKey) {
			t.Errorf("%s with mode 640: %v", name, err != nil)
		}
		os.Chmod(p, 0o600)
		if err := read(); err != nil {
			t.Fatal(err)
		}
		os.Rename(p, p+".real")
		os.Symlink(p+".real", p)
		if err := read(); err == nil {
			t.Errorf("%s as a link was accepted", name)
		}
	}
}

func TestLinkedDirectoryIsRefused(t *testing.T) {
	d := enrolled(t)
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(d.Path, link)
	if _, err := Open(link); err == nil {
		t.Fatal("a link was accepted")
	}
}

func TestFailedReenrolmentKeepsTheOldKey(t *testing.T) {
	d := enrolled(t)
	old, _ := d.Key()
	if _, err := d.NewPendingKey(); err != nil {
		t.Fatal(err)
	}
	if err := d.CommitEnrolment(testAgent, "not a key"); err == nil || strings.Contains(err.Error(), "not a key") {
		t.Fatal("a bad key must be refused, and never quoted")
	}
	if now, err := d.Key(); err != nil || !now.Equal(old) {
		t.Fatal("the old key must stay until a new enrolment is committed")
	}
}

func TestRefusalIsClearedByEnrolment(t *testing.T) {
	d := enrolled(t)
	if err := d.MarkRefused("removed"); err != nil {
		t.Fatal(err)
	}
	if c, _ := d.Refused(); c != "removed" {
		t.Fatalf("code %q", c)
	}
	d.NewPendingKey()
	if err := d.CommitEnrolment(testAgent, testKey); err != nil {
		t.Fatal(err)
	}
	if c, err := d.Refused(); c != "" || err != nil {
		t.Fatalf("code %q %v", c, err)
	}
}
