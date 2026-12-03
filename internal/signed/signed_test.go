package signed

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/definitions"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/signed/signedtest"
	"github.com/stavhq/stav-agent-connector/internal/state"
)

// rig is a Stav that serves one answer, and a state directory.
type rig struct {
	t      *testing.T
	dir    *state.Dir
	url    string
	status int
	body   []byte
	asked  int
}

func newRig(t *testing.T) *rig {
	dir, err := state.Create(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: dir, status: 200}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.asked++
		if q.URL.Path != Path || q.Header.Get("User-Agent") != "stav-agent-connector/0.1.0" {
			t.Errorf("%s %v", q.URL, q.Header)
		}
		w.WriteHeader(r.status)
		w.Write(r.body)
	}))
	t.Cleanup(srv.Close)
	r.url = srv.URL
	return r
}

func (r *rig) open() *Keeper {
	r.t.Helper()
	def, err := definition.V1()
	if err != nil {
		r.t.Fatal(err)
	}
	k, err := Open(r.dir, r.url, "0.1.0", signedtest.Roots(), def, slog.New(slog.DiscardHandler))
	if err != nil {
		r.t.Fatal(err)
	}
	return k
}

var start = time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)

func (r *rig) check(k *Keeper, at time.Duration, asked int, want string) Answer {
	r.t.Helper()
	before := r.asked
	a := k.Check(r.t.Context(), start.Add(at))
	if a.Reason != want || a.Good != (want == "") || a.Withdrawn != (want == "withdrawn") {
		r.t.Fatalf("after %s: %+v, want %q", at, a, want)
	}
	if r.asked-before != asked {
		r.t.Fatalf("after %s: read %d times, want %d", at, r.asked-before, asked)
	}
	return a
}

func TestWhenItReads(t *testing.T) {
	r := newRig(t)
	k := r.open()
	r.status = 404
	r.check(k, 0, 1, "no_list")
	r.check(k, 30*time.Second, 0, "no_list")
	r.status, r.body = 200, signedtest.Bundle(start, 5)
	a := r.check(k, time.Minute, 1, "")
	if a.KeyListSeq != 1 || a.RevocationSeq != 5 || !a.RecheckAt.Equal(start.Add(time.Minute+time.Hour)) {
		t.Fatalf("%+v", a)
	}
	r.check(k, 31*time.Minute, 0, "")
	k.Ask() // a 4002
	r.check(k, 32*time.Minute, 1, "")
	r.check(k, 90*time.Minute, 0, "")
	r.check(k, 92*time.Minute, 1, "")
}

func TestARefusedBundleChangesNothing(t *testing.T) {
	r := newRig(t)
	k := r.open()
	r.body = signedtest.Bundle(start, 5)
	r.check(k, 0, 1, "")
	later := start.Add(time.Hour)
	for _, bad := range [][]byte{nil, []byte("{}"), signedtest.Bundle(later, 4), signedtest.Bundle(later.Add(-15*24*time.Hour), 9), make([]byte, 300000)} {
		r.body = bad
		k.Ask()
		if a := r.check(k, time.Hour, 1, ""); a.RevocationSeq != 5 {
			t.Fatalf("%+v", a)
		}
	}
	r.status = 302
	k.Ask()
	r.check(k, time.Hour, 1, "")
	// Until the list it has runs out. Then each minute.
	end := 14 * 24 * time.Hour
	a := r.check(k, end-time.Minute, 1, "")
	if !a.RecheckAt.Equal(start.Add(end)) {
		t.Fatalf("recheck %s", a.RecheckAt)
	}
	r.check(k, end, 1, "expired")
	r.check(k, end+30*time.Second, 0, "expired")
	r.status, r.body = 200, signedtest.Bundle(start.Add(end), 6)
	r.check(k, end+time.Minute, 1, "")
}

// The lists are good, the definition is not: it waits, and the lists are remembered.
func TestDefinitionNotGood(t *testing.T) {
	r := newRig(t)
	k := r.open()
	r.body = signedtest.Custom(start, 5, 1, nil, nil)
	r.check(k, 0, 1, "missing")
	r.body = signedtest.Custom(start, 6, 1, nil, map[string][]byte{"1": append(append([]byte{}, definitions.V1...), '\n')})
	r.check(k, time.Minute, 1, "other_bytes")
	r.body = signedtest.Bundle(start, 5)
	r.check(k, 2*time.Minute, 1, "other_bytes") // an older list
	r.body = signedtest.Bundle(start, 7)
	r.check(k, 3*time.Minute, 1, "")
}

func TestAWithdrawalIsNeverForgotten(t *testing.T) {
	r := newRig(t)
	k := r.open()
	r.body = signedtest.Bundle(start, 5)
	r.check(k, 0, 1, "")
	r.body = signedtest.Bundle(start, 6, "1")
	r.check(k, time.Hour, 1, "withdrawn")
	r.body = signedtest.Custom(start, 1, 2, nil, map[string][]byte{"1": definitions.V1})
	for _, k := range []*Keeper{k, r.open()} { // and after a restart
		k.Ask()
		r.check(k, 2*time.Hour, 0, "withdrawn")
		r.check(k, 40*24*time.Hour, 0, "withdrawn")
	}
}

func TestRestartKeepsTheList(t *testing.T) {
	r := newRig(t)
	r.body = signedtest.Bundle(start, 5)
	r.check(r.open(), 0, 1, "")
	r.status = 503
	r.check(r.open(), time.Hour, 1, "") // Stav cannot answer at the start
	r.status, r.body = 200, signedtest.Bundle(start, 4)
	r.check(r.open(), time.Hour, 1, "")

	p := filepath.Join(r.dir.Path, state.SignedFile)
	if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	def, _ := definition.V1()
	for _, damaged := range []string{"", "{", "{}", `{"bundle":"x","other":1}`} {
		if err := os.WriteFile(p, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(r.dir, r.url, "0.1.0", signedtest.Roots(), def, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%q was taken as no memory", damaged)
		}
	}
}

// The disk was full when the withdrawal came. It is written as soon as it can be.
func TestAFailedWriteIsTriedAgain(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write everywhere")
	}
	r := newRig(t)
	k := r.open()
	r.body = signedtest.Bundle(start, 5)
	r.check(k, 0, 1, "")
	if err := os.Chmod(r.dir.Path, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.dir.Path, 0o700) })
	r.body = signedtest.Bundle(start, 6, "1")
	r.check(k, time.Hour, 1, "withdrawn")
	if err := os.Chmod(r.dir.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	r.status = 503
	r.check(k, time.Hour+time.Minute, 0, "withdrawn")
	r.check(r.open(), 2*time.Hour, 0, "withdrawn")
}
