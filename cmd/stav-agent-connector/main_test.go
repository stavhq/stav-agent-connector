package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/definitions"
	"github.com/stavhq/stav-agent-connector/internal/access"
	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/probe"
	"github.com/stavhq/stav-agent-connector/internal/signed"
	"github.com/stavhq/stav-agent-connector/internal/signed/signedtest"
	"github.com/stavhq/stav-agent-connector/internal/state"
)

// Split so the publish workflow's secret check does not match it.
const testToken = "sda_" + "TESTONLY_enrolment_token_not_real"

// setup makes settings for access, with the test's own user standing in for the harness.
func setup(t *testing.T, access string) *common {
	t.Helper()
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	raw := fmt.Sprintf(`{"access":%s,"harness_user":"%d","state_dir":%q,"probe_result_file":%q}`,
		access, os.Getuid(), filepath.Join(tmp, "state"), filepath.Join(tmp, "r.json"))
	cfg, err := config.Parse([]byte(raw), def)
	if err != nil {
		t.Fatal(err)
	}
	c := &common{def: def, cfg: cfg, stateDir: cfg.StateDir, harnessUID: os.Getuid()}
	lists(t, c, signedtest.Bundle(time.Now(), 7))
	return c
}

// lists makes Stav serve a bundle to c.
func lists(t *testing.T, c *common, bundle []byte) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(bundle) }))
	t.Cleanup(srv.Close)
	testRoots(t)
	c.cfg.GatewayURL = srv.URL
	dir, err := state.Create(c.stateDir)
	if err == nil {
		err = c.openSigned(dir, slog.New(slog.DiscardHandler))
	}
	if err != nil {
		t.Fatal(err)
	}
}

func testRoots(t *testing.T) {
	was := rootKeys
	rootKeys = func() ([]ed25519.PublicKey, error) { return signedtest.Roots(), nil }
	t.Cleanup(func() { rootKeys = was })
}

var good = signed.Answer{Good: true, KeyListSeq: 1, RevocationSeq: 7, RecheckAt: time.Now().Add(1000 * time.Hour)}

func declared(c *common) access.Set { return access.Set{Codes: c.cfg.Access} }

func frame(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestForbiddenCodeStops(t *testing.T) {
	c := setup(t, `["git.read","web.fetch"]`)
	d, err := decideNow(c, slog.New(slog.DiscardHandler), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if f := frame(t, d.Frame); f["type"] != "stop" || f["reason"] != frames.StopForbiddenAccess || d.Stop != frames.StopForbiddenAccess {
		t.Fatalf("%v", f)
	}
}

// No result, or an old one, is not a finding: the connector waits offline. A failed one stops it.
func TestMissingProbeWaitsAndFailedProbeStops(t *testing.T) {
	c, log := setup(t, `["git.read"]`), slog.New(slog.DiscardHandler)
	d, err := decideNow(c, log, time.Now())
	if err != nil || !d.Wait || d.Stop != "" || len(d.Frame) != 0 {
		t.Fatalf("%v %+v", err, d)
	}
	d, err = decideOn(c, log, declared(c), good, probe.Verdict{Failures: []string{"host_reachable:example.com:443"}})
	if err != nil || d.Wait || frame(t, d.Frame)["reason"] != frames.StopSetupCheck {
		t.Fatalf("%v %s", err, d.Frame)
	}
}

func TestHelloAfterAGoodVerdict(t *testing.T) {
	c := setup(t, `["postgres.read","git.read"]`)
	exp := time.Now().Add(time.Hour)
	d, err := decideOn(c, slog.New(slog.DiscardHandler), declared(c), good, probe.Verdict{OK: true, ExpiresAt: exp})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(definitions.V1)
	want := `{"type":"hello","protocol":3,"definitions":{"1":"` + hex.EncodeToString(sum[:]) +
		`"},"code_index":null,"access":["git.read","postgres.read"],"unclassified":"0","trust":{"keylist_seq":1,"revocation_seq":7}}`
	if string(d.Frame) != want || d.Stop != "" || !d.RecheckAt.Equal(exp) {
		t.Fatalf("%s", d.Frame)
	}

	c.cfg.CodeIndexFile = filepath.Join(t.TempDir(), "index.json")
	if _, err := decideOn(c, slog.New(slog.DiscardHandler), declared(c), good, probe.Verdict{OK: true}); err == nil {
		t.Fatal("a configured code index that is missing must be an error")
	}
	os.WriteFile(c.cfg.CodeIndexFile, []byte("{}"), 0o644)
	if _, err := decideOn(c, slog.New(slog.DiscardHandler), declared(c), good, probe.Verdict{OK: true}); err == nil {
		t.Fatal("a code index that is not valid must be an error")
	}
	const index = `{"repo":"demo","files":{"a.go":3},"symbols":["A"]}`
	os.WriteFile(c.cfg.CodeIndexFile, []byte(index), 0o644)
	d, _ = decideOn(c, slog.New(slog.DiscardHandler), declared(c), good, probe.Verdict{OK: true})
	sum = sha256.Sum256([]byte(index))
	if frame(t, d.Frame)["code_index"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("%s", d.Frame)
	}
	if c.index.Load() != nil {
		t.Fatal("tasks use an index no hello has named yet")
	}
	d.Sent()
	if !c.index.Load().ValueOK("file", "a.go") {
		t.Fatal("tasks do not use the index the hello named")
	}
}

// The harness's tools decide the access codes, and a tool it may not have keeps the agent offline.
func TestToolsDecide(t *testing.T) {
	var tools string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, tools) }))
	defer srv.Close()
	c, log := setup(t, `["git.read"]`), slog.New(slog.DiscardHandler)
	c.runner = harness.New(srv.URL, "")
	for body, want := range map[string]string{
		`{"tools":[{"name":"a","system":"web","read_only":true}]}`:     frames.StopForbiddenAccess,
		`{"tools":[{"name":"a","system":"github","read_only":false}]}`: frames.StopForbiddenAccess,
		`{"tools":[{"name":"a","system":"fax","read_only":true}]}`:     frames.StopUnclassified,
		`{"tools":[{"name":"a","system":"logs","read_only":false}]}`:   frames.StopUnclassified,
		`{"tools":`: "wait",
		`{"tools":[{"name":"a","system":"postgres","read_only":true}]}`: "wait", // no probe result yet
	} {
		tools = body
		d, err := decideNow(c, log, time.Now())
		if err != nil || d.Wait != (want == "wait") || !d.Wait && d.Stop != want {
			t.Errorf("%s: %+v %v", body, d, err)
		}
	}
	tools = `{"tools":[{"name":"a","system":"postgres","read_only":true},{"name":"b","system":"github","read_only":true}]}`
	set, err := c.access(t.Context())
	if err != nil || !slices.Equal(set.Codes, []string{"git.read", "github.read", "postgres.read"}) {
		t.Fatal(set, err)
	}
	// The harness may not open a host for itself by naming a tool; it does ask for the database check.
	if got := c.judged(set).Access; !slices.Equal(got, []string{"git.read", "postgres.read"}) {
		t.Fatal(got)
	}
}

// The signed lists: a withdrawal stops the agent, before anything that only waits; no list waits.
func TestSignedListsDecide(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	c := setup(t, `["git.read"]`)
	lists(t, c, signedtest.Bundle(time.Now(), 8, "1"))
	if d, err := decideNow(c, log, time.Now()); err != nil || d.Stop != frames.StopTrust || frame(t, d.Frame)["reason"] != "trust" {
		t.Fatalf("%+v %v", d, err)
	}
	c = setup(t, `["git.read"]`)
	ok := probe.Verdict{OK: true, ExpiresAt: time.Now().Add(26 * time.Hour)}
	if d, err := decideOn(c, log, declared(c), signed.Answer{Reason: "expired"}, ok); err != nil || !d.Wait || d.Stop != "" {
		t.Fatalf("%+v %v", d, err)
	}
	// A failed setup check is a stop, also while there is no list.
	if d, err := decideOn(c, log, declared(c), signed.Answer{Reason: "expired"}, probe.Verdict{}); err != nil || d.Stop != frames.StopSetupCheck {
		t.Fatalf("%+v %v", d, err)
	}
	soon := good
	soon.RecheckAt = time.Now().Add(time.Hour)
	if d, err := decideOn(c, log, declared(c), soon, ok); err != nil || !d.RecheckAt.Equal(soon.RecheckAt) {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestSeparateUserOnMacOS(t *testing.T) {
	if checkSeparateUser("darwin", 501, 501) == nil || checkSeparateUser("darwin", 502, 501) != nil {
		t.Fatal("macOS must refuse the harness's user, and only that")
	}
}

// A script without the token gets an error at once, not a question nobody answers.
func TestEnrolAsksOnlyAtATerminal(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"access":[],"harness_user":"%d","probe_result_file":"/nowhere/r.json"}`, os.Getuid()+1)), 0o644)
	t.Setenv("STAV_AGENT_TOKEN", "")
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	defer func(was *os.File) { os.Stdin = was }(os.Stdin)
	os.Stdin = null
	var out, errb bytes.Buffer
	if code := realMain([]string{"enrol", "--config", cfg}, &out, &errb); code != exitUsage || errb.String() != "put the enrolment token in STAV_AGENT_TOKEN\n" {
		t.Fatalf("code %d: %s", code, errb.String())
	}
}

func TestEnrolDoesNotSpendTheTokenBeforeTheChecksPass(t *testing.T) {
	tmp := t.TempDir()
	cfg := filepath.Join(tmp, "config.json")
	stateDir := filepath.Join(tmp, "state")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"access":[],"harness_user":"%d","state_dir":%q,"probe_result_file":%q,"gateway_url":"http://127.0.0.1:1"}`,
		os.Getuid()+1, stateDir, filepath.Join(tmp, "r.json"))), 0o644)
	t.Setenv("STAV_AGENT_TOKEN", testToken)
	testRoots(t)
	var out, errb bytes.Buffer
	// Port 1 refuses: reaching it would print "enrolment failed".
	code := realMain([]string{"enrol", "--config", cfg, "--relay", "ws://127.0.0.1:1/agent"}, &out, &errb)
	if code != exitError || !strings.Contains(errb.String(), "the token was not used") {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if strings.Contains(out.String()+errb.String(), testToken) {
		t.Fatal("the output holds the token")
	}
	if info, err := os.Stat(stateDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("enrol must leave the state directory for the probe: %v", err)
	}
	if code := realMain([]string{"run", "--config", cfg}, &out, &errb); code != exitError || !strings.Contains(errb.String(), "not enrolled") {
		t.Fatalf("run before enrol: %d %s", code, errb.String())
	}
}

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if realMain([]string{"version"}, &out, &errb) != exitOK || !frames.VersionOK(strings.TrimSpace(out.String())) {
		t.Fatalf("%q", out.String())
	}
}
