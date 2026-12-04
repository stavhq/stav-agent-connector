//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/stavhq/stav-agent-connector/internal/link"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// enrolledState makes settings and an enrolled state directory, and returns the flags for them. The
// settings name a harness that is not there: pairing needs none.
func enrolledState(t *testing.T) (*state.Dir, []string) {
	t.Helper()
	tmp := t.TempDir()
	dir, err := state.Create(filepath.Join(tmp, "state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.NewPendingKey(); err != nil {
		t.Fatal(err)
	}
	if err := dir.CommitEnrolment(state.Agent{AgentID: agentID, TeamID: teamID}, e2eKey); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(tmp, "config.json")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"access":[],"harness_user":"%d","state_dir":%q,"probe_result_file":%q,
		"harness_url":"http://127.0.0.1:1","harness_token_file":"/nowhere/token"}`, os.Getuid()+1, dir.Path, filepath.Join(tmp, "r.json"))), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, []string{"--config", cfg}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

var codeRe = regexp.MustCompile(`Pairing code:  (\S+)`)

// startPair runs the command and returns the code it shows.
func startPair(t *testing.T, args ...string) (code string, out, errb *output, stop func(), done chan int) {
	t.Helper()
	was, wasWait, wasReady := pairLook, pairPasskeyWait, pairReady
	pairLook, pairPasskeyWait, pairReady = 10*time.Millisecond, 300*time.Millisecond, 10*time.Millisecond
	out, errb, done = &output{}, &output{}, make(chan int, 1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { done <- cmdPair(ctx, args, out, errb) }()
	t.Cleanup(func() { cancel(); pairLook, pairPasskeyWait, pairReady = was, wasWait, wasReady })
	waitFor(t, "the code", func() bool { return codeRe.MatchString(out.String()) || errb.String() != "" })
	if m := codeRe.FindStringSubmatch(out.String()); m != nil {
		var ok bool
		if code, ok = watchwire.ReadCode(m[1]); !ok {
			t.Fatal("the code is not a code")
		}
	}
	return code, out, errb, cancel, done
}

func TestPairAndDevices(t *testing.T) {
	dir, flags := enrolledState(t)
	code, out, errb, _, done := startPair(t, append([]string{"--can-answer"}, flags...)...)
	p, err := dir.Pairing(time.Now())
	if err != nil || p == nil || string(p.PSK) != string(watchwire.PSK(code)) || !p.CanAnswer {
		t.Fatal(p, err, errb.String())
	}
	// What the service does.
	if ok, err := dir.UsePairing(*p, time.Now()); !ok || err != nil {
		t.Fatal(ok, err)
	}
	key, err := dir.WatchKey()
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the notice", func() bool { return strings.Contains(out.String(), "Waiting for the passkey") })
	d := state.Device{PublicKey: base64.StdEncoding.EncodeToString(watchwire.NewKey().Public), UserID: "u", Name: "Kari\x1b[2J\n‮Mac",
		CanAnswer: true, PairedAt: time.Now().Unix(), Pairing: p.ID(), Passkey: passkey.Credential{ID: "a", Alg: -7, PublicKey: "a"}}
	if err := dir.AddDevice(d, key.Private); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != exitOK || !strings.Contains(out.String(), "Paired: Kari [2J  Mac  (id "+d.ID()+", may watch and answer)") {
		t.Fatal(code, out.String(), errb.String())
	}

	run := func(args ...string) (int, string) {
		var o bytes.Buffer
		code := realMain(append(args, flags...), &o, &o)
		return code, o.String()
	}
	if code, text := run("devices"); code != exitOK || !strings.Contains(text, d.ID()) || !strings.Contains(text, "Kari [2J  Mac") ||
		!strings.Contains(text, "yes") || strings.ContainsAny(text, "\x1b‮") {
		t.Fatal(code, text)
	}
	if code, text := run("devices", "remove", "0000000000"); code != exitError {
		t.Fatal(code, text)
	}
	if code, _ := run("devices", "remove"); code != exitUsage {
		t.Fatal(code)
	}
	if code, text := run("devices", "remove", strings.ToLower(d.ID())); code != exitOK || !strings.Contains(text, "removed") {
		t.Fatal(code, text)
	}
	if code, text := run("devices"); code != exitOK || !strings.Contains(text, "no computer") {
		t.Fatal(code, text)
	}
}

func TestPairEnds(t *testing.T) {
	t.Run("Ctrl-C ends the code", func(t *testing.T) {
		dir, flags := enrolledState(t)
		_, _, errb, stop, done := startPair(t, flags...)
		stop()
		if code := <-done; code != exitError || !strings.Contains(errb.String(), "no longer works") {
			t.Fatal(code, errb.String())
		}
		if _, err := os.Stat(filepath.Join(dir.Path, state.PairingFile)); !os.IsNotExist(err) {
			t.Fatal("the code still works")
		}
	})
	t.Run("a newer code stays", func(t *testing.T) {
		dir, flags := enrolledState(t)
		_, _, errb, _, done := startPair(t, flags...)
		if _, err := dir.NewPairing(watchwire.NewCode(), false, time.Now()); err != nil {
			t.Fatal(err)
		}
		if code := <-done; code != exitError || !strings.Contains(errb.String(), "no computer was paired") {
			t.Fatal(code, errb.String())
		}
		if p, err := dir.Pairing(time.Now()); p == nil || err != nil {
			t.Fatal("the newer code was removed", err)
		}
	})
	t.Run("not enrolled", func(t *testing.T) {
		dir, flags := enrolledState(t)
		os.Remove(filepath.Join(dir.Path, state.AgentFile))
		_, _, errb, _, done := startPair(t, flags...)
		if code := <-done; code != exitError || !strings.Contains(errb.String(), "not enrolled") {
			t.Fatal(code, errb.String())
		}
	})
}

// The service connects to /watch for a code while the agent is offline and has no harness.
func TestWatchNeedsNoTaskAndNoHarness(t *testing.T) {
	dir, _ := enrolledState(t)
	paths := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		paths <- q.URL.Path
		if ws, err := websocket.Accept(w, q, nil); err == nil {
			ws.Close(websocket.StatusNormalClosure, "")
		}
	}))
	defer srv.Close()
	c := setup(t, `[]`)
	c.relay = "ws" + strings.TrimPrefix(srv.URL, "http") + "/agent"
	if _, err := dir.NewPairing(watchwire.NewCode(), false, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- c.serve(ctx, dir, func() (link.Decision, error) { return link.Decision{Wait: true}, nil }, slog.New(slog.DiscardHandler))
	}()
	select {
	case p := <-paths:
		if p != "/watch" {
			t.Error(p)
		}
	case <-time.After(10 * time.Second):
		t.Error("no connection")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
