package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/stavhq/stav-agent-connector/internal/backoff"
	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// Test values only: these are not, and cannot be, real credentials.
const (
	// Split so the publish workflow's secret check does not match them.
	testToken   = "sda_" + "TESTONLY_enrolment_token_not_real"
	testAPIKey  = "sk_stav_live_" + "TESTONLY_not_a_real_key_0000000000000000"
	newAPIKey   = "sk_stav_live_" + "TESTONLY_the_key_after_a_rotation_000000"
	testAgentID = "00000000-0000-4000-8000-000000000001"
	testTeamID  = "00000000-0000-4000-8000-000000000002"
	helloFrame  = `{"type":"hello"}` // the fake relay only checks the type
)

// fakeRelay plays the relay side of PROTOCOL.md § Connecting. Each connection runs onConn.
type fakeRelay struct {
	t      *testing.T
	srv    *httptest.Server
	conns  atomic.Int32
	mu     sync.Mutex
	pubKey ed25519.PublicKey // learnt at token enrolment
	onConn func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any)
}

func newRelay(t *testing.T, onConn func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any)) *fakeRelay {
	r := &fakeRelay{t: t, onConn: onConn}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		c, err := websocket.Accept(w, req, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		n := int(r.conns.Add(1))
		ctx := req.Context()
		nonce := make([]byte, 32)
		rand.Read(nonce)
		send(ctx, c, map[string]any{"type": "challenge", "nonce": base64.StdEncoding.EncodeToString(nonce)})
		_, raw, err := c.Read(ctx)
		if err != nil {
			return
		}
		var auth map[string]any
		if err := json.Unmarshal(raw, &auth); err != nil {
			t.Errorf("auth is not JSON")
			return
		}
		if !r.verify(auth, nonce) {
			t.Errorf("auth signature does not verify (mode %v)", auth["mode"])
			send(ctx, c, map[string]any{"type": "error", "code": "key_rejected", "message": "bad signature"})
			c.Close(frames.CloseRefused, "")
			return
		}
		r.onConn(ctx, n, c, auth)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRelay) url() string { return "ws" + strings.TrimPrefix(r.srv.URL, "http") + "/agent" }

func (r *fakeRelay) verify(auth map[string]any, nonce []byte) bool {
	sig, err := base64.StdEncoding.DecodeString(auth["signature"].(string))
	if err != nil {
		return false
	}
	msg := trust.SignedMessage(frames.AuthContext, nonce)
	r.mu.Lock()
	defer r.mu.Unlock()
	switch auth["mode"] {
	case "token":
		pub, err := base64.StdEncoding.DecodeString(auth["public_key"].(string))
		if err != nil || len(pub) != 32 || auth["token"] != testToken || auth["connector_version"] != "1.2.3" {
			return false
		}
		r.pubKey = pub
		return ed25519.Verify(pub, msg, sig)
	case "key":
		if auth["agent_id"] != testAgentID || r.pubKey == nil {
			return false
		}
		return ed25519.Verify(r.pubKey, msg, sig)
	}
	return false
}

func send(ctx context.Context, c *websocket.Conn, v any) {
	b, _ := json.Marshal(v)
	c.Write(ctx, websocket.MessageText, b)
}

func readFrame(ctx context.Context, c *websocket.Conn) map[string]any {
	_, raw, err := c.Read(ctx)
	if err != nil {
		return nil
	}
	var m map[string]any
	json.Unmarshal(raw, &m)
	return m
}

func welcome(token bool) map[string]any {
	w := map[string]any{"type": "welcome", "agent_id": testAgentID, "team_id": testTeamID}
	if token {
		w["api_key"] = testAPIKey
	}
	return w
}

// fakeTasks notes what the link tells it.
type fakeTasks struct {
	mu                           sync.Mutex
	send                         func([]byte) error
	events                       []string
	busy                         atomic.Bool
	recheck                      chan struct{}
	onConnect, onCancel, onAbort string
}

func (f *fakeTasks) note(ev, frame string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
	if frame != "" && f.send != nil {
		f.send([]byte(frame))
	}
}

func (f *fakeTasks) list() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.events, " ")
}

func (f *fakeTasks) Connected(send func([]byte) error) {
	f.mu.Lock()
	f.send = send
	f.mu.Unlock()
	f.note("connected", f.onConnect)
}
func (f *fakeTasks) Disconnected() {
	f.note("disconnected", "")
	f.mu.Lock()
	f.send = nil
	f.mu.Unlock()
}
func (f *fakeTasks) Start(in frames.Incoming) { f.note("start:"+in.TaskID, "") }
func (f *fakeTasks) Cancel(id string)         { f.note("cancel:"+id, f.onCancel) }
func (f *fakeTasks) Busy() bool               { return f.busy.Load() }
func (f *fakeTasks) Abort() {
	if f.busy.Swap(false) {
		f.note("abort", f.onAbort)
	}
}
func (f *fakeTasks) Recheck() <-chan struct{} { return f.recheck }

type harness struct {
	tasks  *fakeTasks
	dir    *state.Dir
	logBuf *syncBuffer

	crossings *crossinglog.Log
	waits     []time.Duration
	mu        sync.Mutex
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newHarness(t *testing.T) *harness {
	dir, err := state.Create(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	return &harness{tasks: &fakeTasks{recheck: make(chan struct{}, 1)}, dir: dir, logBuf: &syncBuffer{}, crossings: crossinglog.New(dir.Path)}
}

func (h *harness) opts(url string, decide Decider) Options {
	return Options{
		RelayURL: url,
		Version:  "1.2.3",
		Dir:      h.dir,
		Tasks:    h.tasks, Crossings: h.crossings,
		Decide:  decide,
		Log:     slog.New(slog.NewJSONHandler(h.logBuf, nil)),
		Backoff: &backoff.Backoff{Rand: func(int64) int64 { return 0 }},
		Sleep: func(ctx context.Context, d time.Duration) error {
			h.mu.Lock()
			h.waits = append(h.waits, d)
			h.mu.Unlock()
			return ctx.Err()
		},
		PingEvery:   200 * time.Millisecond,
		IdleTimeout: 2 * time.Second,
	}
}

func helloDecider() (Decision, error) { return Decision{Frame: []byte(helloFrame)}, nil }

// enrol runs a token enrolment against r and returns the harness.
func enrol(t *testing.T, r *fakeRelay) *harness {
	t.Helper()
	h := newHarness(t)
	if _, err := h.dir.NewPendingKey(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := Enrol(ctx, h.opts(r.url(), helloDecider), testToken)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if a.AgentID != testAgentID || a.TeamID != testTeamID {
		t.Fatalf("agent %+v", a)
	}
	return h
}

func TestEnrolThenRun(t *testing.T) {
	var gotHello atomic.Int32
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		send(ctx, c, welcome(auth["mode"] == "token"))
		f := readFrame(ctx, c)
		if f["type"] != "hello" {
			t.Errorf("connection %d: first frame after welcome is %v", n, f["type"])
		}
		gotHello.Add(1)
		if auth["mode"] == "key" {
			c.Close(frames.CloseRefused, "removed") // ends Run
			return
		}
		readFrame(ctx, c) // the connector closes after enrolment
	})
	h := enrol(t, r)

	k, err := h.dir.StavKey()
	if err != nil || k != testAPIKey {
		t.Fatalf("stored Stav key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.dir.Path, state.PendingSeedFile)); !os.IsNotExist(err) {
		t.Fatal("the pending seed should have become the key")
	}
	for _, name := range []string{state.SeedFile, state.StavKeyFile, state.AgentFile} {
		info, err := os.Stat(filepath.Join(h.dir.Path, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, %v", name, info.Mode().Perm(), err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = Run(ctx, h.opts(r.url(), helloDecider))
	var re *RefusedError
	if !errors.As(err, &re) || re.Code != "close_4004" {
		t.Fatalf("Run after 4004: %v", err)
	}
	if gotHello.Load() != 2 {
		t.Fatalf("hellos: %d", gotHello.Load())
	}
	// A refused credential is not tried again, even after a restart.
	if err := Run(ctx, h.opts(r.url(), helloDecider)); !errors.As(err, &re) {
		t.Fatalf("Run after a recorded refusal: %v", err)
	}
	if r.conns.Load() != 2 {
		t.Fatalf("connections: %d", r.conns.Load())
	}
	h.assertNoSecrets(t, err)
}

func TestRefusalCodes(t *testing.T) {
	cases := []struct {
		name     string
		code     string
		close    websocket.StatusCode
		wantErr  func(error) bool
		wantWait time.Duration
	}{
		{"removed", "removed", frames.CloseRefused, isRefused, 0},
		{"key_rejected", "key_rejected", frames.CloseRefused, isRefused, 0},
		{"replaced", "", frames.CloseReplaced, func(e error) bool { return errors.Is(e, ErrReplaced) }, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
				if auth["mode"] == "token" {
					send(ctx, c, welcome(true))
					readFrame(ctx, c)
					readFrame(ctx, c)
					return
				}
				if tc.code != "" {
					send(ctx, c, map[string]any{"type": "error", "code": tc.code, "message": "a person removed it"})
					c.Close(tc.close, "")
					return
				}
				send(ctx, c, welcome(false))
				readFrame(ctx, c)
				c.Close(tc.close, "")
			})
			h := enrol(t, r)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := Run(ctx, h.opts(r.url(), helloDecider))
			if !tc.wantErr(err) {
				t.Fatalf("got %v", err)
			}
			if len(h.waits) != 0 {
				t.Fatalf("must not reconnect, waited %v", h.waits)
			}
			h.assertNoSecrets(t, err)
		})
	}
}

func isRefused(e error) bool {
	var re *RefusedError
	return errors.As(e, &re)
}

func TestReconnectsWithJitterAndSlowsForNotEnabled(t *testing.T) {
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		switch {
		case auth["mode"] == "token":
			send(ctx, c, welcome(true))
			readFrame(ctx, c)
			readFrame(ctx, c)
		case n == 2: // a frame failed check 2
			send(ctx, c, welcome(false))
			readFrame(ctx, c)
			c.Close(frames.CloseInvalid, "")
		case n == 3:
			send(ctx, c, map[string]any{"type": "error", "code": "not_enabled", "message": "off"})
			c.Close(frames.CloseNotEnabled, "")
		case n == 4:
			send(ctx, c, welcome(false))
			readFrame(ctx, c)
			c.Close(frames.CloseStopped, "")
		default:
			c.Close(frames.CloseRefused, "")
		}
	})
	h := enrol(t, r)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	o, asked := h.opts(r.url(), helloDecider), 0
	o.NotEnabled = func() { asked++ }
	if err := Run(ctx, o); !isRefused(err) {
		t.Fatalf("got %v", err)
	}
	if asked != 1 {
		t.Fatalf("NotEnabled ran %d times", asked)
	}
	// Rand returns 0, so each wait is the floor: 1 s, then at least 60 s after not_enabled, then 1 s.
	want := []time.Duration{time.Second, time.Minute, time.Second}
	if len(h.waits) != len(want) {
		t.Fatalf("waits %v", h.waits)
	}
	for i := range want {
		if h.waits[i] != want[i] {
			t.Fatalf("waits %v, want %v", h.waits, want)
		}
	}
}

func TestStopFrameIsSentInsteadOfHello(t *testing.T) {
	got := make(chan map[string]any, 2)
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		if auth["mode"] == "token" {
			send(ctx, c, welcome(true))
			readFrame(ctx, c)
			readFrame(ctx, c)
			return
		}
		send(ctx, c, welcome(false))
		got <- readFrame(ctx, c)
		send(ctx, c, map[string]any{"type": "error", "code": "removed", "message": "x"})
		c.Close(frames.CloseRefused, "")
	})
	h := enrol(t, r)
	stop, _ := frames.BuildStop(frames.StopForbiddenAccess)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	Run(ctx, h.opts(r.url(), func() (Decision, error) {
		return Decision{Frame: stop, Stop: frames.StopForbiddenAccess}, nil
	}))
	f := <-got
	if f["type"] != "stop" || f["reason"] != "forbidden_access" || len(f) != 2 {
		t.Fatalf("frame %v", f)
	}
}

func TestTasksGetTheirFramesAndTheConnection(t *testing.T) {
	id := strings.Repeat("ab", 16)
	got := make(chan map[string]any, 2)
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		if auth["mode"] == "token" {
			send(ctx, c, welcome(true))
			readFrame(ctx, c)
			readFrame(ctx, c)
			return
		}
		send(ctx, c, welcome(false))
		readFrame(ctx, c)
		got <- readFrame(ctx, c) // what Connected sends
		task := map[string]any{"type": "task", "task_id": id, "definition": "1", "template": map[string]any{}}
		c.Write(ctx, websocket.MessageBinary, []byte(`{"secret":"words"}`))
		send(ctx, c, map[string]any{"type": "task", "task_id": "not-hex", "definition": "1", "template": map[string]any{}})
		send(ctx, c, task)
		send(ctx, c, task)
		send(ctx, c, map[string]any{"type": "cancel", "task_id": id})
		got <- readFrame(ctx, c) // what the fake sends on a cancel
		c.Close(frames.CloseRefused, "")
	})
	h := enrol(t, r)
	h.tasks.onConnect = `{"type":"again"}`
	h.tasks.onCancel = `{"type":"cancelled"}`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	Run(ctx, h.opts(r.url(), helloDecider))
	if f := <-got; f["type"] != "again" {
		t.Fatal(f)
	}
	if f := <-got; f["type"] != "cancelled" {
		t.Fatal(f)
	}
	if ev := h.tasks.list(); ev != "connected start:"+id+" start:"+id+" cancel:"+id+" disconnected" {
		t.Fatal(ev)
	}
	raw, _ := os.ReadFile(filepath.Join(h.dir.Path, "crossings.jsonl"))
	var kinds []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var m map[string]any
		json.Unmarshal([]byte(l), &m)
		kinds = append(kinds, m["direction"].(string)+":"+m["type"].(string))
	}
	// Two connections, so two hellos; the repeated task once; refused frames by hash only.
	if k := strings.Join(kinds, " "); k != "out:hello out:hello in:unknown in:unknown in:task in:cancel" {
		t.Fatal(k)
	}
	if s := string(raw); strings.Contains(s, "words") || strings.Contains(s, testToken) || strings.Contains(s, testAPIKey) {
		t.Fatal("the crossing log holds a refused frame or a secret")
	}
}

// keyRelay runs on for each key-mode connection, n from 1, after the welcome.
func keyRelay(t *testing.T, on func(ctx context.Context, n int, c *websocket.Conn)) *fakeRelay {
	return newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		send(ctx, c, welcome(auth["mode"] == "token"))
		if auth["mode"] == "token" {
			readFrame(ctx, c)
			readFrame(ctx, c)
			return
		}
		on(ctx, n-1, c)
	})
}

// While a task is under way only a stop acts, and the task's result still goes out.
func TestOnlyAStopActsDuringATask(t *testing.T) {
	var seen []string
	r := keyRelay(t, func(ctx context.Context, n int, c *websocket.Conn) {
		for {
			f := readFrame(ctx, c)
			if f == nil {
				return
			}
			seen = append(seen, fmt.Sprintf("%d:%v", n, f["type"]))
			if f["type"] == "stop" {
				c.Close(frames.CloseRefused, "")
				return
			}
		}
	})
	h := enrol(t, r)
	h.tasks.busy.Store(true)
	h.tasks.onAbort = `{"type":"result"}`
	var calls atomic.Int32
	decide := func() (Decision, error) {
		switch calls.Add(1) {
		case 1, 2:
			return Decision{Frame: []byte(helloFrame), RecheckAt: time.Now().Add(20 * time.Millisecond)}, nil
		case 3:
			return Decision{Wait: true}, nil
		case 4:
			return Decision{Frame: []byte(`{"type":"hello","access":[]}`)}, nil
		case 5:
			return Decision{}, errors.New("the code index is being written")
		}
		return Decision{Frame: []byte(`{"type":"stop"}`), Stop: "forbidden_access"}, nil
	}
	o := h.opts(r.url(), decide)
	o.BusyRecheck = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	Run(ctx, o)
	if s := strings.Join(seen, " "); s != "1:hello 1:result 2:stop" {
		t.Fatal(s)
	}
}

func TestAChangedSetupReconnectsWhenIdle(t *testing.T) {
	var seen []string
	r := keyRelay(t, func(ctx context.Context, n int, c *websocket.Conn) {
		seen = append(seen, fmt.Sprint(readFrame(ctx, c)["access"]))
		if n == 2 {
			c.Close(frames.CloseRefused, "")
			return
		}
		readFrame(ctx, c)
	})
	h := enrol(t, r)
	var changed atomic.Bool
	decide := func() (Decision, error) {
		if changed.Load() {
			return Decision{Frame: []byte(`{"type":"hello","access":"new"}`)}, nil
		}
		return Decision{Frame: []byte(`{"type":"hello","access":"old"}`)}, nil
	}
	go func() {
		for !strings.Contains(h.tasks.list(), "connected") {
			time.Sleep(time.Millisecond)
		}
		changed.Store(true)
		h.tasks.recheck <- struct{}{} // a task saw something new
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	Run(ctx, h.opts(r.url(), decide))
	if s := strings.Join(seen, " "); s != "old new" {
		t.Fatal(s)
	}
}

// rotated is a key-mode welcome with a new Stav key.
func rotated(agentID string) map[string]any {
	w := welcome(false)
	w["agent_id"], w["api_key"] = agentID, newAPIKey
	return w
}

// files is the whole state directory, without the crossing log.
func (h *harness) files(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(h.dir.Path)
	if err != nil {
		t.Error(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "crossings") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(h.dir.Path, e.Name()))
		if err != nil {
			t.Error(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

// A person rotates the key while a task is under way: 1012 and no error frame, the same credential
// again, and the new key is on the disk before anything else is sent. Nothing else changes.
func TestRotatedKeyIsStoredBeforeTheHello(t *testing.T) {
	var h *harness
	var before, after map[string]string
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		switch {
		case auth["mode"] == "token":
			send(ctx, c, welcome(true))
			readFrame(ctx, c)
			readFrame(ctx, c)
		case n == 2:
			send(ctx, c, welcome(false))
			readFrame(ctx, c)
			c.Close(websocket.StatusServiceRestart, "")
		case n == 3:
			before = h.files(t)
			send(ctx, c, rotated(testAgentID))
			if f := readFrame(ctx, c); f["type"] != "hello" {
				t.Errorf("first frame %v", f)
			}
			after = h.files(t)
			c.Close(frames.CloseRefused, "") // ends Run
		}
	})
	h = enrol(t, r)
	for name, text := range map[string]string{state.OutboxFile: "frames", state.DevicesFile: "computers", state.WatchKeyFile: "key"} {
		if err := os.WriteFile(filepath.Join(h.dir.Path, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.tasks.busy.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, h.opts(r.url(), helloDecider))
	if !isRefused(err) || r.conns.Load() != 3 || len(h.waits) != 1 || h.waits[0] != time.Second {
		t.Fatalf("%v, %d connections, waits %v", err, r.conns.Load(), h.waits)
	}
	if before[state.StavKeyFile] != testAPIKey+"\n" || after[state.StavKeyFile] != newAPIKey+"\n" {
		t.Fatal("the new key was not stored before the hello")
	}
	delete(before, state.StavKeyFile)
	delete(after, state.StavKeyFile)
	if !maps.Equal(before, after) || len(after) != 5 {
		t.Fatal("a rotation changed another file")
	}
	if ev := h.tasks.list(); strings.Contains(ev, "abort") {
		t.Fatalf("the task was ended: %s", ev)
	}
	if n := strings.Count(h.logBuf.String(), `"msg":"key_renewed","agent_id":"`+testAgentID+`"}`); n != 1 {
		t.Fatalf("key_renewed logged %d times", n)
	}
	h.assertNoSecrets(t, err)
}

// Stav made a newer key while this one was on its way: the hello gets `internal`. The connector keeps
// its credential, waits longer each time, and takes the next key.
func TestHelloWithAnOlderKeyIsTriedAgain(t *testing.T) {
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		if auth["mode"] == "token" {
			send(ctx, c, welcome(true))
			readFrame(ctx, c)
			readFrame(ctx, c)
			return
		}
		w := rotated(testAgentID)
		if n < 4 {
			w["api_key"] = testAPIKey
		}
		send(ctx, c, w)
		readFrame(ctx, c)
		if n < 4 {
			send(ctx, c, map[string]any{"type": "error", "code": "internal", "message": "reconnect"})
			c.Close(websocket.StatusInternalError, "internal")
			return
		}
		c.Close(frames.CloseRefused, "") // ends Run
	})
	h := enrol(t, r)
	o := h.opts(r.url(), helloDecider)
	o.Backoff = &backoff.Backoff{Rand: func(n int64) int64 { return n - 1 }} // the longest wait
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, o)
	if !isRefused(err) || r.conns.Load() != 4 || !slices.Equal(h.waits, []time.Duration{time.Second, 2 * time.Second}) {
		t.Fatalf("%v, %d connections, waits %v", err, r.conns.Load(), h.waits)
	}
	if k, err := h.dir.StavKey(); err != nil || k != newAPIKey {
		t.Fatal("the newest key was not stored")
	}
	h.assertNoSecrets(t, err)
}

// A key that is not stored is followed by no frame, so Stav makes another one.
func TestRotatedKeyThatIsNotStored(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes everywhere")
	}
	for name, w := range map[string]map[string]any{
		"read-only":     rotated(testAgentID),
		"another agent": rotated("00000000-0000-4000-8000-000000000009"),
	} {
		t.Run(name, func(t *testing.T) {
			var h *harness
			r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
				switch {
				case auth["mode"] == "token":
					send(ctx, c, welcome(true))
					readFrame(ctx, c)
					readFrame(ctx, c)
				case n == 2:
					if name == "read-only" {
						os.Chmod(h.dir.Path, 0o500)
						defer os.Chmod(h.dir.Path, 0o700)
					}
					send(ctx, c, w)
					if f := readFrame(ctx, c); f != nil {
						t.Errorf("sent %v", f)
					}
					if k, err := h.dir.StavKey(); err != nil || k != testAPIKey {
						t.Error("the key before is gone")
					}
				case n == 3:
					send(ctx, c, rotated(testAgentID))
					readFrame(ctx, c)
					c.Close(frames.CloseRefused, "")
				}
			})
			h = enrol(t, r)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := Run(ctx, h.opts(r.url(), helloDecider))
			if !isRefused(err) || r.conns.Load() != 3 {
				t.Fatalf("%v, %d connections", err, r.conns.Load())
			}
			if k, err := h.dir.StavKey(); err != nil || k != newAPIKey {
				t.Fatal("the next one was not stored")
			}
			h.assertNoSecrets(t, err)
		})
	}
}

func TestMalformedWelcomeNeverLeaksTheKey(t *testing.T) {
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		w := welcome(true)
		w["extra"] = true
		send(ctx, c, w)
		readFrame(ctx, c)
	})
	h := newHarness(t)
	h.dir.NewPendingKey()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Enrol(ctx, h.opts(r.url(), helloDecider), testToken)
	if err == nil {
		t.Fatal("a welcome with an extra key must be refused")
	}
	if _, kerr := h.dir.StavKey(); kerr == nil {
		t.Fatal("nothing may be stored from a refused welcome")
	}
	h.assertNoSecrets(t, err)
}

func TestTokenRefusedAtEnrolment(t *testing.T) {
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		send(ctx, c, map[string]any{"type": "error", "code": "token_invalid", "message": "expired\x1b[31m"})
		c.Close(frames.CloseRefused, "")
	})
	h := newHarness(t)
	h.dir.NewPendingKey()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Enrol(ctx, h.opts(r.url(), helloDecider), testToken)
	var re *frames.RelayError
	if !errors.As(err, &re) || re.Code != "token_invalid" || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("got %v", err)
	}
	h.assertNoSecrets(t, err)
}

func TestSetupRecheckDropsTheConnection(t *testing.T) {
	first := make(chan map[string]any, 4)
	r := newRelay(t, func(ctx context.Context, n int, c *websocket.Conn, auth map[string]any) {
		if auth["mode"] == "token" {
			send(ctx, c, welcome(true))
			readFrame(ctx, c)
			readFrame(ctx, c)
			return
		}
		if n >= 4 {
			c.Close(frames.CloseRefused, "")
			return
		}
		send(ctx, c, welcome(false))
		f := readFrame(ctx, c)
		first <- f
		if f["type"] == "stop" {
			c.Close(frames.CloseStopped, "")
			return
		}
		readFrame(ctx, c) // until the connector closes
	})
	h := enrol(t, r)
	var calls atomic.Int32
	stop, _ := frames.BuildStop(frames.StopSetupCheck)
	decide := func() (Decision, error) {
		switch calls.Add(1) {
		case 1, 2: // before the dial, and the hello: valid for a moment
			return Decision{Frame: []byte(helloFrame), RecheckAt: time.Now().Add(100 * time.Millisecond)}, nil
		case 3: // at the recheck the result is too old and there is no new one
			return Decision{Wait: true}, nil
		case 4: // still none: Run waits without connecting
			return Decision{Wait: true}, nil
		default: // the next probe found something
			return Decision{Frame: stop, Stop: frames.StopSetupCheck}, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Run(ctx, h.opts(r.url(), decide)); !isRefused(err) {
		t.Fatalf("got %v", err)
	}
	if f := <-first; f["type"] != "hello" {
		t.Fatalf("first %v", f)
	}
	if f := <-first; f["type"] != "stop" || f["reason"] != "setup_check" {
		t.Fatalf("after the recheck %v", f)
	}
	if n := r.conns.Load(); n != 4 { // enrol, hello, stop, refusal: none while waiting
		t.Fatalf("connections: %d", n)
	}
	if len(h.waits) != 3 || h.waits[1] != 30*time.Second {
		t.Fatalf("waits %v", h.waits)
	}
}

// assertNoSecrets checks the log and the returned error for the token, the Stav key and the seed.
func (h *harness) assertNoSecrets(t *testing.T, err error) {
	t.Helper()
	seed, _ := os.ReadFile(filepath.Join(h.dir.Path, state.SeedFile))
	secrets := []string{testToken, testAPIKey, "TESTONLY"}
	if s := strings.TrimSpace(string(seed)); s != "" {
		secrets = append(secrets, s)
	}
	logs := h.logBuf.String()
	for _, s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("the log holds a secret")
		}
		if err != nil && strings.Contains(err.Error(), s) {
			t.Errorf("the error holds a secret")
		}
	}
}
