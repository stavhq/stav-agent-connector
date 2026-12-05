//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/link"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/probe"
	"github.com/stavhq/stav-agent-connector/internal/signed"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/task"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// TestMain lets the test binary be the real command, for the runner.
func TestMain(m *testing.M) {
	if os.Getenv("E2E_AS_COMMAND") == "1" {
		os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

const (
	canary  = "Kari-Nordmann-4711"
	e2eKey  = "sk_stav_live_" + "TESTONLY_not_a_real_key_0000000000000000"
	agentID = "00000000-0000-4000-8000-000000000001"
	teamID  = "00000000-0000-4000-8000-000000000002"
)

// The harness: a shell script that calls a model through the proxy and then answers. Its first
// answer holds the canary in every place an answer has; its second is right.
const script = `
cat > "$E2E_DIR/prompt"
env > "$E2E_DIR/env"
code=$(curl -s -o "$E2E_DIR/model" -w '%{http_code}' -H "Authorization: Bearer $STAV_API_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"m","messages":[{"role":"user","content":"CANARY"}]}' "$STAV_BASE_URL/chat/completions")
[ "$code" = 200 ] || exit 9
refused=$(curl -s -H "x-api-key: $STAV_API_KEY" -d '{"messages":[],"tools":[{"type":"web_search_20250305"}]}' "$STAV_BASE_URL/messages")
echo '{"tool_calls":2,"sub_agents":0}' > "$STAV_COUNTS_FILE"
echo "CANARY $refused"
if grep -q 'place the second task' "$E2E_DIR/prompt"; then
  echo '{"outcome":"cannot","reason":"no_access","missing":"CANARY","report":"CANARY"}'
elif grep -q 'place the third task' "$E2E_DIR/prompt"; then
  town=$("$E2E_BIN" ask --reason needs_answer "CANARY which town?")
  [ "$town" = "CANARY Oslo" ] && echo '{"outcome":"done","fields":{"seen":true},"report":""}'
elif [ -e "$E2E_DIR/once" ]; then
  echo '{"outcome":"done","fields":{"seen":true,"errors":12},"report":"CANARY"}'
else
  touch "$E2E_DIR/once"
  echo '{"outcome":"done","fields":{"seen":"CANARY","errors":12,"CANARY":1},"report":"CANARY"}'
fi
echo "CANARY" >&2
`

// relay plays the broker and keeps every byte it gets.
type relay struct {
	t    *testing.T
	mu   sync.Mutex
	got  bytes.Buffer
	on   func(ctx context.Context, n int, c *websocket.Conn)
	n    int
	done chan struct{}
	view func(ctx context.Context, c *websocket.Conn) // the relay's and the viewer's side of /watch
}

func (r *relay) read(ctx context.Context, c *websocket.Conn) map[string]any {
	_, raw, err := c.Read(ctx)
	if err != nil {
		return nil
	}
	r.mu.Lock()
	r.got.Write(raw)
	r.got.WriteByte('\n')
	r.mu.Unlock()
	var m map[string]any
	json.Unmarshal(raw, &m)
	return m
}

func (r *relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	c, err := websocket.Accept(w, req, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	ctx := req.Context()
	say := func(v any) {
		b, _ := json.Marshal(v)
		c.Write(ctx, websocket.MessageText, b)
	}
	say(map[string]any{"type": "challenge", "nonce": base64.StdEncoding.EncodeToString(make([]byte, 32))})
	if r.read(ctx, c) == nil {
		return
	}
	say(map[string]any{"type": "welcome", "agent_id": agentID, "team_id": teamID})
	if req.URL.Path == "/watch" {
		r.view(ctx, c)
		return
	}
	if h := r.read(ctx, c); h["type"] != "hello" || fmt.Sprint(h["access"]) != "[git.read postgres.read]" {
		r.t.Errorf("hello %v", h)
	}
	r.n++
	r.on(ctx, r.n, c)
}

// viewer is the computer of a person who may answer.
type viewer struct {
	key  watchwire.Key
	pass *ecdsa.PrivateKey
}

const personID = "auth0|kari"

func pairViewer(t *testing.T, dir *state.Dir) *viewer {
	t.Helper()
	pass, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&pass.PublicKey)
	v := &viewer{watchwire.NewKey(), pass}
	key, err := dir.WatchKey()
	if err == nil {
		err = dir.AddDevice(state.Device{PublicKey: base64.StdEncoding.EncodeToString(v.key.Public), UserID: personID, Name: canary + "-Mac", CanAnswer: true, PairedAt: 1,
			Pairing: "p", Passkey: passkey.Credential{ID: "cGFzcw", Alg: passkey.ES256, PublicKey: base64.RawURLEncoding.EncodeToString(der)}}, key.Private)
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// watch opens a view and answers the first question, after waiting is closed.
func (v *viewer) watch(ctx context.Context, rl *relay, c *websocket.Conn, dir *state.Dir, waiting chan struct{}) error {
	const device = "00000000-0000-4000-8000-000000000003"
	write := func(kind byte, b []byte) { c.Write(ctx, websocket.MessageBinary, watchwire.Pack(kind, 1, b)) }
	read := func() ([]byte, error) {
		for {
			_, raw, err := c.Read(ctx)
			if err != nil {
				return nil, err
			}
			rl.mu.Lock()
			rl.got.Write(raw)
			rl.mu.Unlock()
			if kind, _, b, _ := watchwire.Unpack(raw); kind == watchwire.HeadClose {
				return nil, fmt.Errorf("closed: %s", b)
			} else if kind == watchwire.HeadData {
				return b, nil
			}
		}
	}
	open, _ := json.Marshal(map[string]any{"kind": "watch", "user_id": personID, "device_id": device,
		"device_public_key": base64.StdEncoding.EncodeToString(v.key.Public), "may_answer": true})
	write(watchwire.HeadOpen, open)
	key, err := dir.WatchKey()
	if err != nil {
		return err
	}
	hs, err := watchwire.Side{Initiator: true, Static: v.key, Peer: key.Public,
		Names: watchwire.Names{Kind: watchwire.KindWatch, AgentID: agentID, TeamID: teamID, UserID: personID, DeviceID: device}}.Start()
	if err != nil {
		return err
	}
	for hs.Session() == nil {
		m, err := hs.Write()
		if err != nil {
			return err
		}
		write(watchwire.HeadData, m)
		if m, err = read(); err == nil {
			err = hs.Read(m)
		}
		if err != nil {
			return err
		}
	}
	sess := hs.Session()
	say := func(f map[string]any) {
		b, _ := json.Marshal(f)
		m, _ := sess.Seal(b)
		write(watchwire.HeadData, m)
	}
	for {
		m, err := read()
		if err == nil {
			m, err = sess.Open(m)
		}
		if err != nil {
			return err
		}
		var f map[string]any
		json.Unmarshal(m, &f)
		switch f["t"] {
		case "number":
			b64 := base64.RawURLEncoding.EncodeToString
			client := fmt.Appendf(nil, `{"type":"webauthn.get","challenge":%q,"origin":"https://stav.ai","crossOrigin":false}`,
				b64(passkey.WatchChallenge(sess.Hash, f["number"].(string))))
			host := sha256.Sum256([]byte("stav.ai"))
			auth := append(host[:], 5, 0, 0, 0, 1)
			sum := sha256.Sum256(client)
			signed := sha256.Sum256(append(bytes.Clone(auth), sum[:]...))
			sig, _ := ecdsa.SignASN1(rand.Reader, v.pass, signed[:])
			say(map[string]any{"t": "passkey", "id": "cGFzcw", "client_data": b64(client), "auth_data": b64(auth), "signature": b64(sig)})
		case "ask":
			if f["text"] != canary+" which town?" {
				return fmt.Errorf("asked %v", f)
			}
			select {
			case <-waiting:
			case <-ctx.Done():
				return ctx.Err()
			}
			say(map[string]any{"t": "answer", "id": f["id"], "text": canary + " Oslo"})
		case "ask_over":
			if f["state"] != "answered" || f["you"] != true {
				return fmt.Errorf("over %v", f)
			}
			return nil
		}
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// One task from frame to frame through every part: relay, link, task, runner subcommand, a shell
// script as the harness, model proxy, gateway.
func TestEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	tmp := t.TempDir()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		if q.Header.Get("Authorization") != "Bearer "+e2eKey || len(q.Header.Get("X-Stav-Run-Id")) != 32 || !strings.Contains(string(b), canary) {
			t.Errorf("the gateway got %v %s", q.Header, b)
		}
		w.Header().Set("X-Stav-Cost", "0.0042")
		w.Header().Set("X-Stav-Cost-Currency", "NOK")
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}],"usage":{"prompt_tokens":100,"completion_tokens":20}}`, canary)
	}))
	defer gateway.Close()

	// The runner, as its own process.
	put := func(name, text string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tokenFile := put("token", strings.Repeat("t", 40))
	runnerAddr, proxyAddr := freePort(t), freePort(t)
	runner := exec.Command(os.Args[0], "runner", "--listen", runnerAddr, "--token-file", tokenFile,
		"--tools", put("tools.json", `{"tools":[{"name":"q","system":"postgres","read_only":true}]}`), "--",
		"/bin/sh", "-c", strings.ReplaceAll(script, "CANARY", canary))
	runner.Env = append(os.Environ(), "E2E_AS_COMMAND=1", "E2E_DIR="+tmp, "E2E_BIN="+os.Args[0])
	var runnerLog bytes.Buffer
	runner.Stderr = &runnerLog
	if err := runner.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		runner.Process.Signal(os.Interrupt)
		if err := runner.Wait(); err != nil {
			t.Errorf("the runner: %v\n%s", err, runnerLog.String())
		}
		// The harness's own standard error passes through; the runner adds nothing of a run to it.
		own := strings.ReplaceAll(runnerLog.String(), canary+"\n", "")
		if strings.Contains(own, canary) || strings.Contains(own, "second task") {
			t.Error("the runner logs what the harness was told or wrote")
		}
	}()

	// The connector, with a setup check that passed (the real one needs a second OS user).
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(fmt.Sprintf(`{"access":["git.read"],"harness_user":"1","probe_result_file":"/p/r.json","state_dir":%q,
		"harness_url":"http://%s","harness_token_file":%q,"gateway_url":%q,"model_proxy_listen":%q}`,
		filepath.Join(tmp, "state"), runnerAddr, tokenFile, gateway.URL, proxyAddr)), def)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := state.Create(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.NewPendingKey(); err != nil {
		t.Fatal(err)
	}
	if err := dir.CommitEnrolment(state.Agent{AgentID: agentID, TeamID: teamID}, e2eKey); err != nil {
		t.Fatal(err)
	}
	token, err := harness.ReadToken(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	c := &common{def: def, cfg: cfg, runner: harness.New(cfg.HarnessURL, token), timings: task.Timings{Poll: 50 * time.Millisecond, Progress: 50 * time.Millisecond}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for {
		if _, err := c.access(ctx); err == nil {
			break
		} else if ctx.Err() != nil {
			t.Fatal(err, runnerLog.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	person := pairViewer(t, dir)

	// The broker: one task, a lost connection, the same result again, a second task, and a third that
	// asks a person.
	const budget = `"budget":{"tokens":10000,"cost_micro":1000000,"minutes":2,"tool_calls":50,"sub_agents":0}`
	one, two, three := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 32)
	results := map[string][]map[string]any{}
	waiting := make(chan struct{}) // the broker was told that the task waits for a person
	told := sync.OnceFunc(func() { close(waiting) })
	viewed := make(chan error, 1)
	rl := &relay{t: t, done: make(chan struct{})}
	untilResult := func(ctx context.Context, conn *websocket.Conn) {
		for {
			f := rl.read(ctx, conn)
			if f["type"] == "progress" && f["task_id"] == three && f["waiting"] == "needs_answer" && f["waits"] == 1.0 {
				told()
			}
			if f == nil || f["type"] == "result" {
				id, _ := f["task_id"].(string)
				rl.mu.Lock()
				results[id] = append(results[id], f)
				rl.mu.Unlock()
				return
			}
		}
	}
	rl.on = func(ctx context.Context, n int, conn *websocket.Conn) {
		if n == 1 {
			conn.Write(ctx, websocket.MessageText, []byte(`{"type":"task","task_id":"`+one+`","definition":"1","template":{"task":"Did {name} come?","inputs":{"name":{"type":"enum","values":["refill","debit"],"value":"refill"}},"needs":["postgres.read"],"answer":{"seen":{"type":"bool"},"errors":{"type":"int","min":0,"max":99}},`+budget+`}}`))
			untilResult(ctx, conn)
			return // the connection is lost
		}
		untilResult(ctx, conn)
		conn.Write(ctx, websocket.MessageText, []byte(`{"type":"task","task_id":"`+two+`","definition":"1","template":{"task":"place the second task","answer":{"seen":{"type":"bool"}},`+budget+`}}`))
		untilResult(ctx, conn)
		conn.Write(ctx, websocket.MessageText, []byte(`{"type":"task","task_id":"`+three+`","definition":"1","template":{"task":"place the third task","answer":{"seen":{"type":"bool"}},`+budget+`}}`))
		untilResult(ctx, conn)
		close(rl.done)
		conn.Close(frames.CloseRefused, "")
	}
	rl.view = func(ctx context.Context, conn *websocket.Conn) {
		viewed <- person.watch(ctx, rl, conn, dir, waiting)
		conn.Read(ctx) // until the connector ends
	}
	srv := httptest.NewServer(rl)
	defer srv.Close()
	c.relay = "ws" + strings.TrimPrefix(srv.URL, "http") + "/agent"

	var log bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&log, nil))
	decide := func() (link.Decision, error) {
		set, err := c.access(ctx)
		if err != nil {
			return link.Decision{Wait: true}, nil
		}
		return decideOn(c, lg, set, signed.Answer{Good: true, KeyListSeq: 1, RevocationSeq: 1, RecheckAt: time.Now().Add(time.Hour)}, probe.Verdict{OK: true, ExpiresAt: time.Now().Add(time.Hour)})
	}
	c.serve(ctx, dir, decide, lg)
	select {
	case <-rl.done:
	default:
		t.Fatal("the tasks did not end\n", log.String(), "\n", runnerLog.String())
	}

	r := results[one]
	if len(r) != 2 || fmt.Sprint(r[0]) != fmt.Sprint(r[1]) {
		t.Fatal("the result did not come again", r)
	}
	if r[0]["state"] != "done" || fmt.Sprint(r[0]["fields"]) != "map[errors:12 seen:true]" || r[0]["model_calls"] != 2.0 || r[0]["tool_calls"] != 4.0 ||
		r[0]["cost_micro"] != 8400.0 || r[0]["currency"] != "NOK" || r[0]["input_tokens"] != 200.0 {
		t.Fatal(r[0], log.String())
	}
	if s := results[two]; len(s) != 1 || s[0]["state"] != "cannot" || s[0]["reason"] != "no_access" || s[0]["missing"] != nil {
		t.Fatal(s)
	}
	if err := <-viewed; err != nil {
		t.Fatal("the viewer:", err)
	}
	if s := results[three]; len(s) != 1 || s[0]["state"] != "done" {
		t.Fatal(s, log.String())
	}

	file := func(p string) string { b, _ := os.ReadFile(filepath.Join(tmp, p)); return string(b) }
	// The canary is real: it is in the report. It is in nothing that left, and in no log.
	if n := strings.Count(file("state/reports/"+one+".json"), canary); n < 4 {
		t.Fatal("the report holds too little", n)
	}
	var asked struct{ Questions []ask.Record }
	json.Unmarshal([]byte(file("state/reports/"+three+".json")), &asked)
	if q := asked.Questions; len(q) != 1 || q[0].Text != canary+" which town?" || q[0].Answer != canary+" Oslo" || q[0].UserID != personID || q[0].Computer != canary+"-Mac" {
		t.Fatalf("%+v", q)
	}
	for name, text := range map[string]string{"the bytes sent to the relay": rl.got.String(), "the connector's log": log.String(),
		"the crossing log": file("state/crossings.jsonl"), "the outbox": file("state/outbox.json")} {
		if text == "" || strings.Contains(text, canary) {
			t.Errorf("%s: empty, or it holds the canary", name)
		}
	}
	if !strings.Contains(file("prompt"), "place the third task") || !strings.Contains(file("state/reports/"+one+".json"), "Did refill come?") ||
		!strings.Contains(file("state/reports/"+one+".json"), "provider_tool_refused") {
		t.Error("the harness did not get the task, or the proxy let a provider tool by")
	}
	if strings.Contains(file("env")+file("prompt")+file("state/reports/"+one+".json")+rl.got.String()+log.String(), e2eKey) {
		t.Error("the Stav key got out")
	}
}
