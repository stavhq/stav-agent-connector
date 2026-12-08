//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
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

	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/link"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/probe"
	"github.com/stavhq/stav-agent-connector/internal/screen"
	"github.com/stavhq/stav-agent-connector/internal/signed"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/task"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// screenCanary is what the harness prints on its terminal. The script builds it from two halves, so
// the runner's command line never holds it whole.
const screenCanary = "Screen-Ola0042"

// The harness under run-harness: it prints the canary on its screen, asks a person through the
// connector, and writes its answer to the file run-harness gave it.
const screenScript = `
printf '%s-%s\n' Screen Ola0042
town=$("$E2E_BIN" ask --reason needs_answer "CANARY which town?")
[ "$town" = "CANARY Oslo" ] && printf '{"outcome":"done","fields":{"seen":true},"report":""}' > "$STAV_ANSWER_FILE"
`

// AC-9b with the harness under the launcher, through every part: the runner starts run-harness,
// which shows the harness's terminal to the connector's socket; a person watching turns the screen
// on and sees it (clause 6, end to end); the harness asks through the connector and the task reaches
// waiting_for_person (clause 9); and the screen text is in no log, report, crossing log or state
// file, nor in what the runner wrote (the canary part of clauses 3 and 7).
func TestEndToEndWithTheScreen(t *testing.T) {
	tmp := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "sc") // macOS allows 104 bytes in a socket path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "screen.sock")

	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer gateway.Close()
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
		os.Args[0], "run-harness", "--screen", "unix://"+sock, "--size", "60x10", "--",
		"/bin/sh", "-c", strings.ReplaceAll(screenScript, "CANARY", canary))
	runner.Env = append(os.Environ(), "E2E_AS_COMMAND=1", "E2E_BIN="+os.Args[0])
	var runnerLog bytes.Buffer
	runner.Stderr = &runnerLog
	runner.Stdout = &runnerLog
	if err := runner.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		runner.Process.Signal(os.Interrupt)
		runner.Wait()
		if leaks(runnerLog.String()) {
			t.Error("the runner or run-harness wrote the screen")
		}
	}()

	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(fmt.Sprintf(`{"access":["git.read"],"harness_user":"1","probe_result_file":"/p/r.json","state_dir":%q,
		"harness_url":"http://%s","harness_token_file":%q,"gateway_url":%q,"model_proxy_listen":%q,
		"screen_socket":"unix://%s","harness_asks_through_connector":true}`,
		filepath.Join(tmp, "state"), runnerAddr, tokenFile, gateway.URL, proxyAddr, sock)), def)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := state.Create(cfg.StateDir)
	if err == nil {
		_, err = dir.NewPendingKey()
	}
	if err == nil {
		err = dir.CommitEnrolment(state.Agent{AgentID: agentID, TeamID: teamID}, e2eKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	token, err := harness.ReadToken(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&log, nil))
	c := &common{def: def, cfg: cfg, harnessUID: os.Getuid(), runner: harness.New(cfg.HarnessURL, token),
		timings: task.Timings{Poll: 50 * time.Millisecond, Progress: 50 * time.Millisecond}}
	// What cmdRun does before serve.
	if c.screen, err = screen.Listen(screen.Options{Path: cfg.ScreenSocket, HarnessUID: uint32(c.harnessUID), Log: lg}); err != nil {
		t.Fatal(err)
	}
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

	const budget = `"budget":{"tokens":10000,"cost_micro":1000000,"minutes":2,"tool_calls":50,"sub_agents":0}`
	id := strings.Repeat("3", 32)
	var result map[string]any
	waiting := make(chan struct{})
	told := sync.OnceFunc(func() { close(waiting) })
	viewed := make(chan error, 1)
	viewerDone := make(chan struct{})
	rl := &relay{t: t, done: make(chan struct{})}
	rl.on = func(ctx context.Context, _ int, conn *websocket.Conn) {
		conn.Write(ctx, websocket.MessageText, []byte(`{"type":"task","task_id":"`+id+`","definition":"1","template":{"task":"place the task","answer":{"seen":{"type":"bool"}},`+budget+`}}`))
		for {
			f := rl.read(ctx, conn)
			if f["type"] == "progress" && f["task_id"] == id && f["waiting"] == "needs_answer" {
				told() // the task waits for a person
			}
			if f == nil || f["type"] == "result" {
				result = f
				break
			}
		}
		// The viewer must see the run end (screen_none) before the connector stops.
		select {
		case <-viewerDone:
		case <-time.After(20 * time.Second):
		}
		close(rl.done)
		conn.Close(frames.CloseRefused, "")
	}
	rl.view = func(ctx context.Context, conn *websocket.Conn) {
		viewed <- person.watchScreen(ctx, rl, conn, dir, waiting)
		close(viewerDone)
		conn.Read(ctx)
	}
	srv := httptest.NewServer(rl)
	defer srv.Close()
	c.relay = "ws" + strings.TrimPrefix(srv.URL, "http") + "/agent"
	decide := func() (link.Decision, error) {
		set, err := c.access(ctx)
		if err != nil {
			return link.Decision{Wait: true}, nil
		}
		return decideOn(c, lg, set, signed.Answer{Good: true, KeyListSeq: 1, RevocationSeq: 1, RecheckAt: time.Now().Add(time.Hour)},
			probe.Verdict{OK: true, ExpiresAt: time.Now().Add(time.Hour)})
	}
	c.serve(ctx, dir, decide, lg)
	select {
	case <-rl.done:
	default:
		t.Fatal("the task did not end\n", log.String(), "\n", runnerLog.String())
	}
	if err := <-viewed; err != nil {
		t.Fatal("the viewer:", err, "\n", log.String(), "\n", runnerLog.String())
	}
	if result["state"] != "done" {
		t.Fatal(result, log.String(), runnerLog.String())
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Error("the screen socket is still there after serve ended")
	}

	// The screen went to the person only: nowhere on this machine and nowhere in the clear.
	stored := map[string]string{"the connector's log": log.String(), "the bytes sent to the relay": rl.got.String()}
	filepath.WalkDir(tmp, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			stored[p] = string(b)
		}
		return nil
	})
	for name, text := range stored {
		if leaks(text) {
			t.Errorf("%s holds the screen", name)
		}
	}
	if !strings.Contains(log.String(), "task_ended") || !strings.Contains(stored[filepath.Join(tmp, "state", "reports", id+".json")], canary+" which town?") {
		t.Error("the log or the report is not where the test looks")
	}
}

// leaks reports whether text holds the screen canary, whole or as the cells of a run.
func leaks(text string) bool {
	cells := make([]string, 0, len(screenCanary))
	for _, r := range screenCanary {
		cells = append(cells, string(r))
	}
	return strings.Contains(text, screenCanary) || strings.Contains(text, strings.Join(cells, `","`))
}

// watchScreen opens a view, turns the screen on, and answers the question only once the canary is
// on the screen it was sent and the broker was told the task waits for a person. It returns when the
// screen says no launcher is connected, after the run.
func (v *viewer) watchScreen(ctx context.Context, rl *relay, c *websocket.Conn, dir *state.Dir, waiting chan struct{}) error {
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
	type inner struct {
		raw []byte
		err error
	}
	got := make(chan inner)
	go func() {
		for {
			m, err := read()
			if err == nil {
				m, err = sess.Open(m)
			}
			select {
			case got <- inner{m, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var g grid
	var askID string
	sawCanary, answered, over, wait := false, false, false, waiting
	received := 0
	for {
		var in inner
		select {
		case in = <-got:
		case <-wait:
			wait = nil
		case <-ctx.Done():
			return fmt.Errorf("canary seen %v, asked %q, answered %v, over %v: %w", sawCanary, askID, answered, over, ctx.Err())
		}
		if in.raw != nil || in.err != nil {
			if in.err != nil {
				return in.err
			}
			var f map[string]any
			if err := json.Unmarshal(in.raw, &f); err != nil {
				return err
			}
			switch f["t"] {
			case "number":
				say(passkeyAnswer(v.pass, sess.Hash, f["number"].(string)))
			case "open":
				say(map[string]any{"t": "screen_on"})
			case "screen", "screen_none":
				received += len(in.raw)
				say(map[string]any{"t": "screen_read", "n": received})
				if f["t"] == "screen_none" {
					if over && sawCanary {
						return nil // the run is over and its screen is gone
					}
					break
				}
				if err := g.apply(in.raw); err != nil {
					return err
				}
				sawCanary = sawCanary || g.holds(screenCanary)
			case "ask":
				if f["text"] != canary+" which town?" {
					return fmt.Errorf("asked %v", f)
				}
				askID, _ = f["id"].(string)
			case "ask_over":
				if f["state"] != "answered" || f["you"] != true {
					return fmt.Errorf("over %v", f)
				}
				over = true
			}
		}
		if !answered && askID != "" && sawCanary && wait == nil {
			say(map[string]any{"t": "answer", "id": askID, "text": canary + " Oslo"})
			answered = true
		}
	}
}

func passkeyAnswer(pass *ecdsa.PrivateKey, hash []byte, number string) map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	client := fmt.Appendf(nil, `{"type":"webauthn.get","challenge":%q,"origin":"https://stav.ai","crossOrigin":false}`,
		b64(passkey.WatchChallenge(hash, number)))
	host := sha256.Sum256([]byte("stav.ai"))
	auth := append(host[:], 5, 0, 0, 0, 1)
	sum := sha256.Sum256(client)
	signed := sha256.Sum256(append(bytes.Clone(auth), sum[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, pass, signed[:])
	return map[string]any{"t": "passkey", "id": "cGFzcw", "client_data": b64(client), "auth_data": b64(auth), "signature": b64(sig)}
}

// grid is the viewer's screen, drawn from `screen` frames as WATCH.md § The screen says.
type grid struct {
	cols, rows int
	cells      []string
}

func (g *grid) apply(raw []byte) error {
	var f struct {
		Snap       bool `json:"snap"`
		Cols, Rows int
		Runs       []screen.Run `json:"runs"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	if f.Snap {
		g.cols, g.rows = f.Cols, f.Rows
		g.cells = make([]string, f.Cols*f.Rows)
		for i := range g.cells {
			g.cells[i] = " "
		}
	}
	if g.cells == nil {
		return fmt.Errorf("an update before a snapshot: %s", raw)
	}
	for _, r := range f.Runs {
		x := r.X
		for _, t := range r.T {
			if r.Y < 0 || r.Y >= g.rows || x < 0 || x+int(r.W) > g.cols || r.W < 1 {
				return fmt.Errorf("a run off the screen: %s", raw)
			}
			g.cells[r.Y*g.cols+x] = t
			if r.W == 2 {
				g.cells[r.Y*g.cols+x+1] = ""
			}
			x += int(r.W)
		}
	}
	return nil
}

func (g *grid) holds(s string) bool {
	for y := 0; y < g.rows; y++ {
		if strings.Contains(strings.Join(g.cells[y*g.cols:(y+1)*g.cols], ""), s) {
			return true
		}
	}
	return false
}
