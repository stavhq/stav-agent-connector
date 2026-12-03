//go:build unix

package runner

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/harness"
)

var (
	token = strings.Repeat("t", 40)
	idA   = strings.Repeat("a", 32)
	idB   = strings.Repeat("b", 32)
)

type rig struct {
	c    *harness.Client
	base string
	dir  string
	stop func()
}

// start runs the runner with a shell script as the harness.
func start(t *testing.T, script string) *rig {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "token"), []byte(token), 0o600)
	os.WriteFile(filepath.Join(dir, "tools.json"), []byte(`{"tools":[{"name":"q","system":"postgres","read_only":true}]}`), 0o600)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	t.Setenv("RIG_DIR", dir)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, Options{Listen: addr, TokenFile: filepath.Join(dir, "token"), ToolsFile: filepath.Join(dir, "tools.json"),
			Command: []string{"/bin/sh", "-c", script}, Log: slog.New(slog.DiscardHandler), grace: 300 * time.Millisecond})
	}()
	r := &rig{c: harness.New("http://"+addr, token), base: "http://" + addr, dir: dir}
	stopped := false
	r.stop = func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(r.stop)
	for range 500 {
		if _, err := r.c.Status(context.Background()); err == nil {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the runner does not answer")
	return nil
}

func request(id string, seconds int64) harness.Request {
	return harness.Request{RunID: id, Prompt: "the prompt", Model: harness.Model{BaseURL: "http://127.0.0.1:1/v1", APIKey: "k"}, MaxSeconds: seconds}
}

// pid reads a process number a script wrote.
func (r *rig) pid(t *testing.T, name string) int {
	t.Helper()
	for range 500 {
		b, _ := os.ReadFile(filepath.Join(r.dir, name))
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			return n
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s", name)
	return 0
}

func dead(pid int) bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) }

func TestARun(t *testing.T) {
	t.Setenv("STAV_API_KEY", "from outside")
	r := start(t, `echo '{"tool_calls":4,"sub_agents":2}' > "$STAV_COUNTS_FILE"
echo not for stdout >&2
printf '%s|%s|%s|%s' "$(cat)" "$STAV_BASE_URL" "$STAV_API_KEY" "$STAV_RUN_ID"`)
	ctx := context.Background()
	res, err := r.c.Run(ctx, request(idA, 10))
	if err != nil || res.Status != "finished" || res.Output != "the prompt|http://127.0.0.1:1/v1|k|"+idA || res.ToolCalls != 4 || res.SubAgents != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if n, err := r.c.Counts(ctx, idA); err != nil || n.ToolCalls != 4 {
		t.Fatal(n, err)
	}
	if _, err := r.c.Counts(ctx, idB); err == nil {
		t.Fatal("counts of a run that never was")
	}
	// The repair run has the same id.
	if res, err := r.c.Run(ctx, request(idA, 10)); err != nil || res.Status != "finished" {
		t.Fatal(res, err)
	}
	if s, err := r.c.Status(ctx); err != nil || !s.Idle {
		t.Fatal(s, err)
	}
}

func TestFailedAndCountsNeverGoDown(t *testing.T) {
	r := start(t, `echo '{"tool_calls":5,"sub_agents":1}' > "$STAV_COUNTS_FILE"; touch "$RIG_DIR/up"
while [ ! -e "$RIG_DIR/go" ]; do sleep 0.02; done
echo '{"tool_calls":1,"sub_agents":1}' > "$STAV_COUNTS_FILE"; echo part; exit 3`)
	ctx := context.Background()
	done := make(chan harness.Result, 1)
	go func() { res, _ := r.c.Run(ctx, request(idA, 10)); done <- res }()
	for {
		if n, err := r.c.Counts(ctx, idA); err == nil && n.ToolCalls == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s, _ := r.c.Status(ctx); s.Idle || s.RunID != idA {
		t.Fatal(s)
	}
	if _, err := r.c.Run(ctx, request(idB, 10)); !errors.Is(err, harness.ErrRefused) {
		t.Fatal("a second run at the same time:", err)
	}
	os.WriteFile(filepath.Join(r.dir, "go"), nil, 0o600)
	if res := <-done; res.Status != "failed" || res.Output != "part\n" || res.ToolCalls != 5 {
		t.Fatalf("%+v", res)
	}
}

func TestCancelTimeoutAndDropEndEveryProcess(t *testing.T) {
	// The harness and its child both ignore the polite stop.
	const script = `trap '' TERM; (trap '' TERM; while :; do sleep 0.05; done) & echo $! > "$RIG_DIR/child"; echo $$ > "$RIG_DIR/main"; echo early; while :; do sleep 0.05; done`
	for _, how := range []string{"cancel", "timeout", "drop", "shutdown"} {
		t.Run(how, func(t *testing.T) {
			r := start(t, script)
			ctx, drop := context.WithCancel(context.Background())
			defer drop()
			seconds := int64(30)
			if how == "timeout" {
				seconds = 1
			}
			done := make(chan harness.Result, 1)
			go func() { res, _ := r.c.Run(ctx, request(idA, seconds)); done <- res }()
			main, child := r.pid(t, "main"), r.pid(t, "child")
			switch how {
			case "cancel":
				if err := r.c.Cancel(ctx, idB); err == nil {
					t.Fatal("cancelled a run that is not there")
				}
				if err := r.c.Cancel(ctx, idA); err != nil {
					t.Fatal(err)
				}
			case "drop":
				drop()
			case "shutdown":
				r.stop()
			}
			res := <-done
			if want := map[string]string{"cancel": "cancelled", "timeout": "timeout"}[how]; want != "" && (res.Status != want || res.Output != "early\n") {
				t.Fatalf("%+v", res)
			}
			if how != "shutdown" {
				for {
					s, err := r.c.Status(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					if s.Idle {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			if !dead(main) || !dead(child) {
				t.Fatal("idle, and a process of the run is alive")
			}
		})
	}
}

func TestALeftoverEndsWithTheRun(t *testing.T) {
	r := start(t, `(trap '' TERM HUP; while :; do sleep 0.05; done) & echo $! > "$RIG_DIR/child"; echo out`)
	begin := time.Now()
	res, err := r.c.Run(context.Background(), request(idA, 30))
	if err != nil || res.Status != "finished" || res.Output != "out\n" || time.Since(begin) > 10*time.Second {
		t.Fatalf("%+v %v", res, err)
	}
	if !dead(r.pid(t, "child")) {
		t.Fatal("the leftover is alive")
	}
}

func TestKeepsTheEndOfLongOutput(t *testing.T) {
	r := start(t, `head -c 6000000 /dev/zero | tr '\0' x; printf END`)
	res, err := r.c.Run(context.Background(), request(idA, 30))
	if err != nil || len(res.Output) != harness.MaxOutput || !strings.HasSuffix(res.Output, "xEND") {
		t.Fatal(len(res.Output), err)
	}
}

func TestRefusals(t *testing.T) {
	r := start(t, `cat`)
	ctx := context.Background()
	for _, tok := range []string{"", "x", token + "x"} {
		if _, err := harness.New(r.base, tok).Status(ctx); !errors.Is(err, harness.ErrRefused) {
			t.Error("token accepted:", tok)
		}
	}
	for _, body := range []string{
		``, `{}`, `{"run_id":"` + idA + `","prompt":"p","model":{"base_url":"http://h/v1","api_key":"k"}}`,
		`{"run_id":"../x","prompt":"p","model":{"base_url":"http://h/v1","api_key":"k"},"max_seconds":1}`,
		`{"run_id":"` + idA + `","prompt":"p","model":{"base_url":"http://h/v1","api_key":"k\u0000"},"max_seconds":1}`,
		`{"run_id":"` + idA + `","prompt":"p","model":{"base_url":"http://h/v1","api_key":"k"},"max_seconds":0}`,
		`{"run_id":"` + idA + `","prompt":"p","prompt":"q","model":{"base_url":"http://h/v1","api_key":"k"},"max_seconds":1}`,
	} {
		req, _ := http.NewRequest("POST", r.base+"/v1/runs", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Errorf("%s: %d", body, resp.StatusCode)
		}
	}
	if raw, err := r.c.Tools(ctx); err != nil || !strings.Contains(string(raw), "postgres") {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(r.dir, "tools.json"), []byte(`{"tools":`), 0o600)
	if _, err := r.c.Tools(ctx); err == nil {
		t.Fatal("a broken tool list was served")
	}
}

func TestListen(t *testing.T) {
	dir := t.TempDir()
	tools := filepath.Join(dir, "tools.json")
	os.WriteFile(tools, []byte(`{"tools":[]}`), 0o600)
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte(token), 0o600)
	for _, c := range []struct{ listen, token string }{{"0.0.0.0:1", tok}, {"8.8.8.8:1", tok}, {":1", tok}, {"127.0.0.1:18999", ""}, {"unix://x", ""}} {
		if err := Serve(context.Background(), Options{Listen: c.listen, TokenFile: c.token, ToolsFile: tools, Command: []string{"true"}, Log: slog.New(slog.DiscardHandler)}); err == nil {
			t.Errorf("%+v: accepted", c)
		}
	}
	sdir, err := os.MkdirTemp("/tmp", "r") // a socket path is at most ~100 characters
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sdir)
	sock := filepath.Join(sdir, "s")
	for range 2 { // the second time over the socket the first left behind
		l, err := listen(Options{Listen: "unix://" + sock})
		if err != nil {
			t.Fatal(err)
		}
		if info, _ := os.Stat(sock); info.Mode().Perm() != 0o660 {
			t.Fatalf("mode %o", info.Mode().Perm())
		}
		if _, err := listen(Options{Listen: "unix://" + sock}); err == nil {
			t.Fatal("took a socket that is in use")
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		l.Close()
	}
}
