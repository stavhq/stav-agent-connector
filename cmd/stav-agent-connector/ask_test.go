//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/meter"
)

type ran struct {
	code     int
	out, err string
}

func runAsk(ctx context.Context, args ...string) ran {
	var out, errb bytes.Buffer
	code := cmdAsk(ctx, args, &out, &errb)
	return ran{code, out.String(), errb.String()}
}

func fastAsk(t *testing.T) {
	again, patience := askAgain, askPatience
	askAgain, askPatience = 10*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { askAgain, askPatience = again, patience })
}

func TestAskCommand(t *testing.T) {
	fastAsk(t)
	const answered = `200 {"state":"answered","answer":"staging"}`
	for name, c := range map[string]struct {
		replies []string // the last one again and again
		code    int
		out     string
		calls   int // 0: more than one
	}{
		"answered":                 {[]string{answered}, 0, "staging\n", 1},
		"waiting first":            {[]string{`200 {"state":"waiting"}`, `200 {"state":"waiting"}`, answered}, 0, "staging\n", 3},
		"broken, cut off, 502":     {[]string{"drop", `200 {"state":`, "502 ", "503 ", answered}, 0, "staging\n", 5},
		"too many":                 {[]string{`200 {"state":"too_many"}`}, 3, "", 1},
		"no run":                   {[]string{`503 {"error":"no_run"}`}, 1, "", 1},
		"not the key":              {[]string{`401 {"error":"unauthorized"}`}, 1, "", 1},
		"too many calls":           {[]string{`429 {"error":"too_many_calls"}`}, 1, "", 1},
		"sent to another host":     {[]string{"307 "}, 1, "", 1},
		"a state it does not know": {[]string{`200 {"state":"later"}`}, 1, "", 1},
		"never there":              {[]string{"drop"}, 1, "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				b, _ := io.ReadAll(q.Body)
				if q.URL.Path != "/v1/ask" || q.Header.Get("Authorization") != "Bearer run-key" ||
					string(b) != `{"reason":"needs_answer","text":"Which?","choices":["prod","staging"]}` {
					t.Errorf("%s %v %s", q.URL.Path, q.Header, b)
				}
				r := c.replies[min(n, len(c.replies)-1)]
				n++
				if r == "drop" {
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(int(r[0]-'0')*100 + int(r[1]-'0')*10 + int(r[2]-'0'))
				io.WriteString(w, r[4:])
			}))
			t.Setenv("STAV_BASE_URL", srv.URL+"/v1")
			t.Setenv("STAV_API_KEY", "run-key")
			// No settings and no state directory: the harness's user has neither.
			t.Setenv("STAV_AGENT_CONFIG", "/nowhere")
			t.Setenv("STAV_AGENT_STATE_DIR", "/nowhere")
			got := runAsk(t.Context(), "--reason", "needs_answer", "--choice", "prod", "--choice", "staging", "Which?")
			srv.Close()
			if got.code != c.code || got.out != c.out || (got.err == "") != (c.code == 0) || strings.Contains(got.err, "run-key") {
				t.Fatalf("%+v", got)
			}
			if c.calls != n && (c.calls != 0 || n < 2) {
				t.Fatal("calls:", n)
			}
		})
	}
}

func TestAskCommandWrongUse(t *testing.T) {
	t.Setenv("STAV_BASE_URL", "http://127.0.0.1:1/v1")
	t.Setenv("STAV_API_KEY", "run-key")
	for _, args := range [][]string{{}, {"Which?"}, {"--reason", "x", "Which?"}, {"--reason", "needs_answer"}, {"--reason", "needs_answer", "Which", "one?"},
		{"--reason", "needs_answer", " "}, {"--reason", "needs_answer", "--choice", "a", "--choice", "a", "Which?"}, {"--nothing"}} {
		if got := runAsk(t.Context(), args...); got.code != 1 || got.out != "" || got.err == "" {
			t.Errorf("%q: %+v", args, got)
		}
	}
	t.Setenv("STAV_BASE_URL", "")
	if got := runAsk(t.Context(), "--reason", "needs_answer", "Which?"); got.code != 1 || !strings.Contains(got.err, "STAV_BASE_URL") {
		t.Errorf("%+v", got)
	}
}

// The command against the real proxy and desk.
func TestAskCommandJoins(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	proxy := meter.New("http://127.0.0.1:1", version, func() (string, error) { return e2eKey, nil }, func() (ed25519.PrivateKey, error) { return nil, nil }, log)
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	desk := ask.New(ask.Options{MayAnswer: func() bool { return true }, Log: log, MaxWaits: 2, MaxWait: 15 * time.Minute})
	task, ctx := desk.Begin(t.Context(), strings.Repeat("1", 32), time.Now(), 10*time.Minute)
	task.RunStarts()
	key, end := proxy.Open(ctx, meter.NewTask(strings.Repeat("1", 32), 1, 1), task)
	defer end()
	t.Setenv("STAV_BASE_URL", srv.URL+"/v1")
	t.Setenv("STAV_API_KEY", key)
	v, _ := desk.Attach("u", "c")
	next := func() ask.Event {
		t.Helper()
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		e, err := v.Next(ctx)
		if err != nil {
			t.Fatal("the viewer was told nothing")
		}
		return e
	}
	start := func(ctx context.Context, text string) chan ran {
		c := make(chan ran, 1)
		go func() { c <- runAsk(ctx, "--reason", "needs_answer", text) }()
		return c
	}
	say := func(id, text string) {
		t.Helper()
		if err := v.Answer(id, ask.Reply{Text: &text}); err != nil {
			t.Fatal(err)
		}
	}

	// A harness that stops a command after some seconds, and runs it again.
	cut, stop := context.WithCancel(t.Context())
	first := start(cut, "Which town?")
	q := next()
	stop()
	if got := <-first; got.code != 1 || got.out != "" || !strings.Contains(got.err, "run the same command again") {
		t.Fatalf("%+v", got)
	}
	again := start(t.Context(), "Which town?")
	other := start(t.Context(), "Which street?") // a second question at once: it waits for its turn
	time.Sleep(50 * time.Millisecond)
	if w := task.Wait(); w.Waits != 1 {
		t.Fatal("the person was asked again", w)
	}
	say(q.ID, "Oslo")
	if got := <-again; got != (ran{0, "Oslo\n", ""}) {
		t.Fatalf("%+v", got)
	}
	if e := next(); e.ID != q.ID || e.State != "answered" {
		t.Fatalf("%+v", e)
	}
	if q = next(); q.Q.Text != "Which street?" {
		t.Fatalf("%+v", q)
	}
	say(q.ID, "Storgata")
	if got := <-other; got != (ran{0, "Storgata\n", ""}) {
		t.Fatalf("%+v", got)
	}
	if got := runAsk(t.Context(), "--reason", "needs_answer", "Which town?"); got.out != "Oslo\n" {
		t.Fatalf("%+v", got)
	}
	if got := runAsk(t.Context(), "--reason", "needs_answer", "Which house?"); got.code != 3 {
		t.Fatalf("%+v", got)
	}
}
