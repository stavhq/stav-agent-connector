//go:build unix

package harness

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func serve(t *testing.T, code int, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "tok")
}

func TestStatusIsReadStrictly(t *testing.T) {
	ctx := context.Background()
	if s, err := serve(t, 200, `{"protocol":1,"state":"idle","run_id":null}`).Status(ctx); err != nil || !s.Idle {
		t.Fatal(s, err)
	}
	if s, err := serve(t, 200, `{"protocol":1,"state":"running","run_id":"x"}`).Status(ctx); err != nil || s.Idle || s.RunID != "x" {
		t.Fatal(s, err)
	}
	for _, body := range []string{`{"protocol":2,"state":"idle"}`, `{"protocol":1}`, `{"protocol":1,"state":"idle","state":"running"}`, `hello`} {
		if _, err := serve(t, 200, body).Status(ctx); !errors.Is(err, ErrBadAnswer) {
			t.Errorf("%s: %v", body, err)
		}
	}
	if _, err := serve(t, 500, `{"error":"x"}`).Status(ctx); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if _, err := New("unix:///nowhere/at/all", "").Status(ctx); !errors.Is(err, ErrUnreachable) {
		t.Fatal(err)
	}
}

func TestRunResultIsBoundedAndChecked(t *testing.T) {
	ctx := context.Background()
	r, err := serve(t, 200, `{"status":"finished","output":"`+strings.Repeat("a", MaxOutput+9)+`END","tool_calls":999999999,"sub_agents":3}`).Run(ctx, Request{})
	if err != nil || len(r.Output) != MaxOutput || !strings.HasSuffix(r.Output, "END") || r.ToolCalls != 100000 || r.SubAgents != 3 {
		t.Fatal(len(r.Output), r.Counts, err)
	}
	for _, body := range []string{
		`{"status":"ok","output":"","tool_calls":0,"sub_agents":0}`,
		`{"status":"finished","output":null,"tool_calls":0,"sub_agents":0}`,
		`{"status":"finished","output":"","tool_calls":-1,"sub_agents":0}`,
		`{"status":"finished","output":"","tool_calls":1.5,"sub_agents":0}`,
		`{"status":"finished","output":"","sub_agents":0}`,
	} {
		if _, err := serve(t, 200, body).Run(ctx, Request{}); !errors.Is(err, ErrBadAnswer) {
			t.Errorf("%s: %v", body, err)
		}
	}
	if _, err := serve(t, 409, `{"error":"busy"}`).Run(ctx, Request{}); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	if _, err := New(srv.URL, "tok").Run(context.Background(), Request{Prompt: "p"}); !errors.Is(err, ErrRefused) || hit {
		t.Fatal(err, hit)
	}
}

func TestToken(t *testing.T) {
	p := filepath.Join(t.TempDir(), "token")
	good := strings.Repeat("a", 32)
	put := func(s string, mode os.FileMode) {
		os.Remove(p)
		os.WriteFile(p, []byte(s), 0o600)
		os.Chmod(p, mode)
	}
	put(good+"\n", 0o640)
	if got, err := ReadToken(p); err != nil || got != good {
		t.Fatal(got, err)
	}
	for _, mode := range []os.FileMode{0o644, 0o660, 0o602, 0o601} {
		put(good, mode)
		if _, err := ReadToken(p); err == nil {
			t.Errorf("mode %o accepted", mode)
		}
	}
	for _, s := range []string{"", "short", good + " " + good, strings.Repeat("a", 513)} {
		put(s, 0o600)
		if _, err := ReadToken(p); err == nil {
			t.Errorf("token of %d characters accepted", len(s))
		}
	}
}
