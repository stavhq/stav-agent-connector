//go:build unix

// Package runner is the runner in the box (HARNESS.md): it starts the harness, one command per
// run, and ends every process of a run before the next one may start. It runs as the harness's OS
// user, never as the connector's.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

const (
	maxRequest   = 4 << 20
	maxToolsFile = 1 << 20
	maxSeconds   = 24 * 60 * 60
)

// Options are the subcommand's flags.
type Options struct {
	Listen    string // ip:port or unix:///path
	TokenFile string // optional with a unix socket
	ToolsFile string
	Command   []string
	Log       *slog.Logger

	grace time.Duration // between the polite stop and the kill: 5 s
}

type server struct {
	o     Options
	token string
	ctx   context.Context

	mu  sync.Mutex
	cur *run // the current run, or the last one
}

// Serve runs until ctx ends, then ends the run that is under way.
func Serve(ctx context.Context, o Options) error {
	if len(o.Command) == 0 {
		return errors.New("give the harness command after --")
	}
	if o.grace == 0 {
		o.grace = 5 * time.Second
	}
	s := &server{o: o, ctx: ctx}
	if _, err := s.tools(); err != nil {
		return err
	}
	if o.TokenFile != "" {
		t, err := harness.ReadToken(o.TokenFile)
		if err != nil {
			return err
		}
		s.token = t
	}
	adoptOrphans()
	l, err := listen(o)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute,
		MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		s.mu.Lock()
		r := s.cur
		s.mu.Unlock()
		if r != nil {
			<-r.ended // the run ends itself when ctx does
		}
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	o.Log.Info("runner_listening", "listen", o.Listen)
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

func listen(o Options) (net.Listener, error) {
	path, isUnix := strings.CutPrefix(o.Listen, "unix://")
	if !isUnix {
		if err := config.CheckListen(o.Listen); err != nil {
			return nil, fmt.Errorf("--listen %s: %w", o.Listen, err)
		}
		if o.TokenFile == "" {
			return nil, errors.New("--token-file is required when --listen is ip:port")
		}
		return net.Listen("tcp", o.Listen)
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("--listen: a unix address is unix:///absolute/path")
	}
	// A socket left by a runner that was killed is in the way; one that answers is in use.
	if info, err := os.Lstat(path); err == nil && info.Mode()&fs.ModeSocket != 0 {
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("--listen: another runner answers on %s", path)
		}
		os.Remove(path)
	}
	// The connector's user reaches the socket through its group, nobody else does.
	old := syscall.Umask(0o117)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, name string) {
	reply(w, code, map[string]string{"error": name})
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.getStatus)
	mux.HandleFunc("GET /v1/tools", s.getTools)
	mux.HandleFunc("POST /v1/runs", s.postRun)
	mux.HandleFunc("GET /v1/runs/{id}", s.getRun)
	mux.HandleFunc("POST /v1/runs/{id}/cancel", s.postCancel)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || !harness.SameSecret(got, s.token) {
				fail(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// tools reads the tool list from its file each time, so a changed setup is seen at once.
func (s *server) tools() ([]byte, error) {
	f, err := os.Open(s.o.ToolsFile)
	if err != nil {
		return nil, fmt.Errorf("--tools: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxToolsFile+1))
	if err != nil {
		return nil, fmt.Errorf("--tools: %w", err)
	}
	if tree, err := strictjson.Parse(raw); err == nil && len(raw) <= maxToolsFile {
		if o, ok := tree.(*strictjson.Object); ok && o.HasExactKeys("tools") {
			if _, ok := o.Values["tools"].([]any); ok {
				return raw, nil
			}
		}
	}
	return nil, fmt.Errorf(`--tools: %s must be {"tools": [{"name": …, "system": …, "read_only": …}]}`, s.o.ToolsFile)
}

func (s *server) getTools(w http.ResponseWriter, _ *http.Request) {
	raw, err := s.tools()
	if err != nil {
		s.o.Log.Error("tools_unreadable")
		fail(w, http.StatusInternalServerError, "tools_unreadable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

func (s *server) getStatus(w http.ResponseWriter, _ *http.Request) {
	type status struct {
		Protocol int     `json:"protocol"`
		State    string  `json:"state"`
		RunID    *string `json:"run_id"`
	}
	s.mu.Lock()
	r := s.cur
	s.mu.Unlock()
	if r == nil || r.over() {
		reply(w, http.StatusOK, status{1, "idle", nil})
		return
	}
	reply(w, http.StatusOK, status{1, "running", &r.req.RunID})
}

// find returns the current or last run when it has this id.
func (s *server) find(w http.ResponseWriter, q *http.Request) *run {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil || s.cur.req.RunID != q.PathValue("id") {
		fail(w, http.StatusNotFound, "not_found")
		return nil
	}
	return s.cur
}

func (s *server) getRun(w http.ResponseWriter, q *http.Request) {
	r := s.find(w, q)
	if r == nil {
		return
	}
	state := "running"
	if r.over() {
		state = "ended"
	}
	reply(w, http.StatusOK, struct {
		RunID string `json:"run_id"`
		State string `json:"state"`
		harness.Counts
	}{r.req.RunID, state, r.counts()})
}

func (s *server) postCancel(w http.ResponseWriter, q *http.Request) {
	r := s.find(w, q)
	if r == nil {
		return
	}
	r.cancel()
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func readRequest(w http.ResponseWriter, q *http.Request) (harness.Request, bool) {
	var req harness.Request
	raw, err := io.ReadAll(http.MaxBytesReader(w, q.Body, maxRequest))
	if err != nil {
		return req, false
	}
	tree, err := strictjson.Parse(raw)
	if err != nil || strictjson.Decode(tree, &req) != nil {
		return req, false
	}
	u, err := url.Parse(req.Model.BaseURL)
	ok := err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" &&
		frames.TaskIDOK(req.RunID) && req.Model.APIKey != "" && req.MaxSeconds >= 1 && req.MaxSeconds <= maxSeconds &&
		!strings.ContainsRune(req.Model.BaseURL+req.Model.APIKey, 0) // they become environment variables
	return req, ok
}

func (s *server) postRun(w http.ResponseWriter, q *http.Request) {
	req, ok := readRequest(w, q)
	if !ok {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	// The end of the caller's connection, or of the runner, ends the run.
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	defer context.AfterFunc(q.Context(), cancel)()
	r := &run{req: req, o: s.o, ctx: ctx, cancel: cancel, ended: make(chan struct{})}
	s.mu.Lock()
	if s.cur != nil && !s.cur.over() {
		s.mu.Unlock()
		fail(w, http.StatusConflict, "busy")
		return
	}
	s.cur = r
	s.mu.Unlock()

	s.o.Log.Info("run_start", "run_id", req.RunID)
	status, output := r.do()
	n := r.counts()
	s.o.Log.Info("run_end", "run_id", req.RunID, "status", status, "output_bytes", len(output), "tool_calls", n.ToolCalls, "sub_agents", n.SubAgents)
	reply(w, http.StatusOK, struct {
		Status string `json:"status"`
		Output string `json:"output"`
		harness.Counts
	}{status, output, n})
}
