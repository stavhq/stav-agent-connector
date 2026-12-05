package meter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/harness"
)

const (
	maxRequest  = 20 << 20
	bodyTimeout = time.Minute
)

func sameSecret(a, b string) bool { return harness.SameSecret(a, b) }

func newClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        MaxParallel,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
			DisableCompression:  true, // the usage is read from the answer as plain text
		},
		// A redirect could take the Stav key to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Serve answers the harness on l until ctx ends.
func (p *Proxy) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
		ErrorLog:       log.New(io.Discard, "", 0)}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func callKey(h http.Header) string {
	if k, ok := strings.CutPrefix(h.Get("Authorization"), "Bearer "); ok {
		return k
	}
	return h.Get("X-Api-Key")
}

func refuse(w http.ResponseWriter, code int, name string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Connection", "close")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": name})
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The key comes first, before the method, the path or a byte of the body.
	run, code := p.enter(callKey(r.Header))
	if run == nil {
		name := "unauthorized"
		if code == http.StatusServiceUnavailable {
			name = "no_run"
		}
		refuse(w, code, name)
		return
	}
	defer run.calls.Done()
	if r.Method == http.MethodPost && r.URL.Path == pathAsk {
		p.ask(w, r, run)
		return
	}
	rc := http.NewResponseController(w)
	cutOff := make(chan struct{})
	stop := context.AfterFunc(run.ctx, func() {
		// The end of the run does not wait for a harness that stopped halfway.
		_ = rc.SetReadDeadline(time.Now())
		_ = rc.SetWriteDeadline(time.Now())
		close(cutOff)
	})
	defer func() {
		if !stop() {
			<-cutOff
		}
	}()
	surface := r.URL.Path
	if r.Method != http.MethodPost || surface != surfaceChat && surface != surfaceMessages && surface != surfaceResponses {
		refuse(w, http.StatusNotFound, "not_found")
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-run.ctx.Done():
		refuse(w, http.StatusServiceUnavailable, "no_run")
		return
	case <-r.Context().Done():
		return
	}
	tap := p.tap(run.task, surface)
	if run.task.spent() {
		tap.refused("task_budget_spent")
		refuse(w, http.StatusPaymentRequired, "task_budget_spent")
		return
	}
	_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
	if run.ctx.Err() != nil { // the deadline above may have replaced the one of the cut-off
		refuse(w, http.StatusServiceUnavailable, "no_run")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	if run.ctx.Err() != nil {
		refuse(w, http.StatusServiceUnavailable, "no_run")
		return
	}
	if err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			tap.refused("too_large")
			refuse(w, http.StatusRequestEntityTooLarge, "too_large")
		} else {
			tap.refused("bad_request")
			refuse(w, http.StatusBadRequest, "bad_request")
		}
		return
	}
	_ = rc.SetReadDeadline(time.Time{})
	var body []byte
	o, err := checkRequest(surface, raw)
	if err == nil {
		tap.request(o)
		body, err = writeRequest(surface, o, run.task.salt)
	}
	if err != nil {
		tap.refused(err.Error())
		p.log.Warn("model_call_refused", "task_id", run.task.id, "surface", surface, "code", err.Error())
		refuse(w, http.StatusBadRequest, err.Error())
		return
	}
	tap.sent()
	// The task's clock runs from here to the end of the answer. A call that waits for a slot does not
	// count: four others are under way then, and they do.
	run.person.CallStarts()
	defer run.person.CallEnds()
	resp, err := p.send(run, surface, r.Header, body)
	if err != nil {
		tap.refused("gateway_unreachable")
		if run.ctx.Err() != nil {
			run.task.lost()
		}
		p.log.Warn("model_call", "task_id", run.task.id, "surface", surface, "code", "gateway_unreachable")
		refuse(w, http.StatusBadGateway, "gateway_unreachable")
		return
	}
	defer resp.Body.Close()
	p.answer(w, rc, run, surface, resp, tap)
}

// send makes the call to the gateway. body is final here: these are the exact bytes that go out,
// and nothing may change them after this.
func (p *Proxy) send(run *run, surface string, from http.Header, body []byte) (*http.Response, error) {
	key, err := p.stavKey()
	if err != nil {
		return nil, err
	}
	priv, err := p.signKey()
	if err != nil {
		return nil, err
	}
	// The run's context, not the harness's connection: a harness that hangs up must not hide what a
	// call costs.
	req, err := http.NewRequestWithContext(run.ctx, http.MethodPost, p.gateway+surface, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for _, h := range []string{"Accept", "Anthropic-Version", "Anthropic-Beta"} {
		if v := from.Values(h); len(v) > 0 {
			req.Header[h] = v
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("User-Agent", "stav-agent-connector/"+p.version)
	now := time.Now().Unix()
	req.Header.Set(HeaderRunID, run.task.id)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(now, 10))
	req.Header.Set(HeaderSignature, RequestSignature(priv, run.task.id, now, surface, body))
	return p.client.Do(req)
}

// passBack reports whether an answer header goes back to the harness.
func passBack(name string) bool {
	switch name {
	case "Content-Type", "Cache-Control", "Retry-After", "Request-Id", "X-Request-Id":
		return true
	}
	return strings.HasPrefix(name, "X-Stav-")
}

// answer passes the answer on as it comes and counts it. It reads to the end even when the harness
// has gone.
func (p *Proxy) answer(w http.ResponseWriter, rc *http.ResponseController, run *run, surface string, resp *http.Response, tap *tap) {
	for k, v := range resp.Header {
		if passBack(k) {
			w.Header()[k] = v
		}
	}
	w.WriteHeader(resp.StatusCode)
	_ = rc.Flush()

	read := usageReader{sse: strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")}
	buf := make([]byte, 32<<10)
	gone := false
	write := func(b []byte) {
		if gone || len(b) == 0 {
			return
		}
		// A harness that does not read must not hold the call's slot for long.
		_ = rc.SetWriteDeadline(time.Now().Add(bodyTimeout))
		if run.ctx.Err() != nil { // as for the read deadline
			gone = true
			return
		}
		if _, err := w.Write(b); err != nil || rc.Flush() != nil {
			gone = true
		}
	}
	tap.begin(read.sse && resp.StatusCode < 300)
	hide := hider{salt: run.task.salt}
	var err error
	for err == nil {
		var n int
		n, err = resp.Body.Read(buf)
		if n == 0 {
			continue
		}
		read.feed(buf[:n])
		b := hide.next(buf[:n])
		write(b)
		tap.answer(b)
	}
	write(hide.held)
	tap.answer(hide.held)
	if !gone {
		_ = rc.SetWriteDeadline(time.Time{})
	}

	tap.end(resp.StatusCode)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		p.log.Info("model_call", "task_id", run.task.id, "surface", surface, "status", resp.StatusCode)
		return
	}
	if err != io.EOF && run.ctx.Err() != nil {
		run.task.lost()
		return
	}
	u := read.usage(surface, resp.Header)
	counted := run.task.add(u)
	tap.usage(u)
	p.log.Info("model_call", "task_id", run.task.id, "surface", surface, "status", resp.StatusCode,
		"input_tokens", u.in, "output_tokens", u.out, "cost_known", counted)
}
