package meter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
)

const pathAsk = "/v1/ask"

// ask holds a call that asks a person (HARNESS.md § Asking a person). It is not a model call: it takes
// no slot, counts nothing and is not a step.
func (p *Proxy) ask(w http.ResponseWriter, r *http.Request, run *run) {
	select {
	case p.asks <- struct{}{}:
		defer func() { <-p.asks }()
	default:
		refuse(w, http.StatusTooManyRequests, "too_many_calls")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
	cutOff := make(chan struct{})
	stop := context.AfterFunc(run.asking, func() {
		_ = rc.SetReadDeadline(time.Now())
		close(cutOff)
	})
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ask.MaxBody))
	if !stop() {
		<-cutOff
		refuse(w, http.StatusServiceUnavailable, "no_run")
		return
	}
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		refuse(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	var q ask.Question
	if err == nil {
		q, err = ask.Parse(raw)
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_request")
		return
	}
	_ = rc.SetReadDeadline(time.Time{})

	// A harness that hangs up ends only its call. The question stays open.
	ctx, cancel := context.WithCancel(run.asking)
	defer cancel()
	defer context.AfterFunc(r.Context(), cancel)()
	state, answer := run.person.Ask(ctx, q, p.holdAsk)
	if state == ask.Gone {
		refuse(w, http.StatusServiceUnavailable, "no_run")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// A harness that does not read its answer must not hold up the end of the run.
	_ = rc.SetWriteDeadline(time.Now().Add(time.Second))
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		State  string `json:"state"`
		Answer string `json:"answer,omitempty"`
	}{state, answer})
	_ = rc.SetWriteDeadline(time.Time{})
}
