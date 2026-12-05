// Package link holds the connector's one WebSocket to the relay (PROTOCOL.md § Connecting): the
// challenge and auth handshake, storing the Stav key a welcome carries, the hello or stop, the
// keep-alive, the close codes and reconnecting with jitter.
//
// Nothing here logs or returns the enrolment token, the Stav key or the seed. Log lines carry
// event names, codes, ids and numbers only.
package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/stavhq/stav-agent-connector/internal/backoff"
	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/state"
)

// Decision is what the connector sends after the welcome: a hello, or a stop.
type Decision struct {
	// Frame is the encoded hello or stop.
	Frame []byte
	// Stop is the stop reason when Frame is a stop, else "".
	Stop string
	// Wait: there is nothing to send yet (no fresh setup check result). Run stays offline and asks
	// again every WaitEvery. Frame is empty.
	Wait bool
	// RecheckAt is when the decision must be made again (the setup check result grows too old).
	// Zero means never during this connection.
	RecheckAt time.Time
	// Sent runs when this hello is sent, so what it names (the code index) is what tasks use.
	Sent func()
}

// Tasks runs the tasks the broker sends (package task).
type Tasks interface {
	// Connected gives the connection right after a hello; Disconnected ends that.
	Connected(send func([]byte) error)
	Disconnected()
	Start(frames.Incoming)
	Cancel(taskID string)
	Busy() bool
	// Abort ends the task under way and returns when its result is made.
	Abort()
	// Recheck fires when the decision must be made again now.
	Recheck() <-chan struct{}
}

// Decider makes the decision. It runs before every connection, after every welcome, and again at
// RecheckAt.
type Decider func() (Decision, error)

// Options for Run and Enrol.
type Options struct {
	RelayURL string
	Version  string
	Dir      *state.Dir
	Decide   Decider
	Log      *slog.Logger
	// Tasks is needed by Run. Crossings may be nil in tests.
	Tasks     Tasks
	Crossings *crossinglog.Log
	// NotEnabled runs when Stav refused or closed with not_enabled: it may have newer signed lists.
	NotEnabled func()

	// Timings; zero takes PROTOCOL.md's values.
	HandshakeTimeout time.Duration // challenge to welcome: 20 s
	PingEvery        time.Duration // 20 s
	IdleTimeout      time.Duration // 60 s without any frame closes
	WaitEvery        time.Duration // between tries while the decision is to wait: 30 s
	NotEnabledFloor  time.Duration // after not_enabled / 4002: at least 60 s between tries
	BusyRecheck      time.Duration // between decisions while a task holds the last one: 30 s

	// Backoff and Sleep may be replaced in tests.
	Backoff *backoff.Backoff
	Sleep   func(ctx context.Context, d time.Duration) error
}

func (o *Options) defaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&o.HandshakeTimeout, 20*time.Second)
	def(&o.PingEvery, 20*time.Second)
	def(&o.IdleTimeout, 60*time.Second)
	def(&o.WaitEvery, 30*time.Second)
	def(&o.NotEnabledFloor, time.Minute)
	def(&o.BusyRecheck, 30*time.Second)
	if o.Backoff == nil {
		o.Backoff = &backoff.Backoff{}
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RefusedError: Stav refused this credential for good. Do not retry with it.
type RefusedError struct{ Code string }

func (e *RefusedError) Error() string {
	return "Stav refused this agent's credential (" + e.Code + "). It will not be tried again: " +
		"ask a workspace owner or admin for a new enrolment token and run `stav-agent-connector enrol` with it"
}

// ErrReplaced: a newer connection for the same agent replaced this one (close 4000).
var ErrReplaced = errors.New("a newer connection for this agent replaced this one (close 4000): " +
	"another connector is running with the same credential; stop one of them")

var (
	errStaleCheck = errors.New("the setup check result is no longer valid")
	errChanged    = errors.New("the setup changed")
	errNotLogged  = errors.New("the crossing log cannot be written, so nothing is sent")
)

// whileBusy keeps the last hello while a task is under way: only a stop acts then. Anything else
// (a check that grew old, a runner that does not answer, a new code index) waits for the task.
func whileBusy(o Options) Decider {
	var last Decision
	return func() (Decision, error) {
		d, err := o.Decide()
		if err == nil && d.Stop != "" {
			return d, nil
		}
		if last.Frame != nil && o.Tasks.Busy() {
			if err != nil {
				o.Log.Error("decision_failed", "error", err.Error())
			}
			d = last
			d.RecheckAt = time.Now().Add(o.BusyRecheck)
			return d, nil
		}
		if err == nil && !d.Wait {
			last = d
		}
		return d, err
	}
}

// fatalError ends Run: a local problem (state files, settings) that retrying cannot fix.
type fatalError struct{ err error }

func (e *fatalError) Error() string { return e.err.Error() }
func (e *fatalError) Unwrap() error { return e.err }

// outcome is how one connection ended.
type outcome struct {
	upAt      time.Time // welcome received
	closeCode int       // -1 when the connection ended without a close frame
	relayCode string    // the code of the last `error` frame, if any
	err       error     // a local reason, when there is one
}

// Run connects with the stored credential and reconnects until ctx ends or Stav refuses the
// credential. It returns nil when ctx ends.
func Run(ctx context.Context, o Options) error {
	o.defaults()
	o.Decide = whileBusy(o)
	for {
		if code, err := o.Dir.Refused(); err != nil {
			return err
		} else if code != "" {
			return &RefusedError{Code: code}
		}
		dec, err := o.Decide()
		if err != nil {
			return err
		}
		if dec.Wait {
			o.Log.Warn("waiting_for_setup", "again_in_ms", o.WaitEvery.Milliseconds())
			if err := o.Sleep(ctx, o.WaitEvery); err != nil {
				return nil
			}
			continue
		}
		out := session(ctx, o, "")
		if ctx.Err() != nil {
			return nil
		}
		var fe *fatalError
		if errors.As(out.err, &fe) {
			return fe.err
		}
		wait, err := next(o, out)
		if err != nil {
			return err
		}
		o.Log.Warn("reconnect", "in_ms", wait.Milliseconds(), "close_code", out.closeCode, "relay_code", out.relayCode, "reason", reasonOf(out.err))
		if err := o.Sleep(ctx, wait); err != nil {
			return nil
		}
	}
}

// next applies the close-code table (PROTOCOL.md § Frames) and the error codes
// (§ Connecting) to decide what follows a connection.
func next(o Options, out outcome) (time.Duration, error) {
	switch {
	case frames.Permanent(out.relayCode) || out.closeCode == frames.CloseRefused:
		code := out.relayCode
		if code == "" || !frames.Permanent(code) {
			code = fmt.Sprintf("close_%d", out.closeCode)
		}
		if err := o.Dir.MarkRefused(code); err != nil {
			o.Log.Error("refusal_not_recorded", "error", err.Error())
		}
		o.Log.Error("credential_refused", "code", code)
		return 0, &RefusedError{Code: code}
	case out.closeCode == frames.CloseReplaced:
		o.Log.Error("replaced", "close_code", out.closeCode)
		return 0, ErrReplaced
	case out.relayCode == frames.ErrNotEnabled || out.closeCode == frames.CloseNotEnabled:
		if o.NotEnabled != nil {
			o.NotEnabled()
		}
		if !out.upAt.IsZero() {
			o.Backoff.Held(time.Since(out.upAt))
		}
		return o.Backoff.AtLeast(o.NotEnabledFloor), nil
	default:
		if !out.upAt.IsZero() {
			o.Backoff.Held(time.Since(out.upAt))
		}
		return o.Backoff.Next(), nil
	}
}

func reasonOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Enrol makes one connection in token mode with the pending key (state.NewPendingKey), stores the
// Stav key and the agent ids the welcome carries, sends the decision, and closes. It does not
// retry: a token is single use, and a failure before the welcome leaves it unused.
func Enrol(ctx context.Context, o Options, token string) (state.Agent, error) {
	o.defaults()
	if !frames.TokenOK(token) {
		return state.Agent{}, errors.New("the enrolment token does not have the expected shape (sda_…)")
	}
	out := session(ctx, o, token)
	if !out.upAt.IsZero() {
		// The credential is stored and the token is spent: enrolled, whatever came after.
		if out.err != nil {
			o.Log.Warn("first_frame_not_sent", "reason", out.err.Error())
		}
		return o.Dir.Agent()
	}
	if out.err != nil {
		var fe *fatalError
		if errors.As(out.err, &fe) {
			return state.Agent{}, fe.err
		}
		return state.Agent{}, out.err
	}
	return state.Agent{}, errors.New("the relay closed the connection before welcoming this connector")
}

type conn struct {
	ws       *websocket.Conn
	lastSeen atomic.Int64
}

func (c *conn) touch() { c.lastSeen.Store(time.Now().UnixNano()) }

func (c *conn) write(ctx context.Context, b []byte) error {
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.ws.Write(wctx, websocket.MessageText, b)
}

// session runs one connection. token is "" for key mode.
func session(ctx context.Context, o Options, token string) (out outcome) {
	out.closeCode = -1
	tokenMode := token != ""

	var priv ed25519.PrivateKey
	var agent state.Agent
	var err error
	if tokenMode {
		priv, err = o.Dir.PendingKey()
	} else {
		agent, err = o.Dir.Agent()
		if err == nil {
			priv, err = o.Dir.Key()
		}
		if err == nil {
			_, err = o.Dir.StavKey() // present and well-formed; the value is not used here
		}
	}
	if err != nil {
		out.err = &fatalError{err}
		return out
	}

	hctx, hcancel := context.WithTimeout(ctx, o.HandshakeTimeout)
	defer hcancel()
	ws, _, err := websocket.Dial(hctx, o.RelayURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"User-Agent": {"stav-agent-connector/" + o.Version}},
		// A redirect could leave TLS, or the relay: never follow one.
		HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	})
	if err != nil {
		// The dial error names the address and the reason (DNS, TLS, HTTP status). Nothing secret
		// has been sent yet.
		out.err = errors.New("could not connect to the relay: " + frames.Printable(err.Error(), 300))
		o.Log.Warn("connect_failed")
		return out
	}
	c := &conn{ws: ws}
	c.touch()
	ws.SetReadLimit(frames.MaxBrokerFrame)
	defer ws.CloseNow()

	readText := func(rctx context.Context) ([]byte, error) {
		typ, data, err := ws.Read(rctx)
		if err != nil {
			return nil, err
		}
		c.touch()
		if typ != websocket.MessageText {
			return nil, frames.ErrBadFrame
		}
		return data, nil
	}
	ended := func(err error) outcome {
		if code := websocket.CloseStatus(err); code != -1 {
			out.closeCode = int(code)
		}
		if out.err == nil && err != nil && websocket.CloseStatus(err) == -1 {
			out.err = errors.New("the connection ended")
		}
		return out
	}

	// Handshake: challenge, auth, welcome (or error).
	raw, err := readText(hctx)
	if err != nil {
		if errors.Is(err, frames.ErrBadFrame) {
			out.err = err
			return out
		}
		return ended(err)
	}
	// relayError records an error frame, then reads the close that follows it for its code.
	relayError := func(err error) bool {
		var re *frames.RelayError
		if !errors.As(err, &re) {
			return false
		}
		out.relayCode = re.Code
		out.err = re
		o.Log.Warn("relay_error", "code", re.Code)
		_, _, cerr := ws.Read(hctx)
		if code := websocket.CloseStatus(cerr); code != -1 {
			out.closeCode = int(code)
		}
		return true
	}
	nonce, err := frames.ParseChallenge(raw)
	if err != nil {
		if relayError(err) {
			return out
		}
		out.err = err
		ws.Close(websocket.StatusPolicyViolation, "protocol")
		return out
	}
	var auth []byte
	if tokenMode {
		auth, err = frames.AuthToken(token, priv, nonce, o.Version)
	} else {
		auth, err = frames.AuthKey(agent.AgentID, priv, nonce, o.Version)
	}
	if err != nil {
		out.err = &fatalError{err}
		return out
	}
	if err := c.write(hctx, auth); err != nil {
		return ended(err)
	}
	clear(auth)

	raw, err = readText(hctx)
	if err != nil {
		if errors.Is(err, frames.ErrBadFrame) {
			out.err = err
			return out
		}
		return ended(err)
	}
	w, err := frames.ParseWelcome(raw, tokenMode)
	clear(raw)
	if err != nil {
		if relayError(err) {
			return out
		}
		out.err = err
		ws.Close(websocket.StatusPolicyViolation, "protocol")
		return out
	}
	hcancel()

	if tokenMode {
		if err := o.Dir.CommitEnrolment(state.Agent{AgentID: w.AgentID, TeamID: w.TeamID}, w.APIKey); err != nil {
			w.APIKey = ""
			out.err = &fatalError{fmt.Errorf("storing the agent's Stav key failed, so it is lost: ask for a new enrolment token (%w)", err)}
			return out
		}
		w.APIKey = ""
		o.Log.Info("enrolled", "agent_id", w.AgentID, "team_id", w.TeamID)
	} else if w.AgentID != agent.AgentID || w.TeamID != agent.TeamID {
		out.err = errors.New("the relay welcomed a different agent than the one stored")
		ws.Close(websocket.StatusPolicyViolation, "protocol")
		return out
	} else if w.APIKey != "" {
		// A person rotated the key. Without a hello Stav makes another one for the next connection, so
		// one that could not be stored is not lost.
		err := o.Dir.ReplaceStavKey(w.APIKey)
		w.APIKey = ""
		if err != nil {
			out.err = fmt.Errorf("storing the agent's new Stav key failed: %w", err)
			ws.Close(websocket.StatusNormalClosure, "")
			return out
		}
		o.Log.Info("key_renewed", "agent_id", w.AgentID)
	}
	out.upAt = time.Now()
	o.Log.Info("welcome", "agent_id", w.AgentID)

	dec, err := o.Decide()
	if err != nil {
		out.err = &fatalError{err}
		ws.Close(websocket.StatusNormalClosure, "")
		return out
	}
	if dec.Wait {
		// The result grew too old between the decision before the dial and this one.
		out.err = errStaleCheck
		ws.Close(websocket.StatusNormalClosure, "setup check")
		return out
	}
	kind := "hello"
	if dec.Stop != "" {
		kind = "stop"
		if o.Tasks != nil {
			o.Tasks.Abort()
		}
	}
	if o.Crossings != nil {
		if err := o.Crossings.Add(crossinglog.Out, kind, dec.Frame, ""); err != nil {
			out.err = errNotLogged
			ws.Close(websocket.StatusNormalClosure, "")
			return out
		}
	}
	if err := c.write(ctx, dec.Frame); err != nil {
		return ended(err)
	}
	if dec.Sent != nil {
		dec.Sent()
	}
	if dec.Stop != "" {
		o.Log.Warn("stop_sent", "reason", dec.Stop)
	} else {
		o.Log.Info("hello_sent", "bytes", len(dec.Frame))
	}
	if tokenMode {
		// Enrolment ends here; the service connects again with the stored key.
		ws.Close(websocket.StatusNormalClosure, "enrolled")
		return out
	}

	return serve(ctx, o, c, dec, out)
}

// serve runs a connection after the hello or stop: read loop, keep-alive, setup recheck.
func serve(ctx context.Context, o Options, c *conn, dec Decision, out outcome) outcome {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var relayCode atomic.Value
	readDone := make(chan error, 1)
	go func() {
		for {
			typ, data, err := c.ws.Read(sctx)
			if err != nil {
				readDone <- err
				return
			}
			c.touch()
			if typ != websocket.MessageText {
				o.Log.Warn("broker_frame_ignored", "reason", "binary")
				o.note(data, "unknown", "invalid")
				continue
			}
			in, err := frames.ParseIncoming(data)
			if err != nil {
				o.Log.Warn("broker_frame_ignored", "reason", "invalid", "bytes", len(data))
				o.note(data, "unknown", "invalid")
				continue
			}
			o.note(data, in.Type, "")
			switch in.Type {
			case "error":
				relayCode.Store(in.Err.Code)
				o.Log.Warn("relay_error", "code", in.Err.Code)
			case "task":
				if dec.Stop == "" {
					o.Tasks.Start(in)
				}
			case "cancel":
				o.Tasks.Cancel(in.TaskID)
			}
		}
	}()
	if dec.Stop == "" {
		o.Tasks.Connected(func(b []byte) error { return c.write(sctx, b) })
		defer o.Tasks.Disconnected()
	}

	ping := time.NewTicker(o.PingEvery)
	defer ping.Stop()
	var recheck <-chan time.Time
	var recheckTimer *time.Timer
	setRecheck := func(at time.Time) {
		if recheckTimer != nil {
			recheckTimer.Stop()
			recheck = nil
		}
		if !at.IsZero() {
			recheckTimer = time.NewTimer(time.Until(at))
			recheck = recheckTimer.C
		}
	}
	setRecheck(dec.RecheckAt)
	// The relay closes after a stop. If it does not, close here.
	var stopTimeout <-chan time.Time
	if dec.Stop != "" {
		t := time.NewTimer(o.HandshakeTimeout)
		defer t.Stop()
		stopTimeout = t.C
	}
	defer setRecheck(time.Time{})

	// again makes the decision again. It returns false when this connection is over: the first frame
	// of the next one is the new decision.
	again := func() bool {
		if dec.Stop != "" {
			return true
		}
		nd, err := o.Decide()
		switch {
		case err != nil:
			out.err = &fatalError{err}
		case nd.Stop != "":
			o.Log.Warn("setup_recheck_failed", "reason", nd.Stop)
			o.Tasks.Abort() // its result goes out on this connection; after a stop none can
			out.err = errStaleCheck
		case nd.Wait:
			o.Log.Warn("setup_recheck_failed", "wait", true)
			out.err = errStaleCheck
		case !bytes.Equal(nd.Frame, dec.Frame):
			o.Log.Info("setup_changed")
			out.err = errChanged
		default:
			setRecheck(nd.RecheckAt)
			return true
		}
		c.ws.Close(websocket.StatusNormalClosure, "setup check")
		return false
	}

	for {
		select {
		case <-ctx.Done():
			c.ws.Close(websocket.StatusNormalClosure, "")
			return out
		case err := <-readDone:
			if code, ok := relayCode.Load().(string); ok {
				out.relayCode = code
			}
			if code := websocket.CloseStatus(err); code != -1 {
				out.closeCode = int(code)
			} else if out.err == nil {
				out.err = errors.New("the connection ended")
			}
			o.Log.Info("closed", "close_code", out.closeCode, "relay_code", out.relayCode)
			return out
		case <-ping.C:
			pctx, pcancel := context.WithTimeout(sctx, o.PingEvery)
			if c.ws.Ping(pctx) == nil {
				c.touch()
			}
			pcancel()
			if time.Since(time.Unix(0, c.lastSeen.Load())) > o.IdleTimeout {
				o.Log.Warn("idle_timeout")
				out.err = errors.New("no frame from the relay for too long")
				c.ws.CloseNow()
				return out
			}
		case <-stopTimeout:
			out.err = errors.New("the relay did not close after a stop")
			c.ws.Close(websocket.StatusNormalClosure, "")
			return out
		case <-recheck:
			if !again() {
				return out
			}
		case <-o.Tasks.Recheck():
			if !again() {
				return out
			}
		}
	}
}

// note keeps a frame from the broker in the crossing log.
func (o Options) note(frame []byte, typ, refusal string) {
	if o.Crossings == nil {
		return
	}
	var err error
	if refusal == "" {
		err = o.Crossings.AddOnce(crossinglog.In, typ, frame)
	} else {
		err = o.Crossings.Add(crossinglog.In, typ, frame, refusal)
	}
	if err != nil {
		o.Log.Error("crossing_not_logged", "type", typ, "error", err.Error())
	}
}
