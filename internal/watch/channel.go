package watch

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// channel is one person at one computer, from the relay's `open` to a close. It runs in its own
// goroutine; `run` is the whole of it.
type channel struct {
	c    *conn
	id   uint32
	open openFrame

	ctx    context.Context
	cancel context.CancelFunc
	in     chan []byte
	queued atomic.Int64
	stop   chan string // the code to end with
	cut    atomic.Bool // the view is over: no live frame goes out any more

	session *watchwire.Session // set before the first sealed item
	device  *state.Device      // under c.mu: the computer, from the moment it may see steps

	showing bool       // the view is open: the screen frames are heard. Only run uses it.
	sv      screenview // the screen of this view
}

// push hands over a message from the viewer. It never waits.
func (ch *channel) push(m []byte) {
	if ch.queued.Add(int64(len(m))) <= maxQueued {
		select {
		case ch.in <- m:
			return
		default:
		}
	}
	ch.end("protocol") // far over what the relay lets a viewer send
}

// end asks the channel to end with a code. It never waits.
func (ch *channel) end(code string) {
	select {
	case ch.stop <- code:
	default:
	}
}

func (ch *channel) send(it item) {
	it.id = ch.id
	select {
	case ch.c.out <- it:
	case <-ch.ctx.Done():
	}
}

// say sends one inner frame.
func (ch *channel) say(frame any) {
	ch.send(item{kind: watchwire.HeadData, data: encode(frame), ch: ch})
}

// tell sends one inner frame of a view, unless the view is over.
func (ch *channel) tell(frame any) {
	ch.send(item{kind: watchwire.HeadData, data: encode(frame), ch: ch, live: true})
}

func encode(frame any) []byte {
	b, err := json.Marshal(frame)
	if err != nil {
		panic(err) // every frame here is made of text, numbers and booleans
	}
	return b
}

func (ch *channel) run() {
	code := ch.serve()
	ch.cut.Store(true)
	if ch.ctx.Err() == nil { // else the relay closed it, or the connection ended
		ch.send(item{kind: watchwire.HeadClose, data: []byte(code)})
	}
	ch.cancel()
	ch.c.mu.Lock()
	delete(ch.c.channels, ch.id)
	ch.c.mu.Unlock()
	ch.c.h.Log.Info("watch_channel_closed", "channel", ch.id, "kind", ch.open.Kind, "code", code)
}

// serve runs the channel and returns the close code. "" is a good end.
func (ch *channel) serve() string {
	h := ch.c.h
	deadline := h.Now().Add(h.HandshakeTimeout)
	side := watchwire.Side{Names: watchwire.Names{Kind: ch.open.Kind, AgentID: ch.c.agent.AgentID, TeamID: ch.c.agent.TeamID,
		UserID: ch.open.UserID, DeviceID: ch.open.DeviceID}}
	var code *state.Pairing
	if ch.open.Kind == watchwire.KindPair {
		var err error
		if code, err = h.Dir.Pairing(h.Now()); err != nil || code == nil {
			return "not_paired"
		}
		side.PSK = code.PSK
	} else {
		// Only the key the ticket is for, and only when it is on our own list.
		if _, ok := h.paired(ch.open.PublicKey, ch.open.UserID); !ok {
			return "not_paired"
		}
		side.Peer, _ = base64.StdEncoding.DecodeString(ch.open.PublicKey)
	}
	key, err := h.Dir.WatchKey()
	h.fault("watch_key_unreadable", err)
	if err != nil {
		return "internal"
	}
	side.Static = key
	hs, err := side.Start()
	if err != nil {
		return "protocol"
	}
	for hs.Session() == nil {
		m, end := ch.receive(deadline)
		if end != "" {
			return end
		}
		if hs.Read(m) != nil {
			return "protocol"
		}
		if hs.Session() != nil {
			break
		}
		if m, err = hs.Write(); err != nil {
			return "protocol"
		}
		ch.send(item{kind: watchwire.HeadData, data: m})
	}
	ch.session = hs.Session()
	if code != nil {
		return ch.pair(*code, key)
	}
	return ch.watch()
}

// receive waits for the viewer's next message. end is the code to close with when there is none.
func (ch *channel) receive(deadline time.Time) (m []byte, end string) {
	t := time.NewTicker(ch.c.h.Tick)
	defer t.Stop()
	for {
		select {
		case end := <-ch.stop:
			return nil, end
		default:
		}
		if !ch.c.h.Now().Before(deadline) {
			return nil, "timeout"
		}
		select {
		case <-ch.ctx.Done():
			return nil, "gone"
		case end := <-ch.stop:
			return nil, end
		case m := <-ch.in:
			ch.queued.Add(-int64(len(m)))
			return m, ""
		case <-t.C:
		}
	}
}

// hear waits for the next inner frame this version knows.
func (ch *channel) hear(deadline time.Time) (inner, string) {
	for {
		m, end := ch.receive(deadline)
		if end != "" {
			return nil, end
		}
		b, err := ch.session.Open(m)
		if err != nil {
			return nil, "protocol"
		}
		f, err := parseInner(b)
		if err != nil {
			return nil, "protocol"
		}
		switch f.text("t") {
		case "passkey", "resume", "read", "answer":
			return f, ""
		case "screen_on", "screen_off", "screen_read":
			if ch.showing { // before the view is open they are skipped, like a frame of a later version
				return f, ""
			}
		}
	}
}

func (ch *channel) refuse(code string) string {
	ch.say(map[string]string{"t": "refused", "code": code})
	return code
}

// --- pairing ---

func (ch *channel) pair(code state.Pairing, key watchwire.Key) string {
	h := ch.c.h
	ch.c.pairing.Add(1)
	defer ch.c.pairing.Add(-1)
	used, err := h.Dir.UsePairing(code, h.Now())
	if err != nil {
		h.Log.Error("watch_code_not_used", "error", err.Error())
		return "internal"
	}
	if !used {
		return "not_paired"
	}
	h.Log.Info("watch_code_used", "channel", ch.id)
	f, end := ch.hear(h.Now().Add(h.PasskeyTimeout))
	if end != "" {
		return end
	}
	name := f.text("computer")
	if n := utf8.RuneCountInString(name); f.text("t") != "passkey" || n < 1 || n > 64 {
		return "protocol"
	}
	cred, err := h.Site.CheckPair(passkey.PairChallenge(ch.session.Hash), f.answer())
	if err != nil {
		return ch.refuse("passkey_refused")
	}
	d := state.Device{PublicKey: base64.StdEncoding.EncodeToString(ch.session.PeerStatic), UserID: ch.open.UserID, Name: name,
		CanAnswer: code.CanAnswer, PairedAt: h.Now().Unix(), Pairing: code.ID(), Passkey: cred}
	switch err := h.Dir.AddDevice(d, key.Private); {
	case errors.Is(err, state.ErrTooManyDevices):
		return ch.refuse("too_many")
	case err != nil:
		h.Log.Error("watch_computer_not_stored", "error", err.Error())
		return ch.refuse("internal")
	}
	h.Log.Info("watch_paired", "computer", d.ID(), "can_answer", d.CanAnswer)
	ch.say(map[string]any{"t": "paired", "can_answer": d.CanAnswer})
	return ""
}

// --- watching ---

// newNumber makes the 6 digits a person types into the page.
func newNumber() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err) // never fails (crypto/rand)
	}
	return fmt.Sprintf("%06d", n)
}

func (ch *channel) watch() string {
	h := ch.c.h
	number := newNumber()
	ch.say(map[string]string{"t": "number", "number": number})
	f, end := ch.hear(h.Now().Add(h.PasskeyTimeout))
	if end != "" {
		return end
	}
	d, ok := h.paired(ch.open.PublicKey, ch.open.UserID) // again: it may have been removed since
	if !ok {
		return ch.bye("removed")
	}
	var endsAt time.Time
	var after int64
	switch f.text("t") {
	case "passkey":
		if h.Site.CheckWatch(passkey.WatchChallenge(ch.session.Hash, number), d.Passkey, f.answer()) != nil {
			return ch.refuse("passkey_refused")
		}
		endsAt = h.Now().Add(viewTime)
	case "resume":
		if after, ok = f.count("after"); !ok {
			return "protocol"
		}
		if endsAt, ok = h.take(d, f.text("secret")); !ok {
			return ch.refuse("resume_refused")
		}
	default:
		return "protocol"
	}
	return ch.show(d, endsAt, after)
}

// pastWait is how long an open question waits for a viewer that still reads the steps before it.
const pastWait = 5 * time.Second

// show sends the steps and the questions until the view ends.
func (ch *channel) show(d state.Device, endsAt time.Time, after int64) (end string) {
	h := ch.c.h
	ch.c.mu.Lock()
	ch.device = &d
	ch.c.mu.Unlock()
	g := h.newGrant(d, endsAt)
	defer func() { h.broke(g, end == "removed" || end == "time") }()

	h.Log.Info("watch_view_opened", "channel", ch.id, "computer", d.ID())
	ch.send(item{kind: watchwire.HeadProven})
	// Before open, so no question comes between the id in it and the first one the view is told of.
	q, question := h.Desk.Attach(d.UserID, d.Name)
	defer q.Close()
	// The writer marks the screen open when it sealed this frame: no screen frame goes before it.
	ch.send(item{kind: watchwire.HeadData, ch: ch, opens: true, data: encode(openedFrame{T: "open",
		Resume: base64.RawURLEncoding.EncodeToString(g.secret), EndsAt: endsAt.Unix(),
		// Both must say yes: the data side when it paired the computer, and Stav with each ticket.
		CanAnswer: d.CanAnswer && ch.open.MayAnswer, Question: question})})
	ch.showing = true

	r := h.Feed.Attach(after)
	defer r.Close()
	ch.c.wg.Go(func() {
		if question != "" {
			// A person who comes to answer sees first what the question is about.
			select {
			case <-ch.ctx.Done():
			case <-r.Past():
			case <-time.After(pastWait):
			}
		}
		ch.questions(q)
	})
	ch.c.wg.Go(func() { ch.pump(r) })
	for {
		f, end := ch.hear(endsAt)
		switch end {
		case "":
		case "timeout":
			return ch.bye("time")
		case "removed":
			return ch.bye(end)
		default:
			return end
		}
		switch f.text("t") {
		case "read":
			n, ok := f.count("n")
			if !ok {
				return "protocol"
			}
			r.Read(n)
		case "answer":
			id := f.text("id")
			if code := ch.reply(q, d, id, f.reply()); code != "" {
				if !frames.TaskIDOK(id) { // the same form; the viewer's own words do not go back
					id = ""
				}
				ch.tell(refusedFrame{T: "answer_refused", ID: id, Code: code})
			}
		case "screen_on":
			ch.sv.turnOn()
			ch.c.wakeScreen()
		case "screen_off":
			ch.sv.turnOff()
		case "screen_read":
			n, ok := f.count("n")
			if !ok {
				return "protocol"
			}
			switch ok, more := ch.sv.ack(n); {
			case !ok: // more than was sent
				return "protocol"
			case more:
				ch.c.wakeScreen()
			}
		default:
			return "protocol"
		}
	}
}

// questions tells the view of each question and how it ended. The window of the steps does not hold
// for them.
func (ch *channel) questions(q *ask.View) {
	for {
		e, err := q.Next(ch.ctx)
		if err != nil {
			return
		}
		ch.tell(questionFrame(e))
	}
}

// reply takes an answer. It returns the code of the refusal, or "".
func (ch *channel) reply(q *ask.View, d state.Device, id string, r ask.Reply) string {
	// The list again, for each answer: the same computer must still be on it, as it was.
	now, ok := ch.c.h.paired(d.PublicKey, d.UserID)
	if !ok || now != d || !d.CanAnswer || !ch.open.MayAnswer {
		return "not_allowed"
	}
	switch err := q.Answer(id, r); {
	case errors.Is(err, ask.ErrOver):
		return "over"
	case err != nil:
		return "bad_answer"
	}
	return ""
}

func (ch *channel) bye(code string) string {
	ch.cut.Store(true)
	ch.say(map[string]string{"t": "bye", "code": code})
	return code
}

// pump sends each step as it comes, and `alive` between them.
func (ch *channel) pump(r *feed.Reader) {
	every := ch.c.h.AliveEvery
	next := time.Now().Add(every)
	for ch.ctx.Err() == nil {
		ctx, cancel := context.WithDeadline(ch.ctx, next)
		step, err := r.Next(ctx)
		cancel()
		switch {
		case err == nil:
			ch.send(item{kind: watchwire.HeadData, data: step, ch: ch, live: true})
		case !errors.Is(err, context.DeadlineExceeded):
			return
		}
		if !time.Now().Before(next) {
			ch.send(item{kind: watchwire.HeadData, data: []byte(`{"t":"alive"}`), ch: ch, live: true})
			next = time.Now().Add(every)
		}
	}
}

// --- frames ---

type openedFrame struct {
	T         string `json:"t"`
	Resume    string `json:"resume"`
	EndsAt    int64  `json:"ends_at"`
	CanAnswer bool   `json:"can_answer"`
	Question  string `json:"question,omitempty"`
}

type askFrame struct {
	T       string   `json:"t"`
	ID      string   `json:"id"`
	Task    string   `json:"task"`
	Reason  string   `json:"reason"`
	Text    string   `json:"text"`
	Choices []string `json:"choices,omitempty"`
	EndsAt  int64    `json:"ends_at"`
}

type askOverFrame struct {
	T     string `json:"t"`
	ID    string `json:"id"`
	State string `json:"state"`
	You   bool   `json:"you"`
}

type refusedFrame struct {
	T    string `json:"t"`
	ID   string `json:"id"`
	Code string `json:"code"`
}

// questionFrame is what a viewer is told of a question.
func questionFrame(e ask.Event) any {
	if e.State != "" {
		return askOverFrame{T: "ask_over", ID: e.ID, State: e.State, You: e.You}
	}
	return askFrame{T: "ask", ID: e.ID, Task: e.Task, Reason: e.Q.Reason, Text: e.Q.Text, Choices: e.Q.Choices, EndsAt: e.EndsAt.Unix()}
}

// inner is one JSON object. Its keys are compared byte for byte, and unknown ones are skipped.
type inner map[string]json.RawMessage

func parseInner(b []byte) (inner, error) {
	var f inner
	if err := json.Unmarshal(b, &f); err != nil || f.text("t") == "" {
		return nil, errFrame
	}
	return f, nil
}

// text returns a text value; "" when there is none.
func (f inner) text(key string) (s string) {
	if v := f[key]; len(v) == 0 || json.Unmarshal(v, &s) != nil {
		return ""
	}
	return s
}

// count returns a whole number from 0.
func (f inner) count(key string) (int64, bool) {
	var n *int64
	if v := f[key]; len(v) == 0 || json.Unmarshal(v, &n) != nil || n == nil || *n < 0 {
		return 0, false
	}
	return *n, true
}

// reply reads an answer to a question. One that is not a whole number or a text, or is both, gives an
// empty Reply, which fits no question.
func (f inner) reply() (r ask.Reply) {
	choice, hasChoice := f["choice"]
	text, hasText := f["text"]
	switch {
	case hasChoice && hasText:
	case hasChoice:
		if json.Unmarshal(choice, &r.Choice) != nil {
			return ask.Reply{}
		}
	case hasText:
		if json.Unmarshal(text, &r.Text) != nil {
			return ask.Reply{}
		}
	}
	return r
}

func (f inner) answer() passkey.Answer {
	a := passkey.Answer{ClientData: f.text("client_data"), AuthData: f.text("auth_data"), Signature: f.text("signature")}
	a.ID, a.PublicKey = f.text("id"), f.text("public_key")
	_ = json.Unmarshal(f["alg"], &a.Alg) // 0 is refused
	return a
}

// openFrame is the payload of the relay's `open`.
type openFrame struct {
	Kind, UserID        string
	DeviceID, PublicKey string // KindWatch
	MayAnswer           bool
}

func parseOpen(b []byte) (openFrame, bool) {
	var m inner
	if json.Unmarshal(b, &m) != nil {
		return openFrame{}, false
	}
	f := openFrame{Kind: m.text("kind"), UserID: m.text("user_id")}
	if !watchwire.UserIDOK(f.UserID) {
		return f, false
	}
	switch f.Kind {
	case watchwire.KindPair:
		return f, true
	case watchwire.KindWatch:
		f.DeviceID, f.PublicKey = m.text("device_id"), m.text("device_public_key")
		key, err := base64.StdEncoding.DecodeString(f.PublicKey)
		return f, json.Unmarshal(m["may_answer"], &f.MayAnswer) == nil && state.IDOK(f.DeviceID) &&
			err == nil && len(key) == watchwire.KeySize && base64.StdEncoding.EncodeToString(key) == f.PublicKey
	}
	return f, false
}
