//go:build unix

package watch

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/trust"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

const (
	agentID = "00000000-0000-4000-8000-000000000001"
	teamID  = "00000000-0000-4000-8000-000000000002"
	userID  = "auth0|kari"
	devID   = "00000000-0000-4000-8000-000000000003" // Stav's id of the computer
	origin  = "https://portal.example"
	canary  = "Kari-Nordmann-4711"
	wait    = 10 * time.Second
	// Split so the publish workflow's secret check does not match it.
	testKey = "sk_stav_live_" + "TESTONLY_not_a_real_key_0000000000000000"
)

// --- the fake relay ---

type relayFrame struct {
	kind byte
	data []byte
}

// relayConn is one connection of the connector.
type relayConn struct {
	ws   *websocket.Conn
	done chan struct{}
	hold sync.Mutex // locked: the relay does not read

	mu       sync.Mutex
	last     uint32
	channels map[uint32]chan relayFrame
}

type clock struct{ ahead atomic.Int64 }

func (c *clock) now() time.Time      { return time.Now().Add(time.Duration(c.ahead.Load())) }
func (c *clock) add(d time.Duration) { c.ahead.Add(int64(d)) }

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *buffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *buffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type rig struct {
	t       *testing.T
	dir     *state.Dir
	feed    *feed.Feed
	desk    *ask.Desk
	clock   *clock
	log     *buffer
	conns   chan *relayConn
	dials   atomic.Int32
	closeAs atomic.Int32 // close right after the challenge with this code
	rate    atomic.Int64 // bytes a second the relay reads from the connector; 0 is no limit
	site    passkey.Site
}

func newRig(t *testing.T, change func(*Options)) *rig {
	t.Helper()
	dir, err := state.Create(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.NewPendingKey(); err != nil {
		t.Fatal(err)
	}
	if err := dir.CommitEnrolment(state.Agent{AgentID: agentID, TeamID: teamID}, testKey); err != nil {
		t.Fatal(err)
	}
	site, err := passkey.NewSite(origin)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: dir, feed: feed.New(), desk: ask.New(ask.Options{MayAnswer: func() bool { return true }, MaxWaits: 100, MaxWait: 15 * time.Minute}), clock: &clock{}, log: &buffer{}, conns: make(chan *relayConn, 8), site: site}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	o := Options{URL: "ws" + strings.TrimPrefix(srv.URL, "http") + "/watch", Version: "1.2.3", Dir: dir, Site: site, Feed: r.feed, Desk: r.desk,
		Log: slog.New(slog.NewJSONHandler(r.log, nil)), Now: r.clock.now, Reread: 50 * time.Millisecond, Tick: 20 * time.Millisecond,
		Floor: time.Millisecond, Sleep: func(ctx context.Context, _ time.Duration) error { return sleep(ctx, 20*time.Millisecond) }}
	if change != nil {
		change(&o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, o); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(wait):
			t.Error("Run did not end")
		}
		srv.Close()
		for _, secret := range []string{canary, testKey, "secret"} {
			if strings.Contains(r.log.String(), secret) {
				t.Errorf("the log holds %q", secret)
			}
		}
	})
	return r
}

func (r *rig) serve(w http.ResponseWriter, q *http.Request) {
	if q.URL.Path != "/watch" {
		r.t.Errorf("path %s", q.URL.Path)
	}
	ws, err := websocket.Accept(w, q, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(-1)
	r.dials.Add(1)
	ctx := q.Context()
	nonce := make([]byte, 32)
	rand.Read(nonce)
	ws.Write(ctx, websocket.MessageText, fmt.Appendf(nil, `{"type":"challenge","nonce":%q}`, base64.StdEncoding.EncodeToString(nonce)))
	if code := r.closeAs.Load(); code != 0 {
		ws.Write(ctx, websocket.MessageText, []byte(`{"type":"error","code":"stopped","message":"no"}`))
		ws.Close(websocket.StatusCode(code), "")
		return
	}
	typ, raw, err := ws.Read(ctx)
	var f map[string]string
	if err != nil || typ != websocket.MessageText || json.Unmarshal(raw, &f) != nil {
		r.t.Errorf("no connector frame: %v", err)
		return
	}
	key, _ := r.dir.Key()
	sig, _ := base64.StdEncoding.DecodeString(f["signature"])
	if f["type"] != "connector" || f["agent_id"] != agentID || f["connector_version"] != "1.2.3" || len(f) != 4 ||
		!ed25519.Verify(key.Public().(ed25519.PublicKey), trust.SignedMessage("stav-agent-watch-v1", nonce), sig) {
		r.t.Errorf("connector frame %v", f)
	}
	ws.Write(ctx, websocket.MessageText, []byte(`{"type":"welcome"}`))
	c := &relayConn{ws: ws, done: make(chan struct{}), channels: map[uint32]chan relayFrame{}}
	defer close(c.done)
	r.conns <- c
	start, read := time.Now(), int64(0)
	for {
		c.hold.Lock()
		c.hold.Unlock()
		typ, raw, err := ws.Read(ctx)
		if err != nil {
			return
		}
		if rate := r.rate.Load(); rate > 0 { // read no faster than the rate
			read += int64(len(raw))
			if d := time.Duration(read*int64(time.Second)/rate) - time.Since(start); d > time.Millisecond {
				time.Sleep(d)
			}
		}
		kind, id, payload, ok := watchwire.Unpack(raw)
		if typ != websocket.MessageBinary || !ok {
			r.t.Errorf("a bad frame from the connector")
			return
		}
		c.mu.Lock()
		ch := c.channels[id]
		c.mu.Unlock()
		if ch == nil {
			r.t.Errorf("a frame for channel %d, which is not open", id)
			return
		}
		ch <- relayFrame{kind, payload}
	}
}

func (r *rig) conn() *relayConn {
	r.t.Helper()
	select {
	case c := <-r.conns:
		return c
	case <-time.After(wait):
		r.t.Fatal("the connector did not connect\n", r.log.String())
	}
	return nil
}

func (c *relayConn) write(kind byte, id uint32, data []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	c.ws.Write(ctx, websocket.MessageBinary, watchwire.Pack(kind, id, data))
}

// --- the fake viewer, with a software key in place of the passkey ---

type computer struct {
	key       watchwire.Key
	connector []byte
	passID    []byte
	pass      *ecdsa.PrivateKey
}

func newComputer() *computer {
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &computer{key: watchwire.NewKey(), pass: p, passID: id}
}

var b64u = base64.RawURLEncoding.EncodeToString

// answer is what a browser gives back.
func (p *computer) answer(kind, origin string, challenge []byte, flags byte) map[string]any {
	client := fmt.Appendf(nil, `{"type":%q,"challenge":%q,"origin":%q,"crossOrigin":false}`, kind, b64u(challenge), origin)
	host := sha256.Sum256([]byte(strings.TrimPrefix(origin, "https://")))
	auth := append(host[:], flags, 0, 0, 0, 1)
	a := map[string]any{"t": "passkey", "id": b64u(p.passID), "client_data": b64u(client)}
	if kind == "webauthn.create" {
		auth[32] |= 0x40
		auth = append(auth, make([]byte, 16)...)
		auth = binary.BigEndian.AppendUint16(auth, uint16(len(p.passID)))
		auth = append(auth, p.passID...)
		der, _ := x509.MarshalPKIXPublicKey(&p.pass.PublicKey)
		a["alg"], a["public_key"], a["computer"] = passkey.ES256, b64u(der), canary
	} else {
		sum := sha256.Sum256(client)
		signed := sha256.Sum256(append(bytes.Clone(auth), sum[:]...))
		sig, _ := ecdsa.SignASN1(rand.Reader, p.pass, signed[:])
		a["signature"] = b64u(sig)
	}
	a["auth_data"] = b64u(auth)
	return a
}

type viewer struct {
	t    *testing.T
	c    *relayConn
	id   uint32
	in   chan relayFrame
	sess *watchwire.Session
}

// open makes a channel, as the relay does for a good ticket.
func (r *rig) open(c *relayConn, open string) *viewer {
	c.mu.Lock()
	c.last++
	v := &viewer{t: r.t, c: c, id: c.last, in: make(chan relayFrame, 10000)}
	c.channels[v.id] = v.in
	c.mu.Unlock()
	c.write(watchwire.HeadOpen, v.id, []byte(open))
	return v
}

func (r *rig) openPair(c *relayConn) *viewer {
	return r.open(c, `{"kind":"pair","user_id":"`+userID+`","later":[1.5,null]}`)
}

func (r *rig) openWatch(c *relayConn, key []byte, user string, mayAnswer bool) *viewer {
	b, _ := json.Marshal(map[string]any{"kind": "watch", "user_id": user, "device_id": devID,
		"device_public_key": base64.StdEncoding.EncodeToString(key), "may_answer": mayAnswer})
	return r.open(c, string(b))
}

func (v *viewer) next() relayFrame {
	v.t.Helper()
	select {
	case f := <-v.in:
		return f
	case <-time.After(wait):
		v.t.Fatal("nothing came")
	}
	return relayFrame{}
}

// closed waits for the close and returns its code.
func (v *viewer) closed() string {
	v.t.Helper()
	f := v.next()
	if f.kind != watchwire.HeadClose {
		v.t.Fatalf("kind %d, want a close", f.kind)
	}
	return string(f.data)
}

func (v *viewer) shake(s watchwire.Side) bool {
	v.t.Helper()
	hs, err := s.Start()
	if err != nil {
		v.t.Fatal(err)
	}
	for hs.Session() == nil {
		m, err := hs.Write()
		if err != nil {
			v.t.Fatal(err)
		}
		v.c.write(watchwire.HeadData, v.id, m)
		if hs.Session() != nil {
			break
		}
		f := v.next()
		if f.kind != watchwire.HeadData || hs.Read(f.data) != nil {
			v.in <- f
			return false
		}
	}
	v.sess = hs.Session()
	return true
}

func (v *viewer) say(frame any) {
	b, ok := frame.([]byte)
	if !ok {
		b, _ = json.Marshal(frame)
	}
	m, err := v.sess.Seal(b)
	if err != nil {
		v.t.Fatal(err)
	}
	v.c.write(watchwire.HeadData, v.id, m)
}

func (v *viewer) open(f relayFrame) map[string]any {
	v.t.Helper()
	if f.kind != watchwire.HeadData {
		v.t.Fatalf("kind %d %q, want data", f.kind, f.data)
	}
	b, err := v.sess.Open(f.data)
	if err != nil {
		v.t.Fatal("a message did not decrypt")
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		v.t.Fatal(err)
	}
	return m
}

func (v *viewer) hear() map[string]any { v.t.Helper(); return v.open(v.next()) }

// quiet fails when anything comes.
func (v *viewer) quiet() {
	v.t.Helper()
	select {
	case f := <-v.in:
		v.t.Fatalf("kind %d %q came", f.kind, f.data)
	case <-time.After(200 * time.Millisecond):
	}
}

func (r *rig) code(canAnswer bool) string {
	r.t.Helper()
	code := watchwire.NewCode()
	if _, err := r.dir.NewPairing(code, canAnswer, r.clock.now()); err != nil {
		r.t.Fatal(err)
	}
	return code
}

func pairSide(p *computer, code string) watchwire.Side {
	return watchwire.Side{Initiator: true, Static: p.key, PSK: watchwire.PSK(code),
		Names: watchwire.Names{Kind: watchwire.KindPair, AgentID: agentID, TeamID: teamID, UserID: userID}}
}

func watchSide(p *computer) watchwire.Side {
	return watchwire.Side{Initiator: true, Static: p.key, Peer: p.connector,
		Names: watchwire.Names{Kind: watchwire.KindWatch, AgentID: agentID, TeamID: teamID, UserID: userID, DeviceID: devID}}
}

// pair pairs a computer. c is nil before the first connection.
func (r *rig) pair(c *relayConn, canAnswer bool) (*computer, *relayConn) {
	r.t.Helper()
	p, code := newComputer(), r.code(canAnswer)
	if c == nil {
		c = r.conn()
	}
	v := r.openPair(c)
	if !v.shake(pairSide(p, code)) {
		r.t.Fatal("the handshake failed\n", r.log.String())
	}
	p.connector = v.sess.PeerStatic
	v.say(p.answer("webauthn.create", origin, passkey.PairChallenge(v.sess.Hash), 5))
	if f := v.hear(); f["t"] != "paired" || f["can_answer"] != canAnswer {
		r.t.Fatal(f)
	}
	if code := v.closed(); code != "" {
		r.t.Fatal(code)
	}
	return p, c
}

// number does the handshake of a view and returns the number.
func (r *rig) number(c *relayConn, p *computer) (*viewer, string) {
	r.t.Helper()
	v := r.openWatch(c, p.key.Public, userID, true)
	if !v.shake(watchSide(p)) {
		r.t.Fatal("the handshake failed\n", r.log.String())
	}
	f := v.hear()
	n, _ := f["number"].(string)
	if f["t"] != "number" || len(n) != 6 || len(f) != 2 {
		r.t.Fatal(f)
	}
	return v, n
}

func (v *viewer) opened() (resume string, endsAt int64) {
	v.t.Helper()
	if f := v.next(); f.kind != watchwire.HeadProven || len(f.data) != 0 {
		v.t.Fatalf("kind %d %q, want proven", f.kind, f.data)
	}
	f := v.hear()
	if f["t"] != "open" {
		v.t.Fatal(f)
	}
	return f["resume"].(string), int64(f["ends_at"].(float64))
}

// view opens a view with the passkey.
func (r *rig) view(c *relayConn, p *computer) (v *viewer, resume string, endsAt int64) {
	r.t.Helper()
	v, n := r.number(c, p)
	v.say(p.answer("webauthn.get", origin, passkey.WatchChallenge(v.sess.Hash, n), 5))
	resume, endsAt = v.opened()
	return
}

func (v *viewer) step(text string) int64 {
	v.t.Helper()
	f := v.hear()
	if f["t"] != "step" || text != "" && f["text"] != text {
		v.t.Fatalf("%v, want step %q", f, text)
	}
	return int64(f["n"].(float64))
}

func (v *viewer) refused(code string) {
	v.t.Helper()
	if f := v.hear(); f["t"] != "refused" || f["code"] != code {
		v.t.Fatal(f)
	}
	if got := v.closed(); got != code {
		v.t.Fatal(got)
	}
}

func (v *viewer) bye(code string) {
	v.t.Helper()
	if f := v.hear(); f["t"] != "bye" || f["code"] != code {
		v.t.Fatal(f)
	}
	if got := v.closed(); got != code {
		v.t.Fatal(got)
	}
}

func (r *rig) add(text string) { r.feed.Add(feed.Step{Task: "t", Kind: "text", Text: text}) }

// --- tests ---

func TestPairAndWatch(t *testing.T) {
	r := newRig(t, nil)
	time.Sleep(200 * time.Millisecond)
	if r.dials.Load() != 0 {
		t.Fatal("connected with no computer and no code")
	}
	p, c := r.pair(nil, false)
	list, err := r.dir.Devices()
	if err != nil || len(list) != 1 || list[0].Name != canary || list[0].UserID != userID || list[0].CanAnswer {
		t.Fatal(list, err)
	}

	r.feed.Start("t")
	r.add("before")
	v, n := r.number(c, p)
	r.add("meanwhile")
	v.quiet() // the steps are there, and not one goes out before the passkey
	v.say(p.answer("webauthn.get", origin, passkey.WatchChallenge(v.sess.Hash, n), 5))
	resume, endsAt := v.opened()
	if b, err := base64.RawURLEncoding.DecodeString(resume); err != nil || len(b) != 32 {
		t.Fatal("the resume secret")
	}
	if d := endsAt - r.clock.now().Add(8*time.Hour).Unix(); d < -5 || d > 5 {
		t.Fatal("ends in", d)
	}
	v.step("")
	v.step("before")
	v.step("meanwhile")
	r.add("after")
	v.say(map[string]any{"t": "read", "n": v.step("after")})

	// A frame of a later version is skipped, and so is an unknown key.
	v.say([]byte(`{"t":"later","x":1.5}`))
	v.say([]byte(`{"t":"read","n":1,"x":{"y":[null]}}`))
	r.add("still here")
	v.step("still here")

	// The relay closes the channel: nothing more is sent on it.
	c.write(watchwire.HeadClose, v.id, nil)
	time.Sleep(50 * time.Millisecond)
	r.add("later")
	v.quiet()
}

// Two agents and one computer: each pairing has its own key and passkey, and one does not open the other.
func TestTwoAgentsOneComputer(t *testing.T) {
	a, b := newRig(t, nil), newRig(t, nil)
	pa, ca := a.pair(nil, false)
	pb, cb := b.pair(nil, false)
	a.view(ca, pa)
	b.view(cb, pb)
	if v := b.openWatch(cb, pa.key.Public, userID, false); v.closed() != "not_paired" {
		t.Fatal("the other agent's pairing was taken")
	}
	// The first agent's passkey does not open the second agent's view.
	v, n := b.number(cb, pb)
	v.say(pa.answer("webauthn.get", origin, passkey.WatchChallenge(v.sess.Hash, n), 5))
	v.refused("passkey_refused")
}

func TestPairingCode(t *testing.T) {
	r := newRig(t, nil)
	right := r.code(false)
	c := r.conn()

	// Wrong code: closed at the first message, and the right one still works.
	v := r.openPair(c)
	if v.shake(pairSide(newComputer(), watchwire.NewCode())) || v.closed() != "protocol" {
		t.Fatal("a wrong code")
	}
	// A relay in the middle that puts itself in place of the computer does not know the code.
	v = r.openPair(c)
	middle := pairSide(newComputer(), right)
	middle.PSK = make([]byte, 32)
	if v.shake(middle) || v.closed() != "protocol" {
		t.Fatal("a relay in the middle")
	}

	// Two at once with the right code: one gets it.
	v1, v2 := r.openPair(c), r.openPair(c)
	if !v1.shake(pairSide(newComputer(), right)) || !v2.shake(pairSide(newComputer(), right)) {
		t.Fatal("the right code was refused")
	}
	closed := func(v *viewer) bool {
		select {
		case f := <-v.in:
			return f.kind == watchwire.HeadClose && string(f.data) == "not_paired"
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}
	if closed(v1) == closed(v2) {
		t.Fatal("the code must work for exactly one of two")
	}
	// Used up, though no passkey came.
	if v := r.openPair(c); v.closed() != "not_paired" {
		t.Fatal("a used code")
	}
	if _, err := os.Stat(filepath.Join(r.dir.Path, state.PairingFile)); !os.IsNotExist(err) {
		t.Fatal("the used code's key is still stored")
	}

	// The code runs out while the handshake is under way.
	past := r.clock.now()
	code := watchwire.NewCode()
	if _, err := r.dir.NewPairing(code, false, past.Add(2*time.Second-state.PairingTime)); err != nil {
		t.Fatal(err)
	}
	v = r.openPair(c)
	hs, _ := pairSide(newComputer(), code).Start()
	m, _ := hs.Write()
	c.write(watchwire.HeadData, v.id, m)
	if hs.Read(v.next().data) != nil {
		t.Fatal("the second message")
	}
	time.Sleep(2100 * time.Millisecond)
	m, _ = hs.Write()
	c.write(watchwire.HeadData, v.id, m)
	if code := v.closed(); code != "not_paired" {
		t.Fatal(code)
	}
	if ok, err := r.dir.UsePairing(state.Pairing{PSK: watchwire.PSK(code)}, r.clock.now()); ok || err != nil {
		t.Fatal("an expired code was used", err)
	}
	r.code(false)
	if p, _ := r.dir.Pairing(past.Add(-time.Hour)); p != nil {
		t.Fatal("a code from the future is good")
	}
	if list, _ := r.dir.Devices(); len(list) != 0 {
		t.Fatal(list)
	}
}

func TestPairingPasskey(t *testing.T) {
	for name, change := range map[string]func(p *computer, h []byte) any{
		"another challenge": func(p *computer, h []byte) any {
			return p.answer("webauthn.create", origin, passkey.PairChallenge(h[1:]), 5)
		},
		"a watch challenge": func(p *computer, h []byte) any {
			return p.answer("webauthn.create", origin, passkey.WatchChallenge(h, ""), 5)
		},
		"another site": func(p *computer, h []byte) any {
			return p.answer("webauthn.create", "https://evil.example", passkey.PairChallenge(h), 5)
		},
		"person not checked": func(p *computer, h []byte) any {
			return p.answer("webauthn.create", origin, passkey.PairChallenge(h), 1)
		},
		"nothing in it": func(*computer, []byte) any { return map[string]string{"t": "passkey", "computer": "x"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			code := r.code(false)
			v := r.openPair(r.conn())
			p := newComputer()
			if !v.shake(pairSide(p, code)) {
				t.Fatal("handshake")
			}
			v.say(change(p, v.sess.Hash))
			v.refused("passkey_refused")
			if list, _ := r.dir.Devices(); len(list) != 0 {
				t.Fatal("stored")
			}
		})
	}
}

// Wrong names, a 51st computer, and an enrolment in the middle of a pairing.
func TestPairingIsNotStored(t *testing.T) {
	r := newRig(t, nil)
	finish := func(p *computer, name string, before func()) *viewer {
		code := r.code(false)
		v := r.openPair(r.conn())
		if !v.shake(pairSide(p, code)) {
			t.Fatal("handshake")
		}
		// The viewer ends the handshake first: wait until the connector has used the code.
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			if left, err := r.dir.Pairing(time.Now()); err == nil && left == nil {
				break
			}
			if time.Now().After(end) {
				t.Fatal("the code was not used")
			}
		}
		before()
		a := p.answer("webauthn.create", origin, passkey.PairChallenge(v.sess.Hash), 5)
		a["computer"] = name
		v.say(a)
		return v
	}
	for _, name := range []string{"", strings.Repeat("ø", 65)} {
		v := finish(newComputer(), name, func() {})
		if code := v.closed(); code != "protocol" {
			t.Fatal(code)
		}
		<-v.c.done // the connection ends: nobody is paired
	}
	v := finish(newComputer(), "x", func() {
		r.dir.NewPendingKey()
		if err := r.dir.CommitEnrolment(state.Agent{AgentID: agentID, TeamID: teamID}, testKey); err != nil {
			t.Fatal(err)
		}
	})
	v.refused("internal")
	<-v.c.done
	v = finish(newComputer(), "x", func() {
		key, _ := r.dir.WatchKey()
		for range state.MaxDevices {
			d := state.Device{PublicKey: base64.StdEncoding.EncodeToString(watchwire.NewKey().Public), UserID: userID,
				Passkey: passkey.Credential{ID: "x", Alg: -7, PublicKey: "x"}}
			if err := r.dir.AddDevice(d, key.Private); err != nil {
				t.Fatal(err)
			}
		}
	})
	v.refused("too_many")
}

func TestWhoMayOpenAView(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	other, _ := r.pair(c, false)

	if v := r.openWatch(c, newComputer().key.Public, userID, false); v.closed() != "not_paired" {
		t.Fatal("a key that is not on the list")
	}
	if v := r.openWatch(c, p.key.Public, "auth0|ola", false); v.closed() != "not_paired" {
		t.Fatal("another person's computer")
	}
	// A relay in the middle, or a thief with the ticket: the right key is named, another one is used.
	s := watchSide(p)
	s.Static = watchwire.NewKey()
	if v := r.openWatch(c, p.key.Public, userID, false); v.shake(s) || v.closed() != "protocol" {
		t.Fatal("another key")
	}
	s = watchSide(other)
	if v := r.openWatch(c, p.key.Public, userID, false); v.shake(s) || v.closed() != "protocol" {
		t.Fatal("another paired computer's key")
	}

	watch := func(hash []byte, n string) []byte { return passkey.WatchChallenge(hash, n) }
	for name, f := range map[string]func(h []byte, n string) any{
		"another number": func(h []byte, n string) any {
			return p.answer("webauthn.get", origin, watch(h, "x"+n[1:]), 5)
		},
		"another handshake": func(h []byte, n string) any {
			return p.answer("webauthn.get", origin, watch(h[1:], n), 5)
		},
		"a pair challenge": func(h []byte, n string) any {
			return p.answer("webauthn.get", origin, passkey.PairChallenge(h), 5)
		},
		"another site": func(h []byte, n string) any {
			return p.answer("webauthn.get", "https://evil.example", watch(h, n), 5)
		},
		"person not checked": func(h []byte, n string) any {
			return p.answer("webauthn.get", origin, watch(h, n), 1)
		},
		"another computer's passkey": func(h []byte, n string) any {
			return other.answer("webauthn.get", origin, watch(h, n), 5)
		},
	} {
		v, n := r.number(c, p)
		v.say(f(v.sess.Hash, n))
		v.refused("passkey_refused")
		_ = name
	}
	// One try: a right answer after a wrong one opens nothing, the channel is closed.
	v, n := r.number(c, p)
	v.say(p.answer("webauthn.get", origin, watch(v.sess.Hash, "000000x"), 5))
	v.say(p.answer("webauthn.get", origin, watch(v.sess.Hash, n), 5))
	v.refused("passkey_refused")
	v.quiet()
}

func TestBadMessages(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	for _, bad := range []string{"", "[]", "null", "1", "{}", `{"t":1}`, `{"t":null}`, `{"T":"read"}`, `{"t":"x"} {}`, `{"t":"read","n":1}`} {
		v, _ := r.number(c, p)
		v.say([]byte(bad))
		if code := v.closed(); code != "protocol" {
			t.Errorf("%s: %s", bad, code)
		}
	}
	for _, bad := range []string{`{"t":"read"}`, `{"t":"read","n":-1}`, `{"t":"read","n":"1"}`, `{"t":"passkey"}`} {
		v, _, _ := r.view(c, p)
		v.say([]byte(bad))
		if code := v.closed(); code != "protocol" {
			t.Errorf("%s: %s", bad, code)
		}
	}
	v, _, _ := r.view(c, p)
	c.write(watchwire.HeadData, v.id, []byte("not encrypted"))
	if code := v.closed(); code != "protocol" {
		t.Error(code)
	}
	for _, bad := range []string{"", "{}", `{"kind":"watch","user_id":"a"}`, `{"kind":"pair"}`, `{"kind":"pair","user_id":"a b"}`, `{"kind":"x","user_id":"a"}`} {
		if code := r.open(c, bad).closed(); code != "protocol" {
			t.Errorf("open %s: %s", bad, code)
		}
	}
	// Frames nobody knows, and channels that are gone, are skipped.
	c.write(9, 1, []byte("x"))
	c.write(watchwire.HeadData, 9999, []byte("x"))
	c.write(watchwire.HeadClose, 9999, nil)
	r.view(c, p)
}

// With the real 2 s between two looks: a removed computer's live view ends, and its secret is dead.
func TestRemovedComputer(t *testing.T) {
	r := newRig(t, func(o *Options) { o.Reread = 0 })
	p, c := r.pair(nil, false)
	other, _ := r.pair(c, false)
	v, secret, _ := r.view(c, p)
	stays, _, _ := r.view(c, other)
	halfway, n := r.number(c, p)

	list, _ := r.dir.Devices()
	start := time.Now()
	if _, ok, err := r.dir.RemoveDevice(list[0].ID()); !ok || err != nil {
		t.Fatal(ok, err)
	}
	v.bye("removed")
	if d := time.Since(start); d > 3*time.Second {
		t.Fatal("took", d)
	}
	halfway.say(p.answer("webauthn.get", origin, passkey.WatchChallenge(halfway.sess.Hash, n), 5))
	halfway.bye("removed")
	if v := r.openWatch(c, p.key.Public, userID, false); v.closed() != "not_paired" {
		t.Fatal("a removed computer got a handshake")
	}
	// Back on the list, as it was: the old secret is still dead.
	key, _ := r.dir.WatchKey()
	if err := r.dir.AddDevice(list[0], key.Private); err != nil {
		t.Fatal(err)
	}
	v, _ = r.number(c, p)
	v.say(map[string]any{"t": "resume", "secret": secret, "after": 0})
	v.refused("resume_refused")
	r.add("x")
	stays.step("x")
}

// Nobody may watch while the list cannot be read.
func TestUnreadableList(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	v, _, _ := r.view(c, p)
	path := filepath.Join(r.dir.Path, state.DevicesFile)
	if err := os.WriteFile(path, []byte(`{"devices":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	v.bye("removed")
	select {
	case <-c.done:
	case <-time.After(wait):
		t.Fatal("the connection stays")
	}
	if n := strings.Count(r.log.String(), "watch_devices_unreadable"); n != 1 {
		t.Fatal(n, "log lines")
	}
}

func TestResume(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	other, _ := r.pair(c, false)
	r.feed.Start("t")
	v, secret, endsAt := r.view(c, p)
	last := v.step("")
	resume := func(p *computer, secret any, after any) *viewer {
		v, _ := r.number(c, p)
		v.say(map[string]any{"t": "resume", "secret": secret, "after": after})
		return v
	}
	resume(other, secret, last).refused("resume_refused") // another computer, which has no secret
	_, otherSecret, _ := r.view(c, other)
	resume(other, secret, last).refused("resume_refused")
	resume(p, otherSecret, last).refused("resume_refused")
	for _, bad := range []any{"", secret + "=", secret[1:], 1, nil} {
		resume(p, bad, last).refused("resume_refused")
	}

	// The whole connection is lost.
	c.ws.CloseNow()
	c = r.conn()
	r.add("missed")
	r.clock.add(9 * time.Minute)
	v = resume(p, secret, last)
	second, again := v.opened()
	if again != endsAt || second == secret {
		t.Fatal("a resume made the view longer, or gave the same secret")
	}
	v.step("missed")
	resume(p, secret, last).refused("resume_refused") // used twice

	c.write(watchwire.HeadClose, v.id, nil)
	time.Sleep(50 * time.Millisecond)
	r.clock.add(10*time.Minute + time.Second)
	resume(p, second, last).refused("resume_refused") // too late
}

func TestEightHours(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	v, secret, endsAt := r.view(c, p)
	r.clock.add(7*time.Hour + 59*time.Minute)
	r.add("x")
	v.step("x")
	v, _ = r.number(c, p)
	v.say(map[string]any{"t": "resume", "secret": secret, "after": 1})
	secret, again := v.opened()
	if again != endsAt {
		t.Fatal("the resume moved the end")
	}
	v.quiet()
	r.clock.add(time.Minute)
	v.bye("time")
	v, _ = r.number(c, p)
	v.say(map[string]any{"t": "resume", "secret": secret, "after": 1})
	v.refused("resume_refused")
}

func TestTimeouts(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	v := r.openWatch(c, p.key.Public, userID, false)
	v.quiet()
	r.clock.add(20 * time.Second)
	if code := v.closed(); code != "timeout" {
		t.Fatal(code)
	}
	v, _ = r.number(c, p)
	v.say([]byte(`{"t":"later"}`))
	r.clock.add(2 * time.Minute)
	if code := v.closed(); code != "timeout" {
		t.Fatal(code)
	}
}

func TestAlive(t *testing.T) {
	r := newRig(t, func(o *Options) { o.AliveEvery = 50 * time.Millisecond })
	p, c := r.pair(nil, false)
	v, n := r.number(c, p)
	v.quiet() // not before the passkey
	v.say(p.answer("webauthn.get", origin, passkey.WatchChallenge(v.sess.Hash, n), 5))
	v.opened()
	for range 3 {
		if f := v.hear(); f["t"] != "alive" {
			t.Fatal(f)
		}
	}
}

func TestMayAnswerNeedsBoth(t *testing.T) {
	for _, tc := range []struct{ here, stav bool }{{true, true}, {true, false}, {false, true}} {
		r := newRig(t, nil)
		p, c := r.pair(nil, tc.here)
		v := r.openWatch(c, p.key.Public, userID, tc.stav)
		if !v.shake(watchSide(p)) {
			t.Fatal("handshake")
		}
		n := v.hear()["number"].(string)
		v.say(p.answer("webauthn.get", origin, passkey.WatchChallenge(v.sess.Hash, n), 5))
		v.next()
		if f := v.hear(); f["can_answer"] != (tc.here && tc.stav) {
			t.Errorf("%+v: %v", tc, f)
		}
	}
}

func TestChannelLimit(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	var open []*viewer
	for range maxChannels {
		v, _ := r.number(c, p)
		open = append(open, v)
	}
	if code := r.openWatch(c, p.key.Public, userID, false).closed(); code != "too_many" {
		t.Fatal(code)
	}
	c.write(watchwire.HeadClose, open[0].id, nil)
	time.Sleep(100 * time.Millisecond)
	r.view(c, p)
}

// A viewer that reads nothing, and a relay that reads nothing, slow no model call and no other viewer.
func TestSlowViewerAndSlowRelay(t *testing.T) {
	r := newRig(t, nil)
	p, c := r.pair(nil, false)
	fast, _ := r.pair(c, false)
	r.view(c, p) // never says what it read
	v, _, _ := r.view(c, fast)

	c.hold.Lock()
	start := time.Now()
	text := strings.Repeat("x", 16000)
	for range 400 { // 6.4 MB
		r.add(text)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatal("a step waited for the relay:", d)
	}
	c.hold.Unlock()

	r.add("last")
	for seen, lines := int64(0), int64(0); ; {
		f := v.hear()
		if f["t"] != "step" {
			continue
		}
		n := int64(f["n"].(float64))
		if f["kind"] == "gap" {
			lines += int64(f["lines"].(float64))
		} else if seen++; seen+lines != n {
			t.Fatalf("step %d after %d steps and %d left out", n, seen, lines)
		}
		v.say(map[string]any{"t": "read", "n": n})
		if n == 401 {
			return
		}
	}
}

// Stav's refusals only make it wait: they never end the service or mark the credential.
func TestRelayRefusals(t *testing.T) {
	var floors atomic.Int32
	r := newRig(t, func(o *Options) {
		o.Floor = time.Hour
		o.Sleep = func(ctx context.Context, d time.Duration) error {
			if d == time.Hour {
				floors.Add(1)
			}
			return sleep(ctx, 20*time.Millisecond)
		}
	})
	r.closeAs.Store(closeRefused)
	r.code(false)
	for end := time.Now().Add(wait); floors.Load() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no long wait\n", r.log.String())
		}
	}
	if code, err := r.dir.Refused(); code != "" || err != nil {
		t.Fatal(code, err)
	}
	if !strings.Contains(r.log.String(), `"relay_code":"stopped"`) {
		t.Fatal(r.log.String())
	}
	r.closeAs.Store(0)
	p, c := r.pair(nil, false)
	r.view(c, p)
}

// The connection closes when the last code ran out, and stays while a passkey is under way.
func TestConnectionOnlyWhileNeeded(t *testing.T) {
	r := newRig(t, nil)
	code := r.code(false)
	c := r.conn()
	v := r.openPair(c)
	p := newComputer()
	if !v.shake(pairSide(p, code)) {
		t.Fatal("handshake")
	}
	v.quiet() // some looks at the files later, the code is used and nobody is paired
	v.say(p.answer("webauthn.create", origin, passkey.PairChallenge(v.sess.Hash), 5))
	if f := v.hear(); f["t"] != "paired" {
		t.Fatal(f)
	}
	list, _ := r.dir.Devices()
	r.dir.RemoveDevice(list[0].ID())
	r.code(false)
	r.clock.add(11 * time.Minute)
	select {
	case <-c.done:
	case <-time.After(wait):
		t.Fatal("the connection stays")
	}
	if _, err := os.Stat(filepath.Join(r.dir.Path, state.PairingFile)); !os.IsNotExist(err) {
		t.Fatal("the old code's key is still stored")
	}
}

func TestNumber(t *testing.T) {
	seen := map[string]bool{}
	for range 2000 {
		n := newNumber()
		if len(n) != 6 || strings.Trim(n, "0123456789") != "" {
			t.Fatal(n)
		}
		seen[n] = true
	}
	if len(seen) < 1980 {
		t.Fatal(len(seen), "different numbers")
	}
}

// A resume secret is dead after one use, after a goodbye, and once its computer was off the list.
func TestGrant(t *testing.T) {
	r := newRig(t, nil)
	r.pair(nil, false)
	list, _ := r.dir.Devices()
	d := list[0]
	h := &hub{Options: Options{Dir: r.dir, Log: slog.New(slog.DiscardHandler)}, resume: map[string]*grant{}, faults: map[string]bool{}}
	h.defaults()
	end := time.Now().Add(time.Hour)
	fresh := func() (*grant, string) { g := h.newGrant(d, end); return g, b64u(g.secret) }

	_, s := fresh()
	if at, ok := h.take(d, s); !ok || !at.Equal(end) {
		t.Fatal("a good secret was refused")
	}
	if _, ok := h.take(d, s); ok {
		t.Fatal("used twice")
	}
	g, s := fresh()
	h.broke(g, true)
	if _, ok := h.take(d, s); ok {
		t.Fatal("used after a goodbye")
	}
	old, _ := fresh()
	_, s = fresh()
	h.broke(old, true) // the older view ends: the newer one's secret stays
	again := d
	again.PairedAt++
	if _, ok := h.take(again, s); ok {
		t.Fatal("used for a later pairing of the same key")
	}
	if _, ok := h.take(d, s); !ok {
		t.Fatal("the newer view's secret is gone")
	}
	_, s = fresh()
	r.dir.RemoveDevice(d.ID())
	h.look()
	if _, ok := h.take(d, s); ok {
		t.Fatal("used after the computer was off the list")
	}
}
