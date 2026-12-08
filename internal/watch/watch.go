// Package watch is the connector's side of watching an agent (WATCH.md): a second connection to the
// relay, open only while a computer is paired or a pairing code is valid. The relay carries what is
// said on it and cannot read it.
//
// Nothing here goes to the Agent Broker, and nothing the harness can change opens or closes it.
// Log lines carry event names, codes, ids and numbers: never a code, a key, a secret, the number or
// a step, a question or an answer.
package watch

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/backoff"
	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/screen"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/trust"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

const (
	authContext = "stav-agent-watch-v1"

	maxControl  = 4096 // a JSON text frame
	maxChannels = 16   // open at once on one connection
	maxQueued   = 512 << 10
	writeWait   = 30 * time.Second

	viewTime   = 8 * time.Hour    // from the use of the passkey
	resumeTime = 10 * time.Minute // from the break
)

// Close codes after which a try within a minute is of no use. The connection for tasks (package
// link) decides what becomes of the agent; this one only waits.
const (
	closeReplaced   = 4000
	closeNotEnabled = 4002
	closeStopped    = 4003
	closeRefused    = 4004
)

// Options for Run.
type Options struct {
	URL     string // config.WatchURL
	Version string
	Dir     *state.Dir
	Site    passkey.Site
	Feed    *feed.Feed
	Desk    *ask.Desk // the harness's questions
	Log     *slog.Logger

	// Screen is the harness's terminal screen; nil when there is none, and then a viewer's
	// screen_on gets screen_none.
	Screen *screen.Source

	// Timings; zero takes WATCH.md's values.
	HandshakeTimeout time.Duration // with the relay, and of each channel: 20 s
	PasskeyTimeout   time.Duration // 2 min
	PingEvery        time.Duration // 20 s
	IdleTimeout      time.Duration // 60 s without any frame closes
	AliveEvery       time.Duration // 30 s
	Reread           time.Duration // between two looks at the list of computers: 2 s
	Tick             time.Duration // between two looks at a channel's end time: 1 s
	Floor            time.Duration // between tries when Stav refused: 60 s

	// Now, Backoff and Sleep may be replaced in tests.
	Now     func() time.Time
	Backoff *backoff.Backoff
	Sleep   func(ctx context.Context, d time.Duration) error

	screenLimits screenLimits // zero takes defaultScreenLimits
}

func (o *Options) defaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&o.HandshakeTimeout, 20*time.Second)
	def(&o.PasskeyTimeout, 2*time.Minute)
	def(&o.PingEvery, 20*time.Second)
	def(&o.IdleTimeout, 60*time.Second)
	def(&o.AliveEvery, 30*time.Second)
	def(&o.Reread, 2*time.Second)
	def(&o.Tick, time.Second)
	def(&o.Floor, time.Minute)
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Backoff == nil {
		o.Backoff = &backoff.Backoff{}
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.screenLimits == (screenLimits{}) {
		o.screenLimits = defaultScreenLimits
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

// hub is what outlives one connection.
type hub struct {
	Options

	mu     sync.Mutex
	resume map[string]*grant // by the computer's public key
	faults map[string]bool   // what was logged already
}

// grant lets one computer go on with its view after a break, once.
type grant struct {
	device state.Device
	secret []byte
	endsAt time.Time // of the view
	until  time.Time // of the grant
}

// Run keeps the connection while it is needed, until ctx ends.
func Run(ctx context.Context, o Options) {
	o.defaults()
	h := &hub{Options: o, resume: map[string]*grant{}, faults: map[string]bool{}}
	for ctx.Err() == nil {
		if _, wanted := h.look(); !wanted {
			if h.Sleep(ctx, h.Reread) != nil {
				return
			}
			continue
		}
		out := h.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if out.idle {
			h.Log.Info("watch_not_needed")
			continue
		}
		if !out.upAt.IsZero() {
			h.Backoff.Held(time.Since(out.upAt))
		}
		wait := h.Backoff.Next()
		if out.refused() {
			wait = max(wait, h.Floor)
		}
		h.Log.Warn("watch_reconnect", "in_ms", wait.Milliseconds(), "close_code", out.closeCode, "relay_code", out.relayCode, "reason", out.reason)
		if h.Sleep(ctx, wait) != nil {
			return
		}
	}
}

// fault logs a local problem once, until it is over.
func (h *hub) fault(event string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil && !h.faults[event] {
		h.Log.Error(event, "error", err.Error())
	}
	h.faults[event] = err != nil
}

// look reads the state files again. It returns the paired computers, and whether the connection is
// needed.
func (h *hub) look() ([]state.Device, bool) {
	now := h.Now()
	devices := h.devices()
	p, err := h.Dir.Pairing(now)
	h.fault("watch_pairing_unreadable", err)
	if p == nil {
		h.fault("watch_pairing_not_removed", h.Dir.CleanPairing(now))
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for key, g := range h.resume {
		if !slices.Contains(devices, g.device) || !now.Before(g.until) {
			delete(h.resume, key)
		}
	}
	return devices, len(devices) > 0 || p != nil
}

// devices is the list of computers now. When it cannot be read nobody may watch.
func (h *hub) devices() []state.Device {
	list, err := h.Dir.Devices()
	h.fault("watch_devices_unreadable", err)
	return list
}

// paired finds a computer that is on the list now.
func (h *hub) paired(publicKey, userID string) (state.Device, bool) {
	for _, d := range h.devices() {
		if d.PublicKey == publicKey && d.UserID == userID {
			return d, true
		}
	}
	return state.Device{}, false
}

// newGrant makes the next resume secret of a computer. An earlier one is dead.
func (h *hub) newGrant(d state.Device, endsAt time.Time) *grant {
	g := &grant{device: d, secret: make([]byte, watchwire.KeySize), endsAt: endsAt, until: endsAt}
	rand.Read(g.secret) // never fails (crypto/rand)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.resume[d.PublicKey] = g
	return g
}

// take uses a resume secret up and returns when its view ends.
func (h *hub) take(d state.Device, secret string) (time.Time, bool) {
	b, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != secret {
		return time.Time{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.resume[d.PublicKey]
	if g == nil || g.device != d || !h.Now().Before(g.until) || subtle.ConstantTimeCompare(b, g.secret) != 1 {
		return time.Time{}, false
	}
	delete(h.resume, d.PublicKey)
	return g.endsAt, true
}

// broke starts the time to resume in. over ends the grant with its view.
func (h *hub) broke(g *grant, over bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if over && h.resume[g.device.PublicKey] == g {
		delete(h.resume, g.device.PublicKey)
	}
	if until := h.Now().Add(resumeTime); until.Before(g.until) {
		g.until = until
	}
}

// outcome is how one connection ended.
type outcome struct {
	upAt      time.Time // welcome received
	idle      bool      // closed because nobody is paired and no code is valid
	closeCode int       // -1 when the connection ended without a close frame
	relayCode string    // the code of the relay's `error` frame, if any
	reason    string    // a local reason
}

func (o outcome) refused() bool {
	switch o.closeCode {
	case closeReplaced, closeNotEnabled, closeStopped, closeRefused:
		return true
	}
	return false
}

// control is a JSON text frame from the relay.
type control struct {
	Type  string `json:"type"`
	Nonce string `json:"nonce"`
	Code  string `json:"code"`
}

type connectorFrame struct {
	Type      string `json:"type"`
	AgentID   string `json:"agent_id"`
	Signature string `json:"signature"`
	Version   string `json:"connector_version"`
}

// item is one frame on its way to the relay.
type item struct {
	kind  byte
	id    uint32
	data  []byte
	ch    *channel // seal the data for this channel
	live  bool     // of a view: not to be sent after the view is over
	opens bool     // the view's `open`: the screen may follow it
}

type conn struct {
	h        *hub
	ws       *websocket.Conn
	agent    state.Agent
	ctx      context.Context
	cancel   context.CancelFunc
	lastSeen atomic.Int64
	out      chan item
	pairing  atomic.Int32 // channels that used a code up and wait for the passkey
	wg       sync.WaitGroup

	// Only the writer uses these two.
	rate bucket // the screen bytes of all channels
	last uint32 // the channel that got the last screen frame: the next one in turn goes first

	wake chan struct{} // the screen has work: a change, a screen_on or an acknowledgement

	mu       sync.Mutex
	channels map[uint32]*channel
}

func (c *conn) touch() { c.lastSeen.Store(time.Now().UnixNano()) }

// session runs one connection.
func (h *hub) session(ctx context.Context) (out outcome) {
	out.closeCode = -1
	agent, err := h.Dir.Agent()
	var key ed25519.PrivateKey
	if err == nil {
		key, err = h.Dir.Key()
	}
	h.fault("watch_not_enrolled", err)
	if err != nil {
		out.reason = "not enrolled"
		return out
	}

	hctx, hcancel := context.WithTimeout(ctx, h.HandshakeTimeout)
	defer hcancel()
	ws, _, err := websocket.Dial(hctx, h.URL, &websocket.DialOptions{
		HTTPHeader: http.Header{"User-Agent": {"stav-agent-connector/" + h.Version}},
		// A redirect could leave TLS, or the relay: never follow one.
		HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	})
	if err != nil {
		// The dial error names the address and the reason. Nothing secret has been sent yet.
		out.reason = "could not connect: " + frames.Printable(err.Error(), 300)
		return out
	}
	defer ws.CloseNow()
	ws.SetReadLimit(watchwire.HeadSize + watchwire.MaxFrame)
	if !out.handshake(hctx, ws, agent.AgentID, key, h.Version) {
		return out
	}
	hcancel()
	out.upAt = time.Now()
	h.Log.Info("watch_connected")

	c := &conn{h: h, ws: ws, agent: agent, out: make(chan item, maxChannels), channels: map[uint32]*channel{},
		wake: make(chan struct{}, 1)}
	c.ctx, c.cancel = context.WithCancel(ctx)
	c.touch()
	defer c.wg.Wait() // the channels' breaks are noted before the next connection
	defer c.cancel()
	c.serve(&out)
	return out
}

// handshake answers the relay's challenge. On false the reason is in out.
func (out *outcome) handshake(ctx context.Context, ws *websocket.Conn, agentID string, key ed25519.PrivateKey, version string) bool {
	// read gives the next control frame when it has the wanted type.
	read := func(want string) (control, bool) {
		typ, raw, err := ws.Read(ctx)
		if err != nil {
			out.ended(err)
			return control{}, false
		}
		var f control
		if typ != websocket.MessageText || len(raw) > maxControl || json.Unmarshal(raw, &f) != nil {
			f.Type = ""
		}
		if f.Type == "error" {
			out.relayCode = relayCode(f.Code)
			_, _, err := ws.Read(ctx) // the close that follows
			out.ended(err)
			return f, false
		}
		if f.Type != want {
			out.reason = "a bad frame from the relay"
			ws.Close(websocket.StatusPolicyViolation, "protocol")
			return f, false
		}
		return f, true
	}
	f, ok := read("challenge")
	if !ok {
		return false
	}
	nonce, ok := trust.DecodeBase64(f.Nonce)
	if !ok || len(nonce) != 32 {
		out.reason = "a bad challenge from the relay"
		ws.Close(websocket.StatusPolicyViolation, "protocol")
		return false
	}
	b, err := json.Marshal(connectorFrame{"connector", agentID,
		base64.StdEncoding.EncodeToString(ed25519.Sign(key, trust.SignedMessage(authContext, nonce))), version})
	if err == nil {
		err = ws.Write(ctx, websocket.MessageText, b)
	}
	if err != nil {
		out.ended(err)
		return false
	}
	_, ok = read("welcome")
	return ok
}

// ended notes how a read or a write failed.
func (out *outcome) ended(err error) {
	if code := websocket.CloseStatus(err); code != -1 {
		out.closeCode = int(code)
	} else if out.reason == "" {
		out.reason = "the connection ended"
	}
}

// relayCode keeps a code from the relay fit for a log line.
func relayCode(s string) string {
	if !codeOK(s) {
		return "unknown"
	}
	return s
}

func codeOK(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := range len(s) {
		if s[i] != '_' && (s[i] < 'a' || s[i] > 'z') {
			return false
		}
	}
	return true
}

// serve runs the connection after the welcome.
func (c *conn) serve(out *outcome) {
	h := c.h
	readDone := make(chan error, 1)
	code := make(chan string, 1)
	c.wg.Go(func() { readDone <- c.read(code) })
	c.wg.Go(c.write)
	c.wg.Go(c.ping)
	if h.Screen != nil {
		c.wg.Go(c.watchScreen)
	}

	look := time.NewTicker(h.Reread)
	defer look.Stop()
	unneeded := 0
	for {
		select {
		case err := <-readDone:
			select {
			case out.relayCode = <-code:
			default:
			}
			out.ended(err)
			return
		case <-look.C:
			devices, wanted := h.look()
			c.removeGone(devices)
			if wanted || c.pairing.Load() > 0 {
				unneeded = 0
				continue
			}
			// One more round, so a computer that was removed still hears why.
			if unneeded++; unneeded > 1 {
				out.idle = true
				c.ws.Close(websocket.StatusNormalClosure, "")
				return
			}
		}
	}
}

// read takes the relay's frames. It never waits for a channel.
func (c *conn) read(code chan<- string) error {
	for {
		typ, raw, err := c.ws.Read(c.ctx)
		if err != nil {
			return err
		}
		c.touch()
		if typ == websocket.MessageText {
			var f control
			if len(raw) <= maxControl && json.Unmarshal(raw, &f) == nil && f.Type == "error" {
				select {
				case code <- relayCode(f.Code):
				default:
				}
			}
			continue
		}
		kind, id, payload, ok := watchwire.Unpack(raw)
		if !ok {
			continue
		}
		if kind == watchwire.HeadOpen {
			c.open(id, payload)
			continue
		}
		c.mu.Lock()
		ch := c.channels[id]
		c.mu.Unlock()
		switch {
		case ch == nil:
		case kind == watchwire.HeadData:
			ch.push(payload)
		case kind == watchwire.HeadClose:
			ch.cut.Store(true)
			ch.cancel()
		}
	}
}

// open starts a channel.
func (c *conn) open(id uint32, payload []byte) {
	f, ok := parseOpen(payload)
	refusal := "protocol"
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, has := c.channels[id]; has {
		return
	}
	if ok && len(c.channels) < maxChannels {
		ch := &channel{c: c, id: id, open: f, in: make(chan []byte, 4096), stop: make(chan string, 1)}
		ch.ctx, ch.cancel = context.WithCancel(c.ctx)
		c.channels[id] = ch
		c.wg.Go(ch.run)
		return
	}
	if ok {
		refusal = "too_many"
	}
	c.h.Log.Warn("watch_channel_refused", "channel", id, "code", refusal)
	select { // the relay also ends a channel nobody answers
	case c.out <- item{kind: watchwire.HeadClose, id: id, data: []byte(refusal)}:
	default:
	}
}

// removeGone ends the views of computers that are not on the list any more.
func (c *conn) removeGone(devices []state.Device) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ch := range c.channels {
		if ch.device != nil && !slices.Contains(devices, *ch.device) {
			ch.cut.Store(true)
			ch.end("removed")
		}
	}
}

// write is the one writer, and the one place that encrypts. It serves c.out first: control, the
// handshake, steps and questions. Only when nothing waits there does it take a screen frame, which it
// builds and seals at that moment. It never sleeps for a screen limit: it waits on a timer, a wake or
// c.out.
func (c *conn) write() {
	for {
		select { // c.out first, without waiting
		case <-c.ctx.Done():
			return
		case it := <-c.out:
			if !c.writeItem(it) {
				return
			}
			continue
		default:
		}
		id, sealed, wait := c.nextScreen(time.Now())
		if sealed != nil {
			if !c.emit(watchwire.HeadData, id, sealed) {
				return
			}
			continue
		}
		var timer *time.Timer
		var due <-chan time.Time
		if wait > 0 {
			timer = time.NewTimer(wait)
			due = timer.C
		}
		ok := true
		select {
		case <-c.ctx.Done():
			ok = false
		case it := <-c.out:
			ok = c.writeItem(it)
		case <-c.wake:
		case <-due:
		}
		if timer != nil {
			timer.Stop()
		}
		if !ok {
			return
		}
	}
}

// writeItem seals and writes one item. A live frame for a view that is over is left out here, before
// it is encrypted: a message that was encrypted and not sent would break the channel. It is false when
// the connection is over.
func (c *conn) writeItem(it item) bool {
	data := it.data
	if it.ch != nil {
		if it.live && it.ch.cut.Load() {
			return true
		}
		var err error
		if data, err = it.ch.session.Seal(data); err != nil {
			c.h.Log.Error("watch_frame_not_sent", "channel", it.id, "error", err.Error())
			it.ch.end("internal")
			return true
		}
		if it.opens {
			it.ch.sv.opened()
		}
	}
	return c.emit(it.kind, it.id, data)
}

// emit writes one frame. It is false when the connection is over.
func (c *conn) emit(kind byte, id uint32, data []byte) bool {
	ctx, cancel := context.WithTimeout(c.ctx, writeWait)
	err := c.ws.Write(ctx, websocket.MessageBinary, watchwire.Pack(kind, id, data))
	cancel()
	if err != nil {
		select { // the reader may still find the relay's close code
		case <-c.ctx.Done():
		case <-time.After(time.Second):
			c.ws.CloseNow()
		}
		return false
	}
	return true
}

// nextScreen seals the next screen frame, of the next channel in turn that may have one. With none,
// wait is how long until one may, or 0 when only a wake can help.
func (c *conn) nextScreen(now time.Time) (id uint32, sealed []byte, wait time.Duration) {
	var latest *screen.Snapshot
	if c.h.Screen != nil {
		latest = c.h.Screen.Latest()
	}
	lim := c.h.screenLimits
	connWait := c.rate.wait(now, lim.connRate)
	for _, ch := range c.inTurn() {
		sv := &ch.sv
		sv.mu.Lock()
		ok, w := sv.ready(now, latest, lim)
		if ch.cut.Load() {
			ok, w = false, 0
		}
		if ok && connWait > 0 {
			ok, w = false, connWait
		}
		if !ok {
			sv.mu.Unlock()
			if w > 0 && (wait == 0 || w < wait) {
				wait = w
			}
			continue
		}
		// Taken and sealed under the lock: a screen_off cannot come between, and a frame that is
		// sealed is always written.
		plain := sv.take(now, latest, lim)
		sealed, err := ch.session.Seal(plain)
		if err != nil {
			sv.dead = true
			sv.mu.Unlock()
			c.h.Log.Error("watch_frame_not_sent", "channel", ch.id, "error", err.Error())
			ch.end("internal")
			continue
		}
		sv.mu.Unlock()
		c.rate.take(len(plain), now, lim.connRate)
		c.last = ch.id
		return ch.id, sealed, 0
	}
	return 0, nil, wait
}

// inTurn lists the channels, the one after the last that got a screen frame first.
func (c *conn) inTurn() []*channel {
	c.mu.Lock()
	list := make([]*channel, 0, len(c.channels))
	for _, ch := range c.channels {
		list = append(list, ch)
	}
	c.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].id < list[j].id })
	i := sort.Search(len(list), func(i int) bool { return list[i].id > c.last })
	return slices.Concat(list[i:], list[:i])
}

// wakeScreen tells the writer the screen may have work. It never waits.
func (c *conn) wakeScreen() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// watchScreen wakes the writer at each change of the screen. It takes the next change before it
// wakes the writer, so no change is missed.
func (c *conn) watchScreen() {
	for {
		changed := c.h.Screen.Changed()
		c.wakeScreen()
		select {
		case <-c.ctx.Done():
			return
		case <-changed:
		}
	}
}

// ping closes a connection on which nothing comes back.
func (c *conn) ping() {
	t := time.NewTicker(c.h.PingEvery)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(c.ctx, c.h.PingEvery)
			if c.ws.Ping(ctx) == nil {
				c.touch()
			}
			cancel()
			if time.Since(time.Unix(0, c.lastSeen.Load())) > c.h.IdleTimeout {
				c.h.Log.Warn("watch_idle_timeout")
				c.ws.CloseNow()
				return
			}
		}
	}
}

var errFrame = errors.New("not a frame")
