// Package meter is the model proxy (HARNESS.md § Model calls). The harness calls a model through
// it with a key that works for one run; the proxy puts the agent's Stav key on the call, refuses
// what the model provider would run itself, and counts calls, tokens and cost against the task's
// budget.
//
// Log lines hold codes and numbers only: never a key, a prompt, an answer or a tool's name.
package meter

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/frames"
)

// MaxParallel is how many model calls may be under way at once. A fifth waits. It bounds how far a
// task can go over its budget.
const MaxParallel = 4

// maxAsks is how many calls that ask a person may be held at once.
const maxAsks = 8

// closeWait is how long the end of a run waits for calls under way, so their cost is counted.
const closeWait = 5 * time.Second

// Budget parts (definitions/v1.json budget_parts) the proxy can spend.
const (
	PartTokens = "tokens"
	PartCost   = "cost"
)

// Proxy is the HTTP handler. It serves one run at a time.
type Proxy struct {
	gateway  string
	version  string
	stavKey  func() (string, error)
	signKey  func() (ed25519.PrivateKey, error)
	client   *http.Client
	log      *slog.Logger
	slots    chan struct{}
	waitCall time.Duration
	asks     chan struct{}
	holdAsk  time.Duration

	feed     *feed.Feed
	tapFault sync.Once

	mu  sync.Mutex
	run *run
}

// SetFeed makes the proxy tell f what the harness and the model say to each other. Call it before
// the first run.
func (p *Proxy) SetFeed(f *feed.Feed) { p.feed = f }

// New makes a proxy for a checked gateway origin. stavKey reads the agent's Stav key, signKey the
// connector's own key, which signs every call.
func New(gateway, version string, stavKey func() (string, error), signKey func() (ed25519.PrivateKey, error), log *slog.Logger) *Proxy {
	return &Proxy{gateway: gateway, version: version, stavKey: stavKey, signKey: signKey, client: newClient(), log: log,
		slots: make(chan struct{}, MaxParallel), waitCall: closeWait,
		asks: make(chan struct{}, maxAsks), holdAsk: ask.Hold}
}

// Task holds what a task has spent, over its run and its repair run.
type Task struct {
	id        string
	maxTokens int64
	maxCost   *big.Rat
	salt      string // see salt.go; never logged, never given to the harness
	said      *said

	mu       sync.Mutex
	calls    int64
	in, out  int64
	cost     *big.Rat
	currency string
	part     string // the budget part that is spent, "" while none is
	unknown  bool
	over     chan struct{}
}

// NewTask starts a task's counters. The limits are the task's budget.
func NewTask(id string, tokens, costMicro int64) *Task {
	return &Task{id: id, maxTokens: tokens, maxCost: big.NewRat(costMicro, 1_000_000), salt: newSalt(), said: newSaid(),
		cost: new(big.Rat), over: make(chan struct{})}
}

// Over is closed when the budget is spent and the run must be stopped.
func (t *Task) Over() <-chan struct{} { return t.over }

// Part is the budget part that is spent, or "".
func (t *Task) Part() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.part
}

// Unknown reports whether a call was cut off with the end of its run, so its cost is not known.
// No further run may start: the cost limit could not be kept.
func (t *Task) Unknown() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.unknown
}

func (t *Task) stopLocked(part string) {
	if t.part == "" {
		t.part = part
		close(t.over)
	}
}

// spent reports whether another call may not start.
func (t *Task) spent() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.in+t.out >= t.maxTokens {
		t.stopLocked(PartTokens)
	} else if t.cost.Cmp(t.maxCost) >= 0 {
		t.stopLocked(PartCost)
	}
	return t.part != ""
}

// add counts one answered call. A call whose cost, currency or tokens cannot be read stops the
// task: the budget could not be kept.
func (t *Task) add(u usage) (counted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls++
	t.in += u.in
	t.out += u.out
	if !u.tokens || u.cost == nil || !slices.Contains(frames.Currencies, u.currency) || t.currency != "" && t.currency != u.currency {
		t.stopLocked(PartCost)
		return false
	}
	t.currency = u.currency
	t.cost.Add(t.cost, u.cost)
	if t.in+t.out > t.maxTokens {
		t.stopLocked(PartTokens)
	} else if t.cost.Cmp(t.maxCost) > 0 {
		t.stopLocked(PartCost)
	}
	return true
}

func (t *Task) lost() {
	t.mu.Lock()
	t.unknown = true
	t.mu.Unlock()
}

// Counters returns the proxy's part of the task's counters, inside what a frame may carry. The
// cost is cut down to a whole millionth, so it never goes down later.
func (t *Task) Counters() frames.Counters {
	t.mu.Lock()
	defer t.mu.Unlock()
	micro := new(big.Rat).Mul(t.cost, big.NewRat(1_000_000, 1))
	cost := int64(frames.MaxCostMicro)
	if q := new(big.Int).Quo(micro.Num(), micro.Denom()); q.IsInt64() {
		cost = min(cost, q.Int64())
	}
	return frames.Counters{ModelCalls: min(t.calls, frames.MaxCalls), InputTokens: min(t.in, frames.MaxTokens),
		OutputTokens: min(t.out, frames.MaxTokens), CostMicro: cost, Currency: t.currency}
}

// run is the time one key works.
type run struct {
	task   *Task
	key    string
	ctx    context.Context
	cancel context.CancelFunc
	calls  sync.WaitGroup

	person *ask.Task // nil: nobody can be asked
	// asking ends when the run begins to close, or with the task. Calls that ask a person wait for
	// nothing after it, so they never hold up the end of a run.
	asking  context.Context
	stopAsk context.CancelFunc
}

// Open lets one run call models and returns its key. Close ends it: the key stops working at
// once, calls under way get a moment to finish and are then cut off. ctx is the task's: calls that ask
// person end with it.
func (p *Proxy) Open(ctx context.Context, t *Task, person *ask.Task) (key string, closeRun func()) {
	b := make([]byte, 32)
	rand.Read(b) // never fails (crypto/rand)
	r := &run{task: t, key: base64.RawURLEncoding.EncodeToString(b), person: person}
	r.asking, r.stopAsk = context.WithCancel(ctx)
	r.ctx, r.cancel = context.WithCancel(context.Background())
	p.mu.Lock()
	p.run = r
	p.mu.Unlock()
	return r.key, sync.OnceFunc(func() { p.close(r) })
}

func (p *Proxy) close(r *run) {
	p.mu.Lock()
	if p.run == r {
		p.run = nil
	}
	p.mu.Unlock()
	r.stopAsk()
	cut := time.AfterFunc(p.waitCall, r.cancel)
	r.calls.Wait()
	cut.Stop()
	r.cancel()
}

// enter returns the run a call with this key belongs to, with the call counted as under way.
func (p *Proxy) enter(key string) (*run, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.run == nil {
		return nil, http.StatusServiceUnavailable
	}
	if !sameSecret(key, p.run.key) {
		return nil, http.StatusUnauthorized
	}
	p.run.calls.Add(1)
	return p.run, 0
}
