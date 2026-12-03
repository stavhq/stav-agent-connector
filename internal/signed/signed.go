// Package signed keeps the signed lists of PROTOCOL.md § Signing: it reads the bundle from Stav,
// checks it, keeps the last good one over a restart, and says whether the agent may be online.
package signed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// Path is where the gateway serves the bundle.
const Path = "/v1/public/agent-definitions"

// How often the bundle is read: with a good list, and without one.
const (
	EveryGood = time.Hour
	EveryBad  = time.Minute
)

// Answer is what the lists say now.
type Answer struct {
	// Good: the lists are valid and the definition is good under them.
	Good bool
	// Withdrawn: a good list withdrew the definition, now or before. It is never good again.
	Withdrawn bool
	// Reason is the code when not Good.
	Reason string
	// The sequence numbers of the newest lists that were accepted.
	KeyListSeq, RevocationSeq uint64
	// RecheckAt is when to ask again, when Good.
	RecheckAt time.Time
}

// kept is the state file. A withdrawal in it is never forgotten.
type kept struct {
	Bundle     string `json:"bundle"`
	KeyList    seen   `json:"keylist"`
	Revocation seen   `json:"revocation"`
}

type seen struct {
	Seq        uint64   `json:"seq"`
	SHA256     string   `json:"sha256"`
	KeyListSeq uint64   `json:"keylist_seq,omitempty"`
	Withdrawn  []string `json:"withdrawn,omitempty"`
}

func (s seen) trust() *trust.Seen {
	return &trust.Seen{Seq: s.Seq, SHA256: s.SHA256, KeyListSeq: s.KeyListSeq, Withdrawn: s.Withdrawn}
}

func fromTrust(s trust.Seen) seen {
	return seen{Seq: s.Seq, SHA256: s.SHA256, KeyListSeq: s.KeyListSeq, Withdrawn: s.Withdrawn}
}

// Keeper holds the lists.
type Keeper struct {
	dir     *state.Dir
	url     string
	agent   string // User-Agent
	roots   []ed25519.PublicKey
	version string // the definition's
	known   map[string]string
	log     *slog.Logger
	hc      *http.Client

	mu    sync.Mutex
	kept  *kept // nil: no good list ever
	dirty bool  // kept is not in the state file yet
	tried time.Time
	ask   bool
}

// Open reads what the state directory has. A file that cannot be read is an error, not an empty
// memory: it may hold a withdrawal.
func Open(dir *state.Dir, gateway, connectorVersion string, roots []ed25519.PublicKey, def *definition.Definition, log *slog.Logger) (*Keeper, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	k := &Keeper{dir: dir, url: gateway + Path, agent: "stav-agent-connector/" + connectorVersion, roots: roots,
		version: def.Version, known: map[string]string{def.Version: def.SHA256()}, log: log,
		hc: &http.Client{Transport: tr, Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	raw, err := dir.Signed()
	if err != nil || raw == nil {
		return k, err
	}
	var f kept
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Bundle == "" {
		return nil, fmt.Errorf("%s in the state directory is damaged: it holds the signed lists and what they withdrew", state.SignedFile)
	}
	k.kept = &f
	return k, nil
}

// Ask makes the next Check read the bundle: the broker refused this agent.
func (k *Keeper) Ask() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.ask = true
}

// Check says what the lists allow at now. It reads the bundle first when it is time to.
func (k *Keeper) Check(ctx context.Context, now time.Time) Answer {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.dirty {
		k.save()
	}
	a, until := k.answer(now)
	if a.Withdrawn {
		return a
	}
	every := EveryBad
	if a.Good {
		every = EveryGood
	}
	if k.ask || now.Sub(k.tried) >= every {
		k.ask, k.tried = false, now
		if err := k.read(ctx, now); err != nil {
			k.log.Warn("signed_list_not_taken", "reason", err.Error(), "url", k.url)
		}
		a, until = k.answer(now)
	}
	if a.Good {
		a.RecheckAt = k.tried.Add(EveryGood)
		if until.Before(a.RecheckAt) {
			a.RecheckAt = until
		}
	}
	return a
}

// answer checks the kept bundle again: time passes, and this build may be another than the last.
func (k *Keeper) answer(now time.Time) (a Answer, until time.Time) {
	if k.kept == nil {
		a.Reason = "no_list"
		return a, until
	}
	a.KeyListSeq, a.RevocationSeq = k.kept.KeyList.Seq, k.kept.Revocation.Seq
	if slices.Contains(k.kept.Revocation.Withdrawn, k.version) {
		a.Withdrawn, a.Reason = true, trust.ErrWithdrawn.Error()
		return a, until
	}
	b, err := trust.VerifyBundle([]byte(k.kept.Bundle), k.roots, now, k.kept.KeyList.trust(), k.kept.Revocation.trust(), k.known)
	if err == nil {
		err = b.Definitions[k.version]
	}
	if err != nil {
		a.Reason = err.Error()
		return a, until
	}
	a.Good = true
	return a, b.Revocation.ExpiresAt
}

// read gets the bundle and keeps it when both lists are good. Anything else changes nothing.
func (k *Keeper) read(ctx context.Context, now time.Time) error {
	raw, err := k.fetch(ctx)
	if err != nil {
		return err
	}
	if k.kept != nil && string(raw) == k.kept.Bundle {
		return nil
	}
	var lastKeys, lastRev *trust.Seen
	if k.kept != nil {
		lastKeys, lastRev = k.kept.KeyList.trust(), k.kept.Revocation.trust()
	}
	b, err := trust.VerifyBundle(raw, k.roots, now, lastKeys, lastRev, k.known)
	if err != nil {
		return err
	}
	f := &kept{Bundle: string(raw), KeyList: fromTrust(b.KeyList.Seen()), Revocation: fromTrust(b.Revocation.Seen())}
	k.kept = f // also when it cannot be written: a withdrawal holds from now
	k.save()
	k.log.Info("signed_list", "keylist_seq", b.KeyList.Seq, "revocation_seq", b.Revocation.Seq,
		"expires_at", b.Revocation.ExpiresAt.Format(trust.TimeLayout), "withdrawn", b.Revocation.Withdrawn)
	return nil
}

// save writes the state file. After a failure each Check tries again, or a restart would forget a
// withdrawal.
func (k *Keeper) save() {
	out, err := json.Marshal(k.kept)
	if err == nil {
		err = k.dir.WriteSigned(out)
	}
	k.dirty = err != nil
	if err != nil {
		k.log.Error("signed_list_not_written", "error", err.Error())
	}
}

func (k *Keeper) fetch(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", k.agent)
	resp, err := k.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http_%d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, trust.MaxBundleBytes+1))
	if err != nil {
		return nil, errors.New("the answer broke off")
	}
	return raw, nil // VerifyBundle refuses one that is too large
}
