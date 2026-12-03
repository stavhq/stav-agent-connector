package bits

import (
	"errors"
	"math/big"

	"github.com/stavhq/stav-agent-connector/internal/definition"
)

// Allowance is the outcome allowance of one task (PROTOCOL.md § Outcome allowance):
// Bits = ceil(log2(NEnd × NCounters × NTime × NQueue × NWaits)).
type Allowance struct {
	Bits      int
	NEnd      *big.Int
	NCounters *big.Int
	NTime     *big.Int
	NQueue    *big.Int
	NWaits    *big.Int
}

// ErrNegativeMinutes is returned for a max_minutes below 0.
var ErrNegativeMinutes = errors.New("max_minutes must be 0 or more")

// OutcomeAllowance computes the outcome allowance for an agent whose budget_max.minutes is
// maxMinutes.
func OutcomeAllowance(def *definition.Definition, maxMinutes int64) (Allowance, error) {
	if maxMinutes < 0 {
		return Allowance{}, ErrNegativeMinutes
	}
	a := Allowance{}

	// N_end = 1 + (A + 1 + B + (C - 2)) + E
	A := int64(len(def.AllowedAccessCodes()))
	B := int64(len(def.BudgetParts))
	C := int64(len(def.CannotReasons))
	E := int64(len(def.ErrorCodes))
	a.NEnd = big.NewInt(1 + A + 1 + B + (C - 2) + E)

	// N_counters: the number of values of each banded counter of the final view.
	a.NCounters = big.NewInt(1)
	for _, v := range [][]int64{def.Views.ModelCalls, def.Views.ToolCalls, def.Views.SubAgents, def.Views.TokensK} {
		a.NCounters.Mul(a.NCounters, big.NewInt(int64(len(v))))
	}
	a.NCounters.Mul(a.NCounters, big.NewInt(def.Views.Cost.Values))

	// N_time: release edges strictly below the longest deadline, plus the deadline itself.
	a.NTime = ReleaseEdgeCount(def, LongestDeadline(def, maxMinutes))

	// N_queue = T + 1: no queue, or waiting_for_agent ends at one of T release edges. T = N_time.
	T := a.NTime
	a.NQueue = new(big.Int).Add(T, big.NewInt(1))

	// N_waits = 1 + W + W^2, W = R × T × (T + 1) / 2.
	W := new(big.Int).Add(T, big.NewInt(1))
	W.Mul(W, T)
	W.Rsh(W, 1)
	W.Mul(W, big.NewInt(int64(len(def.WaitingReasons))))
	a.NWaits = new(big.Int).Mul(W, W)
	a.NWaits.Add(a.NWaits, W)
	a.NWaits.Add(a.NWaits, big.NewInt(1))

	n := new(big.Int).Mul(a.NEnd, a.NCounters)
	n.Mul(n, a.NTime)
	n.Mul(n, a.NQueue)
	n.Mul(n, a.NWaits)
	a.Bits = CeilLog2(n)
	return a, nil
}

// LongestDeadline is max_minutes × 60 + result_grace_seconds + the waits' max_total_seconds,
// in seconds.
func LongestDeadline(def *definition.Definition, maxMinutes int64) *big.Int {
	d := big.NewInt(maxMinutes)
	d.Mul(d, big.NewInt(60))
	d.Add(d, big.NewInt(def.ReleaseEdges.ResultGraceSeconds))
	d.Add(d, big.NewInt(def.Waits.MaxTotalSeconds))
	return d
}

// ReleaseEdgeCount counts the release edges strictly below deadline (the "first" edges, then one
// every then_every seconds after the last of them), plus the deadline itself.
func ReleaseEdgeCount(def *definition.Definition, deadline *big.Int) *big.Int {
	first := def.ReleaseEdges.First
	count := big.NewInt(1) // the deadline
	for _, e := range first {
		if big.NewInt(e).Cmp(deadline) < 0 {
			count.Add(count, big.NewInt(1))
		}
	}
	last := big.NewInt(first[len(first)-1])
	if deadline.Cmp(last) > 0 {
		// Edges last + k×every for k >= 1 with last + k×every < deadline:
		// k <= (deadline - 1 - last) / every.
		k := new(big.Int).Sub(deadline, last)
		k.Sub(k, big.NewInt(1))
		k.Quo(k, big.NewInt(def.ReleaseEdges.ThenEvery))
		count.Add(count, k)
	}
	return count
}

// HelloChangeBits is the charge for a changed hello (PROTOCOL.md § Changes a coding agent can
// see): A + 2 + D + 1, with A the number of non-forbidden access codes, 2 = ceil(log2) of the
// number of unclassified bands, D the number of definition versions the broker offers, and 1 for
// whether the code index matches (code fields offered or not).
func HelloChangeBits(def *definition.Definition, offeredDefinitions int) (int, error) {
	if offeredDefinitions < 0 {
		return 0, errors.New("offered definitions must be 0 or more")
	}
	A := len(def.AllowedAccessCodes())
	bands := CeilLog2(big.NewInt(int64(len(def.UnclassifiedBands))))
	return A + bands + offeredDefinitions + CodeIndexMatchBits, nil
}

// CodeIndexMatchBits is the part of a changed hello's charge for whether the code index matches.
const CodeIndexMatchBits = 1

// OnlineFlipBits is the charge for an online/offline flip a coding agent can see.
const OnlineFlipBits = 1
