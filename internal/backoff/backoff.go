// Package backoff spaces reconnects: full jitter between 1 s and a ceiling that doubles from 1 s
// up to 60 s (PROTOCOL.md § Frames: "reconnects with jitter (1 to 60 s)").
package backoff

import (
	"math/rand/v2"
	"time"
)

// Bounds of every wait.
const (
	Min = time.Second
	Max = 60 * time.Second
)

// HeldFor is how long a connection must have lived for the next wait to start again from Min.
const HeldFor = time.Minute

// Backoff draws waits. The zero value is ready to use. Not safe for concurrent use.
type Backoff struct {
	ceiling time.Duration
	// Rand returns a number in [0, n). Nil uses math/rand/v2.
	Rand func(n int64) int64
}

// Next returns the next wait, uniform in [Min, ceiling], and doubles the ceiling up to Max.
func (b *Backoff) Next() time.Duration {
	if b.ceiling < Min {
		b.ceiling = Min
	}
	c := b.ceiling
	b.ceiling = min(b.ceiling*2, Max)
	span := int64(c - Min)
	if span <= 0 {
		return Min
	}
	r := b.Rand
	if r == nil {
		r = rand.Int64N
	}
	return Min + time.Duration(r(span+1))
}

// AtLeast returns the next wait, raised to floor (for a relay that asks for no more than one
// try a minute).
func (b *Backoff) AtLeast(floor time.Duration) time.Duration {
	return max(b.Next(), floor)
}

// Held resets the ceiling after a connection that lived at least HeldFor.
func (b *Backoff) Held(lived time.Duration) {
	if lived >= HeldFor {
		b.ceiling = Min
	}
}
