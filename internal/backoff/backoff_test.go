package backoff

import (
	"testing"
	"time"
)

func TestBounds(t *testing.T) {
	var b Backoff
	for i := range 10000 {
		ceiling := Max
		if i < 6 {
			ceiling = min(Min<<i, Max)
		}
		if d := b.Next(); d < Min || d > ceiling {
			t.Fatalf("wait %d is %v, want %v to %v", i, d, Min, ceiling)
		}
	}
}

func TestFullJitterReachesBothEnds(t *testing.T) {
	low := Backoff{ceiling: Max, Rand: func(int64) int64 { return 0 }}
	high := Backoff{ceiling: Max, Rand: func(n int64) int64 { return n - 1 }}
	if l, h := low.Next(), high.Next(); l != Min || h != Max {
		t.Fatalf("got %v and %v", l, h)
	}
}

func TestHeldAndFloor(t *testing.T) {
	b := Backoff{ceiling: Max, Rand: func(n int64) int64 { return n - 1 }}
	b.Held(HeldFor - time.Second)
	if d := b.Next(); d != Max {
		t.Fatalf("a short connection must not reset: %v", d)
	}
	b.Held(HeldFor)
	if d := b.Next(); d != Min {
		t.Fatalf("a held connection must reset: %v", d)
	}
	if d := b.AtLeast(time.Minute); d != time.Minute {
		t.Fatalf("floor: %v", d)
	}
}
