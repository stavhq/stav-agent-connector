package watch

import (
	"math"
	"sync"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/screen"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// The screen (WATCH.md § The screen): a viewer that sent `screen_on` gets the harness's terminal
// screen, as a snapshot and then updates. Nothing of it is queued: each view keeps only what it
// sent last and the batch it is sending, and the writer builds and seals the next frame when it
// takes it, only when no other frame waits.

// screenLimits are the limits of the screen. Tests make some of them smaller.
type screenLimits struct {
	window     int64         // screen bytes a viewer has not acknowledged yet, never more: 256 KiB
	viewerRate int64         // screen bytes per second for one viewer: 32 KiB
	connRate   int64         // screen bytes per second for all viewers of the connection: 256 KiB
	snapEvery  time.Duration // between the starts of two snapshots for one viewer: 1 s
	frame      int           // the largest screen frame: MaxInner - 4096
}

var defaultScreenLimits = screenLimits{
	window:     256 << 10,
	viewerRate: 32 << 10,
	connRate:   256 << 10,
	snapEvery:  time.Second,
	frame:      watchwire.MaxInner - 4096,
}

// bucket is a token bucket that holds one second of its rate. One frame may take it below zero:
// a frame can be larger than a second of a viewer's rate. Then nothing more goes until it is back.
type bucket struct {
	tokens float64
	at     time.Time
}

func (b *bucket) fill(now time.Time, rate int64) {
	if b.at.IsZero() {
		b.tokens, b.at = float64(rate), now
		return
	}
	if d := now.Sub(b.at); d > 0 {
		b.tokens = min(float64(rate), b.tokens+d.Seconds()*float64(rate))
		b.at = now
	}
}

// wait is how long until something may go; 0 is now.
func (b *bucket) wait(now time.Time, rate int64) time.Duration {
	b.fill(now, rate)
	if b.tokens > -1 { // within a byte: float sums are not exact
		return 0
	}
	return time.Duration(math.Ceil(-b.tokens / float64(rate) * float64(time.Second)))
}

func (b *bucket) take(n int, now time.Time, rate int64) {
	b.fill(now, rate)
	b.tokens -= float64(n)
}

// What the next batch of a view is.
const (
	wantNothing = iota
	wantNone    // screen_none
	wantSnap    // a snapshot
	wantDiff    // the cells that changed since the last batch
)

// screenview is the screen of one view. The writer and the channel's goroutine share it under mu.
type screenview struct {
	mu    sync.Mutex
	open  bool // the view's `open` is sealed: no screen frame may go before it
	on    bool // the viewer sent screen_on, and not screen_off since
	force bool // the next batch is a snapshot (or screen_none): the viewer asked for one
	dead  bool // a frame could not be sealed: the view ends

	prev *screen.Snapshot // what the viewer has after the last whole batch; nil after screen_none
	none bool             // the last whole batch was screen_none

	batch     [][]byte         // the frames of the batch in flight that are not sent yet
	batchSnap *screen.Snapshot // what it was built from; nil for screen_none

	sent, acked int64 // inner bytes of screen frames sent on this channel, and acknowledged
	rate        bucket
	lastSnap    time.Time // when the last snapshot started
}

// opened says the view's `open` frame is sealed.
func (s *screenview) opened() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open = true
}

// turnOn starts the screen with a snapshot.
func (s *screenview) turnOn() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on, s.force = true, true
}

// turnOff stops the screen. A batch half sent is dropped: its next frames are never built.
func (s *screenview) turnOff() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.on, s.force = false, false
	s.batch, s.batchSnap = nil, nil
	s.prev, s.none = nil, false
}

// ack takes a screen_read. It is false when n is more than was sent; more says the window moved.
func (s *screenview) ack(n int64) (ok, more bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > s.sent {
		return false, false
	}
	if n > s.acked {
		s.acked = n
		return true, true
	}
	return true, false
}

// want says what the next batch would be.
func (s *screenview) want(latest *screen.Snapshot) int {
	switch {
	case latest == nil:
		if s.force || !s.none {
			return wantNone
		}
		return wantNothing
	case s.force || s.prev == nil || s.prev.Conn != latest.Conn || s.prev.Cols != latest.Cols || s.prev.Rows != latest.Rows:
		return wantSnap
	case latest != s.prev: // a Snapshot is never changed: another pointer is another screen
		return wantDiff
	}
	return wantNothing
}

// ready says whether a frame may go now. When it may not, wait is how long until it may, or 0 when
// only a change or an acknowledgement can help. The caller holds mu.
func (s *screenview) ready(now time.Time, latest *screen.Snapshot, lim screenLimits) (ok bool, wait time.Duration) {
	if !s.open || !s.on || s.dead {
		return false, 0
	}
	// need is the most the next frame can be: the window must have room for all of it.
	need := int64(lim.frame)
	if len(s.batch) > 0 {
		need = int64(len(s.batch[0]))
	} else {
		switch s.want(latest) {
		case wantNothing:
			return false, 0
		case wantNone:
			need = int64(len(screen.None))
		case wantSnap:
			if !s.lastSnap.IsZero() {
				if d := s.lastSnap.Add(lim.snapEvery).Sub(now); d > 0 {
					return false, d
				}
			}
		}
	}
	if s.sent-s.acked+need > lim.window {
		return false, 0
	}
	if d := s.rate.wait(now, lim.viewerRate); d > 0 {
		return false, d
	}
	return true, 0
}

// take gives the next frame, as inner bytes not yet sealed, after ready said yes. A new batch is
// built from the latest screen and then kept frozen until its last frame is taken. The caller holds
// mu.
func (s *screenview) take(now time.Time, latest *screen.Snapshot, lim screenLimits) []byte {
	if len(s.batch) == 0 {
		s.start(now, latest, lim)
	}
	f := s.batch[0]
	s.batch[0] = nil
	s.batch = s.batch[1:]
	if len(s.batch) == 0 {
		s.batch = nil
		s.prev, s.none = s.batchSnap, s.batchSnap == nil
		s.batchSnap = nil
	}
	s.sent += int64(len(f))
	s.rate.take(len(f), now, lim.viewerRate)
	return f
}

func (s *screenview) start(now time.Time, latest *screen.Snapshot, lim screenLimits) {
	switch s.want(latest) {
	case wantNone:
		s.batch, s.batchSnap = [][]byte{screen.None}, nil
	case wantSnap:
		s.batch = screen.Frames(screen.Diff(nil, latest), true, latest.Cols, latest.Rows, latest.Cur, lim.frame)
		s.batchSnap, s.lastSnap = latest, now
	case wantDiff:
		s.batch = screen.Frames(screen.Diff(s.prev, latest), false, latest.Cols, latest.Rows, latest.Cur, lim.frame)
		s.batchSnap = latest
	}
	s.force = false
}
