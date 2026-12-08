//go:build unix

package launcher

import (
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/backoff"
	"github.com/stavhq/stav-agent-connector/internal/peercred"
)

// The socket's limits. Every frame counts, the hello and each part of a snapshot too. They hold in
// every 1-second window, measured as the frames are handed to the socket (see meter).
const (
	maxFramesPerSecond  = 20
	maxBytesPerSecond   = 512 << 10
	window              = time.Second
	tick                = 100 * time.Millisecond // at most 10 updates a second
	snapEvery           = 2 * time.Second
	defaultWriteTimeout = 10 * time.Second
	dialTimeout         = 2 * time.Second
)

// sender is the socket's one writer. It dials the socket, checks who listens there (peer.go),
// writes the hello, then writes whatever batch is in its one slot, frame by frame, as fast as the
// limits allow. It never reads from the socket and never blocks the screen: while a batch is being
// written, offer refuses the next one, and the screen sends the changes again, merged, with the one
// after. So a batch of any size, a whole snapshot of the largest screen too, is always written in
// the end; it only takes longer than a second. A batch that was taken but not written means the far
// side lost track, so the next batch must be a snapshot.
type sender struct {
	path, runID  string
	log          *slog.Logger
	frameHook    func([]byte)
	writeTimeout time.Duration
	sendBuffer   int // tests only: the socket's send buffer, 0 for the system's

	mu        sync.Mutex
	conn      net.Conn // while connected
	slot      [][]byte
	needSnap  bool
	wake      chan struct{}
	done      chan struct{}
	finished  chan struct{}
	closeOnce sync.Once

	meter meter // the writer's own

	sent, refused, lost, connects atomic.Int64
}

func newSender(path, runID string, log *slog.Logger, frameHook func([]byte)) *sender {
	return &sender{path: path, runID: runID, log: log, frameHook: frameHook, writeTimeout: defaultWriteTimeout,
		wake: make(chan struct{}, 1), done: make(chan struct{}), finished: make(chan struct{})}
}

// start begins dialling.
func (s *sender) start() *sender {
	go func() {
		defer close(s.finished)
		defer func() {
			if recover() != nil { // a bug here must not end run-harness before it stops the harness
				s.log.Error("screen_socket_writer_stopped", "code", "panic")
			}
		}()
		s.loop()
	}()
	return s
}

// connected reports whether a connection is up.
func (s *sender) connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn != nil
}

// ready reports whether a batch would be taken now, so the screen builds none it cannot send.
func (s *sender) ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn != nil && s.slot == nil
}

// wantsSnap reports whether the next batch must be a snapshot.
func (s *sender) wantsSnap() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.needSnap
}

// offer hands over a batch without waiting. It is refused when there is no connection, when the
// last batch is still being written, or when a snapshot is due and this is not one.
func (s *sender) offer(b [][]byte, snap bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil || s.slot != nil || s.needSnap && !snap {
		s.refused.Add(1)
		return false
	}
	s.slot = b
	if snap {
		s.needSnap = false
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return true
}

func (s *sender) loop() {
	var bo backoff.Backoff
	quiet := "" // a refusal is logged once until it changes or a connection is made
	note := func(code string) {
		if code != quiet {
			s.log.Info("screen_socket_unreachable", "code", code)
			quiet = code
		}
	}
	for {
		path, owner, code := checkPath(s.path)
		var conn net.Conn
		if code == "" {
			var err error
			if conn, err = net.DialTimeout("unix", path, dialTimeout); err != nil {
				code = "dial"
			} else if uid, err := peercred.UID(conn); err != nil {
				code = "peer_unknown"
			} else if !peerAllowed(uid, owner) {
				code = "peer_refused"
			}
			if code != "" && conn != nil {
				conn.Close()
			}
		}
		if code != "" {
			note(code)
			if !s.sleep(bo.Next()) {
				return
			}
			continue
		}
		quiet = ""
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseRead() // this side never reads
			if s.sendBuffer > 0 {
				_ = uc.SetWriteBuffer(s.sendBuffer)
			}
		}
		s.connects.Add(1)
		start := time.Now()
		if !s.serve(conn) {
			return
		}
		bo.Held(time.Since(start))
		if !s.sleep(bo.Next()) {
			return
		}
	}
}

// serve writes on one connection until it fails. It returns false when the sender is closed.
func (s *sender) serve(conn net.Conn) bool {
	s.mu.Lock()
	s.conn, s.needSnap = conn, true // only a snapshot is taken now, and it is written after the hello
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.slot != nil {
			s.lost.Add(1)
		}
		s.conn, s.slot = nil, nil
		s.mu.Unlock()
		conn.Close()
	}()
	if !s.write(conn, [][]byte{helloFrame(s.runID)}) {
		return s.open()
	}
	for {
		select {
		case <-s.done:
			return false
		case <-s.wake:
		}
		s.mu.Lock()
		b := s.slot
		s.mu.Unlock()
		if b == nil {
			continue
		}
		ok := s.write(conn, b)
		s.mu.Lock()
		s.slot = nil
		s.mu.Unlock()
		if !ok {
			s.lost.Add(1)
			return s.open()
		}
	}
}

// write writes whole frames, each when the limits allow it. A frame that takes more than
// s.writeTimeout closes the connection: a frame cut short is never followed by another on the same
// connection. The wait for the limits is not part of that time.
func (s *sender) write(conn net.Conn, b [][]byte) bool {
	for _, f := range b {
		if !s.pace(len(f)) {
			return false
		}
		_ = conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
		if _, err := conn.Write(f); err != nil {
			return false
		}
		s.sent.Add(1)
		if s.frameHook != nil {
			s.frameHook(f)
		}
	}
	return true
}

// pace waits until a frame of n bytes fits the limits, and counts it. False when the sender closes.
func (s *sender) pace(n int) bool {
	for {
		now := time.Now()
		wait := s.meter.take(now, n)
		if wait == 0 {
			return true
		}
		t := time.NewTimer(wait)
		select {
		case <-s.done:
			t.Stop()
			return false
		case <-t.C:
		}
	}
}

// meter keeps the frames handed to the socket in the last second. A frame is taken only when the
// frames of the second before it, with it, are at most maxFramesPerSecond and maxBytesPerSecond, so
// every 1-second window holds at most that much, as the writer sees it. (A reader that stopped and
// then reads what the socket buffered can see more in one second; it must count with that slack.)
type meter struct {
	at    []time.Time
	sizes []int
	bytes int
}

// take counts a frame of n bytes at now and returns 0, or returns how long to wait before asking
// again. n is at most maxFrame, so a frame always fits an empty window.
func (m *meter) take(now time.Time, n int) time.Duration {
	for len(m.at) > 0 && now.Sub(m.at[0]) >= window {
		m.bytes -= m.sizes[0]
		m.at, m.sizes = m.at[1:], m.sizes[1:]
	}
	if len(m.at) > 0 && (len(m.at) >= maxFramesPerSecond || m.bytes+n > maxBytesPerSecond) {
		return max(m.at[0].Add(window).Sub(now), time.Millisecond)
	}
	m.at, m.sizes = append(m.at, now), append(m.sizes, n)
	m.bytes += n
	return 0
}

func (s *sender) open() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *sender) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.done:
		return false
	case <-t.C:
		return true
	}
}

// close stops the sender and waits for it, at most wait: a write blocked on a far side that reads
// nothing ends when its connection is closed.
func (s *sender) close(wait time.Duration) {
	s.closeOnce.Do(func() {
		close(s.done)
		s.mu.Lock()
		if s.conn != nil {
			_ = s.conn.SetWriteDeadline(time.Now())
		}
		s.mu.Unlock()
	})
	select {
	case <-s.finished:
	case <-time.After(wait):
	}
}
