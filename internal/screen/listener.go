package screen

import (
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Options for Listen.
type Options struct {
	Path       string       // absolute; the socket's directory must exist
	HarnessUID uint32       // only this user may connect (SO_PEERCRED / LOCAL_PEERCRED)
	Log        *slog.Logger // counts and codes only
	Now        func() time.Time
}

// Listener owns the socket (WATCH.md § The launcher socket). It takes one launcher connection at
// a time, only while a run is active and only from the harness's user, and keeps that launcher's
// screen in its Source. It writes nothing on the socket.
type Listener struct {
	src  *Source
	o    Options
	ln   net.Listener
	path string // the socket, its directory resolved

	helloWait time.Duration // helloTimeout; tests shorten it

	mu      sync.Mutex
	run     string // the active run, "" when none
	runSeq  uint64 // goes up with every Run, so an old end does nothing
	cur     *launcherConn
	connSeq uint64
	pending int                        // connections that have not said hello yet
	waiting map[*launcherConn]struct{} // those connections: closed at once when Serve ends
	closed  bool

	lastRefused string // a refusal is logged once until its code changes or a launcher connects
	repeats     int    // refusals with lastRefused since it was logged
}

// launcherConn is one accepted connection.
type launcherConn struct {
	c    net.Conn
	id   uint64 // Snapshot.Conn
	done chan struct{}
	once sync.Once
}

func newLauncherConn(c net.Conn) *launcherConn {
	return &launcherConn{c: c, done: make(chan struct{})}
}

// close ends the connection; a read or a wait on it returns.
func (lc *launcherConn) close() {
	lc.once.Do(func() {
		close(lc.done)
		lc.c.Close()
	})
}

// Source is the screen this listener keeps.
func (l *Listener) Source() *Source { return l.src }

func (o *Options) defaults() {
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}
