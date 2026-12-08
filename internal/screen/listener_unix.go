//go:build unix

package screen

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/peercred"
)

const (
	helloTimeout = 5 * time.Second
	maxPending   = 16 // connections waiting for their hello; more are closed at once
	codeBusy     = "busy"
	codeEnded    = "ended" // the run ended, the connector stops, or a newer connection replaced it
	codeEOF      = "eof"   // the launcher closed
	codeRead     = "read"  // any other read error
	codePanic    = "panic" // a bug in the parser: the connection closes, the task goes on
)

// Listen creates the socket. A stale socket at the path is removed first (anything else there is
// an error). The directory must exist, belong to the connector's user and be writable by that user
// only, as run-harness checks too. The socket is 0660 when the directory has the setgid bit (the
// systemd layout: the harness reaches it through the directory's group), else 0666 (a Docker
// volume); either way only HarnessUID gets past the peer check.
func Listen(o Options) (*Listener, error) {
	o.defaults()
	if !filepath.IsAbs(o.Path) {
		return nil, fmt.Errorf("screen socket %q: the path must be absolute", o.Path)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(o.Path))
	if err != nil {
		return nil, fmt.Errorf("screen socket directory %s: %w (create it, owned by the connector's user, mode 0711, or 2750 with the harness's group)",
			filepath.Dir(o.Path), err)
	}
	setgid, err := checkDir(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, filepath.Base(o.Path))
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("screen socket %s: something that is not a socket is there; remove it", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("screen socket %s: remove the old socket: %w", path, err)
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("screen socket %s: %w", path, err)
	}
	ln.SetUnlinkOnClose(false) // Serve removes it
	mode := os.FileMode(0o666)
	if setgid {
		mode = 0o660
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, fmt.Errorf("screen socket %s: %w", path, err)
	}
	return &Listener{src: NewSource(), o: o, ln: ln, path: path, helloWait: helloTimeout}, nil
}

// checkDir: the directory belongs to the connector's user and only that user may write it; every
// directory above it belongs to root or that user and is writable by them only, or is sticky.
// setgid reports the directory's setgid bit.
func checkDir(dir string) (setgid bool, err error) {
	euid := uint32(os.Geteuid())
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false, fmt.Errorf("screen socket directory %s: not a directory", dir)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != euid || info.Mode().Perm()&0o022 != 0 {
		return false, fmt.Errorf("screen socket directory %s must belong to user %d (the connector) and not be writable "+
			"by group or others: chown it to the connector's user and chmod it 0711, or 2750 with the harness's group", dir, euid)
	}
	for d := filepath.Dir(dir); ; d = filepath.Dir(d) {
		info, err := os.Lstat(d)
		if err != nil {
			return false, fmt.Errorf("screen socket directory %s: %w", d, err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 && st.Uid != euid || info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return false, fmt.Errorf("screen socket directory %s: the directory %s above it may be changed by another "+
				"user; put the socket in a directory whose parents belong to root", dir, d)
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	return info.Mode()&os.ModeSetgid != 0, nil
}

// Serve accepts connections until ctx ends, then closes them and removes the socket.
func (l *Listener) Serve(ctx context.Context) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		l.ln.Close()
	}()
	defer l.shutdown()
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		l.accept(c)
	}
}

// shutdown closes the connections and removes the socket, if it is still a socket.
func (l *Listener) shutdown() {
	l.mu.Lock()
	l.closed = true
	l.dropLocked()
	for lc := range l.waiting {
		lc.close()
	}
	l.mu.Unlock()
	if info, err := os.Lstat(l.path); err == nil && info.Mode()&os.ModeSocket != 0 {
		os.Remove(l.path)
	}
}

// Run marks a run as active: a launcher whose hello names this id may connect. end closes that
// launcher's connection and clears the screen. A second Run replaces the first, whose end then
// does nothing. end may be called more than once.
func (l *Listener) Run(id string) (end func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropLocked()
	l.runSeq++
	seq := l.runSeq
	l.run = id
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.runSeq != seq {
			return
		}
		l.runSeq++
		l.run = ""
		l.dropLocked()
	}
}

// dropLocked closes the current connection and clears the screen.
func (l *Listener) dropLocked() {
	if l.cur != nil {
		l.cur.close()
		l.cur = nil
	}
	l.src.Clear()
}

// accept checks who connected before anything is read, then reads in a goroutine.
func (l *Listener) accept(c net.Conn) {
	uid, err := peercred.UID(c)
	switch {
	case err != nil:
		l.refuse(c, codePeerUnknown)
		return
	case uid != l.o.HarnessUID:
		l.refuse(c, codeWrongUser)
		return
	}
	if uc, ok := c.(*net.UnixConn); ok {
		_ = uc.CloseWrite() // this side never writes
	}
	lc := newLauncherConn(c)
	l.mu.Lock()
	code := ""
	switch {
	case l.closed:
		code = codeEnded
	case l.run == "":
		code = codeNoRun
	case l.pending >= maxPending:
		code = codeBusy
	default:
		l.pending++
		if l.waiting == nil {
			l.waiting = map[*launcherConn]struct{}{}
		}
		l.waiting[lc] = struct{}{}
	}
	l.mu.Unlock()
	if code != "" {
		l.refuse(c, code)
		return
	}
	go l.serve(lc)
}

func (l *Listener) refuse(c net.Conn, code string) {
	c.Close()
	l.noteRefused(code)
}

// noteRefused logs a refusal, once until its code changes or a launcher connects: any local user
// can dial a 0666 socket, and must not be able to fill the log.
func (l *Listener) noteRefused(code string) {
	l.mu.Lock()
	if code == l.lastRefused {
		l.repeats++
		l.mu.Unlock()
		return
	}
	repeats := l.repeats
	l.lastRefused, l.repeats = code, 0
	l.mu.Unlock()
	l.o.Log.Info("screen_launcher_refused", "code", code, "repeats_before", repeats)
}

// serve reads the hello, then the frames, until the connection ends.
func (l *Listener) serve(lc *launcherConn) {
	var m meter
	buf := make([]byte, maxBody)
	stillPending := true
	frames, batches := 0, 0
	code := ""
	defer func() {
		if recover() != nil {
			code = codePanic
		}
		lc.close()
		l.mu.Lock()
		if stillPending {
			l.pending--
			delete(l.waiting, lc)
		}
		if l.cur == lc {
			l.cur = nil
			l.src.Clear()
		}
		l.mu.Unlock()
		if lc.id != 0 { // it said hello and was taken
			l.o.Log.Info("screen_launcher_closed", "code", code, "conn", lc.id, "frames", frames, "batches", batches)
		}
	}()

	_ = lc.c.SetReadDeadline(time.Now().Add(l.helloWait))
	body, rc := l.readFrame(lc, &m, buf)
	if rc != "" {
		l.noteRefused(rc)
		return
	}
	_, run, rc := parseHello(body)
	if rc == "" {
		rc = l.admit(lc, run)
	}
	l.mu.Lock()
	l.pending--
	delete(l.waiting, lc)
	stillPending = false
	l.mu.Unlock()
	if rc != "" {
		l.noteRefused(rc)
		return
	}
	_ = lc.c.SetReadDeadline(time.Time{})
	l.o.Log.Info("screen_launcher_connected", "conn", lc.id)

	var p parser
	for {
		body, code = l.readFrame(lc, &m, buf)
		if code != "" {
			return
		}
		frames++
		publish, rc := p.frame(body)
		if rc != "" {
			code = rc
			return
		}
		if publish {
			batches++
			if !l.publish(lc, p.snapshot(lc.id)) {
				code = codeEnded
				return
			}
		}
	}
}

// admit makes lc the run's connection, replacing an older one, when run is the active run.
func (l *Listener) admit(lc *launcherConn, run string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.closed:
		return codeEnded
	case l.run == "":
		return codeNoRun
	case run != l.run:
		return codeWrongRun
	}
	l.dropLocked() // the older connection goes; its screen with it
	l.lastRefused, l.repeats = "", 0
	l.connSeq++
	lc.id = l.connSeq
	l.cur = lc
	return ""
}

// publish shows snap, unless lc is no longer the run's connection.
func (l *Listener) publish(lc *launcherConn, snap *Snapshot) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cur != lc {
		return false
	}
	l.src.Set(snap)
	return true
}

// readFrame reads one frame into buf at the read pace. code is set when the connection must close.
func (l *Listener) readFrame(lc *launcherConn, m *meter, buf []byte) (body []byte, code string) {
	var head [4]byte
	if _, err := io.ReadFull(lc.c, head[:]); err != nil {
		return nil, readCode(lc, err)
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 {
		return nil, codeBadFrame
	}
	if n > maxBody {
		return nil, codeTooLarge
	}
	for {
		wait := m.take(l.o.Now(), int(n)+4)
		if wait == 0 {
			break
		}
		t := time.NewTimer(wait)
		select {
		case <-lc.done:
			t.Stop()
			return nil, codeEnded
		case <-t.C:
		}
	}
	if _, err := io.ReadFull(lc.c, buf[:n]); err != nil {
		return nil, readCode(lc, err)
	}
	return buf[:n], ""
}

func readCode(lc *launcherConn, err error) string {
	select {
	case <-lc.done:
		return codeEnded
	default:
	}
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return codeTimeout
	case errors.Is(err, io.EOF):
		return codeEOF
	}
	return codeRead
}
