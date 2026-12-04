//go:build unix

package state

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// lock takes the directory's lock: the service and a command may change the same file. It waits at
// most lockWait, so a stopped command cannot hold the service for ever.
func (d *Dir) lock() (unlock func(), err error) {
	f, err := os.Open(d.Path)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(lockWait); ; time.Sleep(10 * time.Millisecond) {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil // closing gives the lock back
		}
		busy := errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR)
		if !busy || time.Now().After(end) {
			f.Close()
			return nil, errors.New("the state directory is locked by another stav-agent-connector process")
		}
	}
}
