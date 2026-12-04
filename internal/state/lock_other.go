//go:build !unix

package state

import "sync"

var dirLock sync.Mutex

// lock holds only inside this process: run no command that changes the state directory beside the
// service on this system.
func (d *Dir) lock() (unlock func(), err error) {
	dirLock.Lock()
	return dirLock.Unlock, nil
}
