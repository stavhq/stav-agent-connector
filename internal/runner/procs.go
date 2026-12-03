//go:build unix

package runner

import (
	"errors"
	"syscall"
)

// procs is every process of a run: the first one's process group and, where the system can tell
// (Linux), every process it started, also one that left the group.
type procs struct{ group int }

func (p procs) signal(sig syscall.Signal) {
	_ = syscall.Kill(-p.group, sig)
	for _, pid := range descendants(p.group) {
		_ = syscall.Kill(pid, sig)
	}
}

// alive reports whether a process of the run is left. It also clears away dead ones that only this
// process can.
func (p procs) alive() bool {
	left := descendants(p.group)
	return !errors.Is(syscall.Kill(-p.group, 0), syscall.ESRCH) || len(left) > 0
}
