package runner

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
)

const prSetChildSubreaper = 36 // PR_SET_CHILD_SUBREAPER, linux/prctl.h

// adoptOrphans makes this process the parent of every process a run leaves behind, so none can
// slip away by leaving its group and its parent.
func adoptOrphans() {
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0)
}

// descendants returns every live process below this one. This process starts nothing but the
// command of a run. A dead child it adopted is cleared away; first, the command itself, is not:
// os/exec waits for that one.
func descendants(first int) []int {
	dir, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	defer dir.Close()
	names, _ := dir.Readdirnames(-1)
	children := map[int][]int{}
	dead := map[int]bool{}
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + n + "/stat")
		if err != nil {
			continue
		}
		// "pid (name) state ppid …"; the name may hold any character, also a bracket.
		rest := bytes.Fields(raw[bytes.LastIndexByte(raw, ')')+1:])
		if len(rest) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(string(rest[1]))
		if err != nil {
			continue
		}
		dead[pid] = rest[0][0] == 'Z' || rest[0][0] == 'X'
		children[ppid] = append(children[ppid], pid)
	}
	var out []int
	todo := []int{os.Getpid()}
	for len(todo) > 0 {
		at := todo[0]
		todo = append(todo[1:], children[at]...)
		for _, pid := range children[at] {
			if !dead[pid] {
				out = append(out, pid)
			} else if at == os.Getpid() && pid != first {
				syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
			}
		}
	}
	return out
}
