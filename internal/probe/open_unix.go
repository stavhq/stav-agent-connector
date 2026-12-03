//go:build unix

package probe

import (
	"os"
	"syscall"
)

// openResult opens the result file without following a link and without waiting on a pipe: the
// harness's user owns the directory and may put anything there.
func openResult(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
