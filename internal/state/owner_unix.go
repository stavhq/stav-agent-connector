//go:build unix

package state

import (
	"io/fs"
	"syscall"
)

// OwnerOf returns the uid that owns a file, and false where the platform has no uid.
func OwnerOf(info fs.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
