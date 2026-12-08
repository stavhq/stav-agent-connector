//go:build unix

package launcher

import (
	"os"
	"path/filepath"
	"syscall"
)

// The screen holds customer data, so run-harness sends it only to a listener that nobody else
// could have put there. checkPath and peerAllowed are that rule (peercred.UID tells who listens):
//
//   - the socket's directory, symbolic links resolved, is writable by its owner only (a sticky bit
//     does not help: in /tmp anyone can take a name that is still free);
//   - every directory above it belongs to root or to that owner, and is writable by them only,
//     or has the sticky bit, so nobody else can swap a directory in the path;
//   - the process listening on the socket runs as that owner, or as root.
//
// The connector may run as another user than the harness: the owner is the directory's, not
// run-harness's own.

// checkPath returns the socket's path with its directory resolved, and the directory's owner. code
// is "" when the path is safe, else why not.
func checkPath(path string) (resolved string, owner uint32, code string) {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", 0, "dial"
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return "", 0, "dial"
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", 0, "socket_dir_unsafe"
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", 0, "socket_dir_writable"
	}
	owner = st.Uid
	for d := filepath.Dir(dir); ; d = filepath.Dir(d) {
		info, err := os.Lstat(d)
		if err != nil {
			return "", 0, "socket_dir_unsafe"
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 && st.Uid != owner ||
			info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return "", 0, "socket_dir_unsafe"
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	return filepath.Join(dir, filepath.Base(path)), owner, ""
}

// peerAllowed: the listener runs as the directory's owner, or as root.
func peerAllowed(peer, owner uint32) bool { return peer == owner || peer == 0 }
