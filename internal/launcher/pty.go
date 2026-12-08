//go:build unix

package launcher

import (
	"os"
	"os/exec"

	"github.com/creack/pty"
)

// master is the PTY's master side. This file is the only one that touches it
// (launcher_input_test.go): the read side feeds the emulator, and the write side takes only a
// reply, which only allowReply makes. The size is set once, before the harness starts.
type master struct {
	ptmx  *os.File
	wrote func([]byte, error) // tests only
}

// startPTY starts cmd on a new PTY of the given size, in a new session and process group. On macOS
// the runner cannot reach a process in another session, so the harness's group ends only through
// run-harness itself (Run kills it on every path it returns by).
func startPTY(cmd *exec.Cmd, cols, rows int) (*master, error) {
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	return &master{ptmx: ptmx}, nil
}

// Read reads what the harness printed.
func (m *master) Read(p []byte) (int, error) { return m.ptmx.Read(p) }

// writeReply writes one whole reply. It may block while the harness reads nothing; only the reply
// writer waits then. It never gives up part way through a reply while the harness lives.
func (m *master) writeReply(r reply) error {
	n, err := m.ptmx.Write(r.b)
	if m.wrote != nil {
		m.wrote(r.b[:n], err)
	}
	return err
}

func (m *master) close() { _ = m.ptmx.Close() }
