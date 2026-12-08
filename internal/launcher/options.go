// Package launcher is run-harness: it starts a harness on a pseudo-terminal (PTY) of a fixed size,
// keeps the screen in memory and, when asked, sends the screen's cells to a local Unix socket
// (HARNESS.md § The runner in the box). It is view only: nothing that reaches this process from
// outside is ever written to the PTY. The only bytes written to the PTY are this process's own
// answers to the harness's terminal queries (device attributes, cursor position, mode reports),
// and only the shapes in replies.go.
//
// It never opens the connector's settings, state directory or key files. It passes STAV_API_KEY
// and the rest of its environment to the harness unchanged.
//
// Nothing the screen shows is written to a log, a file or the report: logs carry counts and codes.
package launcher

import (
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
)

// The screen size. It is fixed when the harness starts and never changes.
const (
	DefaultCols = 120
	DefaultRows = 40
	minCols     = 20
	maxCols     = 200
	minRows     = 5
	maxRows     = 60
)

// maxPrompt is the longest prompt read from standard input.
const maxPrompt = 8 << 20

// Options are run-harness's flags and streams.
type Options struct {
	Command []string
	// Screen is the socket path from --screen, or "" for no socket.
	Screen     string
	Cols, Rows int
	Stdin      io.Reader // the prompt
	Stdout     io.Writer // the answer, and nothing else
	Log        *slog.Logger

	hooks *hooks // tests only
}

// hooks lets the tests watch the launcher's insides.
type hooks struct {
	ptyWrite func([]byte, error) // every write to the PTY: what was written, and its error
	started  func(*Stats)        // once the harness runs
	frame    func([]byte)        // every frame written to the socket
	emulator func(*screen)       // once the emulator exists
	sender   func(*sender)       // before the socket writer starts
}

// ParseSize reads --size: COLSxROWS.
func ParseSize(s string) (cols, rows int, err error) {
	a, b, ok := strings.Cut(s, "x")
	if !ok {
		return 0, 0, errors.New("--size is COLSxROWS, for example 120x40")
	}
	cols, err1 := strconv.Atoi(a)
	rows, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || cols < minCols || cols > maxCols || rows < minRows || rows > maxRows {
		return 0, 0, errors.New("--size must be 20x5 to 200x60")
	}
	return cols, rows, nil
}

// ParseScreen reads --screen: unix:///absolute/path.
func ParseScreen(s string) (string, error) {
	p, ok := strings.CutPrefix(s, "unix://")
	if !ok || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", errors.New("--screen is unix:///absolute/path")
	}
	return p, nil
}
