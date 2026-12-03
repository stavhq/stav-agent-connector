// Package crossinglog keeps the customer's own copy of everything that crossed: one line per frame
// after the handshake, in crossings.jsonl in the state directory. The line is written before the
// frame is sent, so nothing can leave unseen. Handshake frames hold secrets and are never here.
package crossinglog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Keep is how long old lines are kept.
const Keep = 90 * 24 * time.Hour

const (
	current = "crossings.jsonl"
	prefix  = "crossings-"
	suffix  = ".jsonl"
)

// Directions.
const (
	Out = "out" // from the data side to Stav
	In  = "in"  // from Stav to the data side
)

// Log appends to the file. It is safe for use by several goroutines.
type Log struct {
	dir string
	now func() time.Time

	mu       sync.Mutex
	repeated [4]string // hashes of the last frames AddOnce wrote
	next     int
}

// New makes a log in dir, the state directory.
func New(dir string) *Log { return &Log{dir: dir, now: time.Now} }

type line struct {
	Time      string  `json:"time"`
	Direction string  `json:"direction"`
	Type      string  `json:"type"`
	Bytes     int     `json:"bytes"`
	SHA256    string  `json:"sha256"`
	Refusal   *string `json:"refusal"`
	Frame     *string `json:"frame"` // the exact text; null for a frame that was refused
}

// Add writes one frame. refusal is "" for a frame that was sent or read; a refused frame is kept
// by its size and hash only.
func (l *Log) Add(direction, typ string, frame []byte, refusal string) error {
	sum := sha256.Sum256(frame)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UTC()
	e := line{Time: now.Format(time.RFC3339), Direction: direction, Type: typ, Bytes: len(frame), SHA256: hex.EncodeToString(sum[:])}
	if refusal != "" {
		e.Refusal = &refusal
	} else if utf8.Valid(frame) {
		s := string(frame)
		e.Frame = &s
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.rotate(now)
	f, err := os.OpenFile(filepath.Join(l.dir, current), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := appendLine(f, append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

type file interface {
	io.Writer
	Stat() (fs.FileInfo, error)
	Truncate(size int64) error
}

// appendLine writes all of a line or nothing: after half a line, the next one could not be read.
func appendLine(f file, b []byte) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		return errors.Join(err, f.Truncate(info.Size()))
	}
	return nil
}

// AddOnce is Add for a frame the other side sends again with the same bytes: a repeat is not
// written twice.
func (l *Log) AddOnce(direction, typ string, frame []byte) error {
	sum := sha256.Sum256(frame)
	id := string(sum[:])
	l.mu.Lock()
	seen := slices.Contains(l.repeated[:], id)
	if !seen {
		l.repeated[l.next] = id
		l.next = (l.next + 1) % len(l.repeated)
	}
	l.mu.Unlock()
	if seen {
		return nil
	}
	return l.Add(direction, typ, frame, "")
}

// rotate gives an earlier day's file its date and removes files past Keep. When it fails, the lines
// go on in the same file and the next call tries again.
func (l *Log) rotate(now time.Time) {
	p := filepath.Join(l.dir, current)
	info, err := os.Lstat(p)
	if err != nil {
		return
	}
	day := info.ModTime().UTC().Format(time.DateOnly)
	if day == now.Format(time.DateOnly) {
		return
	}
	to := filepath.Join(l.dir, prefix+day+suffix)
	if _, err := os.Lstat(to); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	_ = os.Rename(p, to)
	entries, _ := os.ReadDir(l.dir)
	for _, e := range entries {
		d, ok := strings.CutPrefix(e.Name(), prefix)
		if !ok {
			continue
		}
		at, err := time.Parse(time.DateOnly, strings.TrimSuffix(d, suffix))
		if err == nil && now.Sub(at) > Keep {
			_ = os.Remove(filepath.Join(l.dir, e.Name()))
		}
	}
}
