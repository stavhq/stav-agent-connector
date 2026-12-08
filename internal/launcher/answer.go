//go:build unix

package launcher

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/harness"
)

// answerTimeout bounds reading the answer file.
const answerTimeout = 5 * time.Second

// Why an answer could not be read. Each is a code for the log, never the file's content.
var (
	errAnswerMissing    = errors.New("answer_missing")
	errAnswerNotRegular = errors.New("answer_not_regular")
	errAnswerTooLarge   = errors.New("answer_too_large")
	errAnswerTimeout    = errors.New("answer_timeout")
	errAnswerUnreadable = errors.New("answer_unreadable")
	errAnswerCancelled  = errors.New("answer_cancelled") // the run was stopped: no answer is read
)

// files is the run's private directory: the prompt file and where the answer goes.
type files struct{ dir, prompt, answer string }

// privateParent is where the private directory goes: under the runner, in the runner's own run
// directory (the one STAV_COUNTS_FILE is in), which the runner removes even when it has to KILL
// run-harness. Only when that directory is ours, a real directory and closed to everyone else;
// otherwise "", the system's temporary directory.
func privateParent() string {
	counts := os.Getenv("STAV_COUNTS_FILE")
	if counts == "" || !filepath.IsAbs(counts) {
		return ""
	}
	dir := filepath.Dir(counts)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return ""
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return ""
	}
	return dir
}

// newFiles makes a private directory (0700) in parent ("" for the system's temporary directory)
// and writes the prompt into it (0600).
func newFiles(prompt []byte, parent string) (*files, error) {
	dir, err := os.MkdirTemp(parent, "stav-harness-")
	if err != nil {
		return nil, err
	}
	f := &files{dir: dir, prompt: filepath.Join(dir, "prompt"), answer: filepath.Join(dir, "answer")}
	if err := os.Chmod(dir, 0o700); err != nil {
		f.remove()
		return nil, err
	}
	pf, err := os.OpenFile(f.prompt, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		f.remove()
		return nil, err
	}
	_, err = pf.Write(prompt)
	if cerr := pf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		f.remove()
		return nil, err
	}
	return f, nil
}

func (f *files) remove() { _ = os.RemoveAll(f.dir) }

// readAnswer reads the answer file the harness wrote, safely: no symbolic link is followed, it
// must be a regular file of at most harness.MaxOutput bytes, and it is read within answerTimeout,
// or until ctx ends.
func readAnswer(ctx context.Context, path string) ([]byte, error) {
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := readAnswerFile(path)
		done <- result{b, err}
	}()
	t := time.NewTimer(answerTimeout)
	defer t.Stop()
	select {
	case r := <-done:
		return r.b, r.err
	case <-t.C:
		return nil, errAnswerTimeout
	case <-ctx.Done():
		return nil, errAnswerCancelled
	}
}

func readAnswerFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, errAnswerMissing
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.EMLINK):
		return nil, errAnswerNotRegular // a symbolic link
	case err != nil:
		return nil, errAnswerUnreadable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, errAnswerUnreadable
	}
	if !info.Mode().IsRegular() {
		return nil, errAnswerNotRegular
	}
	if info.Size() > harness.MaxOutput {
		return nil, errAnswerTooLarge
	}
	// The file can still grow while it is read.
	b, err := io.ReadAll(io.LimitReader(f, harness.MaxOutput+1))
	if err != nil {
		return nil, errAnswerUnreadable
	}
	if len(b) > harness.MaxOutput {
		return nil, errAnswerTooLarge
	}
	return b, nil
}
