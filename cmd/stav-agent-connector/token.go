package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

var errNoToken = errors.New("stopped: no enrolment token was given")

// askToken asks the person at the terminal in for the enrolment token and does not show it. It
// returns with the terminal as it was, also when ctx ends. Not term.ReadPassword: that one does not
// stop at Ctrl-D, and leaves the terminal silent when a signal comes.
func askToken(ctx context.Context, in *os.File, out io.Writer) (string, error) {
	fd := int(in.Fd())
	was, err := term.MakeRaw(fd)
	if err != nil {
		return "", fmt.Errorf("the terminal cannot hide the enrolment token: %w", err)
	}
	defer func() {
		_ = term.Restore(fd, was)
		fmt.Fprintln(out) // the Enter was not shown either
	}()
	fmt.Fprint(out, "Enrolment token: ")
	type line struct {
		text string
		err  error
	}
	read := make(chan line, 1)
	go func() {
		text, err := readHidden(in)
		read <- line{text, err}
	}()
	select {
	case <-ctx.Done():
		// The read goes on until the process ends.
		return "", errNoToken
	case l := <-read:
		return l.text, l.err
	}
}

// readHidden reads one line key by key: in raw mode Ctrl-C and Ctrl-D are keys too.
func readHidden(in io.Reader) (string, error) {
	var typed []byte
	for {
		var key [1]byte
		if n, err := in.Read(key[:]); n == 0 {
			if err == nil || errors.Is(err, io.EOF) {
				err = errNoToken
			}
			return "", err
		}
		switch k := key[0]; k {
		case '\r', '\n':
			token := strings.TrimSpace(string(typed))
			if token == "" {
				return "", errNoToken
			}
			return token, nil
		case 3, 4: // Ctrl-C, Ctrl-D
			return "", errNoToken
		case '\b', 127: // Backspace
			typed = typed[:max(0, len(typed)-1)]
		case 21, 23: // Ctrl-U, Ctrl-W: the token is one word
			typed = typed[:0]
		default:
			typed = append(typed, k)
		}
	}
}
