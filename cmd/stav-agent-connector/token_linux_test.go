package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/term"
)

// pty opens a terminal: what a person types goes into person, and what they see comes out of it.
func pty(t *testing.T) (person, tty *os.File) {
	t.Helper()
	person, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { person.Close() })
	var n, unlock int32
	for req, arg := range map[uintptr]*int32{syscall.TIOCGPTN: &n, syscall.TIOCSPTLCK: &unlock} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, person.Fd(), req, uintptr(unsafe.Pointer(arg))); e != 0 {
			t.Fatal(e)
		}
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tty.Close() })
	return person, tty
}

type ttyScreen struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *ttyScreen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *ttyScreen) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestAskToken(t *testing.T) {
	for name, c := range map[string]struct {
		typed, want string
	}{
		"pasted":     {"  " + testToken + " \r", testToken},
		"corrected":  {"x\x7f\x7f" + testToken + "y\x7f\r", testToken},
		"Ctrl-U":     {"wrong\x15" + testToken + "\r", testToken},
		"Ctrl-W":     {"wrong\x17" + testToken + "\r", testToken},
		"only Enter": {"\r", ""},
		"Ctrl-D":     {testToken + "\x04", ""},
		"Ctrl-C":     {testToken + "\x03", ""},
		"a signal":   {"", ""}, // main makes it the end of ctx
	} {
		t.Run(name, func(t *testing.T) {
			person, tty := pty(t)
			seen := &ttyScreen{}
			go func() {
				buf := make([]byte, 256)
				for {
					n, err := person.Read(buf)
					if err != nil {
						return
					}
					seen.Write(buf[:n])
				}
			}()
			fd := int(tty.Fd())
			was, err := term.GetState(fd)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				for !strings.Contains(seen.String(), "token: ") {
					time.Sleep(time.Millisecond)
				}
				if c.typed == "" {
					cancel()
					return
				}
				person.WriteString(c.typed)
			}()
			got, err := askToken(ctx, tty, tty)
			if got != c.want || c.want == "" && !errors.Is(err, errNoToken) || c.want != "" && err != nil {
				t.Fatalf("%q %v", got, err)
			}
			if now, err := term.GetState(fd); err != nil || !reflect.DeepEqual(now, was) {
				t.Fatal("the terminal is not as it was")
			}
			for end := time.Now().Add(2 * time.Second); !strings.HasSuffix(seen.String(), "\n") && time.Now().Before(end); {
				time.Sleep(time.Millisecond)
			}
			if s := seen.String(); s != "Enrolment token: \r\n" {
				t.Fatalf("shown %q", s)
			}
		})
	}
}
