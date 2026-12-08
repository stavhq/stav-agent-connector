//go:build unix

package launcher

import (
	"context"
	"crypto/rand"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// No input path: nothing in the package uses the emulator's input calls or resizes anything, the
// PTY's master is touched in pty.go only, it is written in one place, and that place takes only a
// reply, which only allowReply makes.
func TestInputFence(t *testing.T) {
	banned := map[string]bool{
		"SendKey": true, "SendKeys": true, "SendText": true, "Paste": true, "SendMouse": true,
		"InputPipe": true, "Focus": true, "Blur": true, "Resize": true, "Setsize": true,
		"InheritSize": true, "SetCell": true, "Getsize": true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	writes, replyLits := 0, 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "github.com/creack/pty" && name != "pty.go" {
				t.Errorf("%s imports the pty package", name)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if banned[n.Sel.Name] {
					t.Errorf("%s: %s", fset.Position(n.Pos()), n.Sel.Name)
				}
				if n.Sel.Name == "ptmx" && name != "pty.go" {
					t.Errorf("%s: the master outside pty.go", fset.Position(n.Pos()))
				}
				if x, ok := n.X.(*ast.SelectorExpr); ok && x.Sel.Name == "ptmx" {
					switch n.Sel.Name {
					case "Read", "Close":
					case "Write":
						writes++
					default:
						t.Errorf("%s: ptmx.%s", fset.Position(n.Pos()), n.Sel.Name)
					}
				}
			case *ast.CallExpr:
				for _, a := range n.Args {
					if s, ok := a.(*ast.SelectorExpr); ok && s.Sel.Name == "ptmx" {
						t.Errorf("%s: the master handed to a call", fset.Position(a.Pos()))
					}
				}
			case *ast.CompositeLit:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "reply" {
					replyLits++
					if name != "replies.go" {
						t.Errorf("%s: a reply made outside replies.go", fset.Position(n.Pos()))
					}
				}
			}
			return true
		})
	}
	if writes != 1 {
		t.Fatalf("the master is written in %d places, want 1", writes)
	}
	if replyLits == 0 {
		t.Fatal("no reply is made in replies.go: the fence does not see the code")
	}
}

// Random bytes written from the socket's far side reach neither the harness nor the PTY.
func TestSocketBytesNeverReachThePTY(t *testing.T) {
	sock := socketPath(t)
	sent := make(chan int, 16)
	peer(t, sock, func(c net.Conn) {
		defer c.Close()
		n := 0
		buf := make([]byte, 4096)
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			rand.Read(buf)
			buf[0] = 0x1b // a query, a key, a reply: whatever it looks like
			c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			m, _ := c.Write(buf)
			n += m
		}
		sent <- n
	})
	out := filepath.Join(t.TempDir(), "in")
	l := launch(t, context.Background(), "listen", sock, []string{"OUT=" + out}, "", nil)
	got, err := os.ReadFile(out)
	if l.err != nil || err != nil {
		t.Fatalf("err %v %v", l.err, err)
	}
	if len(got) != 0 || len(l.pty.bytes()) != 0 {
		t.Fatalf("the harness got %q, the PTY got %q", got, l.pty.bytes())
	}
	select {
	case n := <-sent:
		t.Logf("the far side wrote %d bytes", n)
	case <-time.After(3 * time.Second):
		t.Fatal("the far side never connected")
	}
}
