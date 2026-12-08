package screen

import (
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/stavhq/stav-agent-connector"

// R-13: the screen never reaches the Agent Broker. The packages that build, check and send what goes
// to /agent (link, frames, task, answer) import neither this package nor the watch package, on any
// system, through any import of theirs.
func TestTheAgentPathImportsNoScreen(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		args := []string{"list", "-deps", "-f", "{{.ImportPath}}"}
		for _, p := range []string{"link", "frames", "task", "answer"} {
			args = append(args, module+"/internal/"+p)
		}
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: go list: %v", goos, err)
		}
		deps := strings.Fields(string(out))
		if len(deps) < 10 {
			t.Fatalf("%s: go list gave %d packages", goos, len(deps))
		}
		for _, d := range deps {
			if d == module+"/internal/screen" || d == module+"/internal/watch" {
				t.Errorf("%s: the /agent path imports %s", goos, d)
			}
		}
	}
}

// The /agent frames have no screen type: no string in package frames names one.
func TestTheAgentFramesHaveNoScreenType(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "frames", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatal("package frames not found", err)
	}
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := goparser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			seen++
			if strings.Contains(strings.ToLower(s), "screen") {
				t.Errorf("%s: %q", name, s)
			}
			return true
		})
	}
	if seen < 20 {
		t.Fatalf("only %d strings in package frames", seen)
	}
}
