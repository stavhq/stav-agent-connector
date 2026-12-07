package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// main.go is the only place the version is written. The release reads it for
// the tag, and nothing may set it at build time: an empty -X main.version
// would make the version "" and `run` refuses that.
func TestVersionHasOneSource(t *testing.T) {
	if !regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`).MatchString(version) {
		t.Fatalf("version %q in main.go is not N.N.N", version)
	}

	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	// The release workflow reads the version with this exact line.
	if !regexp.MustCompile(`(?m)^var version = "` + regexp.QuoteMeta(version) + `"$`).Match(src) {
		t.Fatalf(`main.go has no line var version = %q; the release cannot read it`, version)
	}

	setsVersion := regexp.MustCompile(`main\.version|(?m)^\s*ARG\s+VERSION\b`)
	for _, f := range []string{
		filepath.Join("..", "..", "Dockerfile"),
		filepath.Join("..", "..", ".github", "workflows", "release.yml"),
	} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if setsVersion.MatchString(line) {
				t.Errorf("%s:%d sets the version; main.go is its only source: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
