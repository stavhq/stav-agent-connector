//go:build !unix

package runner

import (
	"context"
	"errors"
	"log/slog"
)

// Options are the subcommand's flags.
type Options struct {
	Listen    string
	TokenFile string
	ToolsFile string
	Command   []string
	Log       *slog.Logger
}

// Serve: ending every process of a run needs process groups.
func Serve(context.Context, Options) error {
	return errors.New("the runner works on Linux and macOS only; write your own (HARNESS.md)")
}
