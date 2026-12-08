package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/stavhq/stav-agent-connector/internal/launcher"
)

// cmdRunHarness runs a harness on a terminal of a fixed size, inside the runner (HARNESS.md § The
// runner in the box). It reads no settings and no state: it needs neither.
func cmdRunHarness(ctx context.Context, args []string, stdout, stderr io.Writer, log *slog.Logger) int {
	fs := flag.NewFlagSet("run-harness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	screen := fs.String("screen", "", "the connector's screen socket, unix:///path (optional)")
	size := fs.String("size", fmt.Sprintf("%dx%d", launcher.DefaultCols, launcher.DefaultRows), "the terminal's size, COLSxROWS")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	o := launcher.Options{Command: fs.Args(), Stdin: os.Stdin, Stdout: stdout, Log: log}
	if len(o.Command) == 0 {
		usage(stderr)
		return exitUsage
	}
	var err error
	if o.Cols, o.Rows, err = launcher.ParseSize(*size); err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	if *screen != "" {
		if o.Screen, err = launcher.ParseScreen(*screen); err != nil {
			fmt.Fprintln(stderr, err)
			return exitUsage
		}
	}
	res, err := launcher.Run(ctx, o)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	return res.ExitCode
}
