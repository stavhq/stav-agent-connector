//go:build !unix

package launcher

import (
	"context"
	"errors"
)

// Stats are counts only.
type Stats struct{}

// Result is how the harness ended.
type Result struct{ ExitCode int }

// Run: a pseudo-terminal and process groups are needed.
func Run(context.Context, Options) (Result, error) {
	return Result{}, errors.New("run-harness works on Linux and macOS only")
}

type screen struct{}

type sender struct{}
