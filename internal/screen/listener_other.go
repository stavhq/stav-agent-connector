//go:build !unix

package screen

import (
	"context"
	"errors"
)

var errNoSocket = errors.New("the screen socket needs a Unix system")

// Listen fails here: there is no peer check, so no screen moves.
func Listen(o Options) (*Listener, error) { return nil, errNoSocket }

// Serve fails here.
func (l *Listener) Serve(ctx context.Context) error { return errNoSocket }

// Run does nothing here.
func (l *Listener) Run(id string) (end func()) { return func() {} }
