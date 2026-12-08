//go:build !linux && !darwin

package peercred

import (
	"errors"
	"net"
)

// UID: no peer check on this system, so the screen never moves.
func UID(net.Conn) (uint32, error) { return 0, errors.New("no peer check here") }
