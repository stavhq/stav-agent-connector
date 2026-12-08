// Package peercred tells which user is at the other end of a local Unix socket: SO_PEERCRED on
// Linux, LOCAL_PEERCRED on darwin. The launcher uses it to check the listener it dials, the
// connector to check the launcher that dials it. Elsewhere it always fails, so no screen moves.
package peercred
