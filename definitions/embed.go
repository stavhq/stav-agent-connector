// Package definitions holds the signed-for definition files, embedded byte for byte.
//
// A definition's id is the SHA-256 of these exact bytes, so the files are never reformatted.
package definitions

import _ "embed"

// V1 is the exact bytes of v1.json, definition version "1".
//
//go:embed v1.json
var V1 []byte
