//go:build !unix

package state

import "io/fs"

func OwnerOf(fs.FileInfo) (int, bool) { return 0, false }
