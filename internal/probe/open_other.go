//go:build !unix

package probe

import "os"

func openResult(path string) (*os.File, error) { return os.Open(path) }
