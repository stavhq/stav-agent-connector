package harness

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/state"
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,512}$`)

// ReadToken reads the shared token file (HARNESS.md § Address and token). The connector and the
// runner run as different users, so a group may read it; nobody else may, and only its owner may
// change it.
func ReadToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("token file %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm()&0o027 != 0 {
			return "", fmt.Errorf("token file %s can be read by everyone or changed by its group (mode %o): run chmod 640 on it", path, info.Mode().Perm())
		}
		if uid, ok := state.OwnerOf(info); ok && uid != 0 && uid != os.Geteuid() {
			return "", fmt.Errorf("token file %s must belong to root or to the user this runs as", path)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	t := strings.TrimSpace(string(raw))
	if !tokenPattern.MatchString(t) {
		return "", errors.New("the token file must hold one token of 32 to 512 characters from A-Z a-z 0-9 _ -")
	}
	return t, nil
}

// SameSecret compares two secrets in a time that tells nothing about either, not even the length.
func SameSecret(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}
