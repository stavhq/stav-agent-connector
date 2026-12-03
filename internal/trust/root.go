package trust

import (
	"crypto/ed25519"
	"errors"
	"fmt"
)

// RootPlaceholder marks the root key list before the real root key exists. It is not base64 of
// 32 bytes, so it can never verify a signature. `go test -tags release ./internal/trust` fails while
// it is in compiledRoots.
const RootPlaceholder = "PLACEHOLDER-no-root-key-yet-replace-before-release"

// compiledRoots are the root public keys, standard base64. They are compiled in, never fetched.
var compiledRoots = []string{"DyFdnNbgxPPKwpGGPZESak8VeAQLRhznVXNMweJlsBk="}

// ErrNoRootKey is returned while the root keys are the placeholder.
var ErrNoRootKey = errors.New("no root key compiled in: this build cannot verify a key list")

// RootKeys returns the compiled root public keys. While the placeholder is present it returns
// ErrNoRootKey and no keys, so nothing verifies.
func RootKeys() ([]ed25519.PublicKey, error) {
	if len(compiledRoots) == 0 {
		return nil, ErrNoRootKey
	}
	keys := make([]ed25519.PublicKey, 0, len(compiledRoots))
	for _, s := range compiledRoots {
		if s == RootPlaceholder {
			return nil, ErrNoRootKey
		}
		b, ok := DecodeBase64(s)
		if !ok || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("compiled root key %q is not 32 bytes of base64", s)
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys, nil
}
