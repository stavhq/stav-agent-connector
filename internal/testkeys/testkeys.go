// Package testkeys derives the Ed25519 test keys used by the test vectors and the tests.
//
// Each key's seed is SHA-256("stav-agent-test-key/" + label). The labels are public, so these
// keys protect nothing. They are test keys only; real keys are never in this repository.
package testkeys

import (
	"crypto/ed25519"
	"crypto/sha256"
)

// SeedPrefix is prepended to a label before hashing it into a seed.
const SeedPrefix = "stav-agent-test-key/"

// Private returns the test private key for label.
func Private(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(SeedPrefix + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Public returns the test public key for label.
func Public(label string) ed25519.PublicKey {
	return Private(label).Public().(ed25519.PublicKey)
}
