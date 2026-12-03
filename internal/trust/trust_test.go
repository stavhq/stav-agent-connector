package trust

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/testkeys"
)

func TestPlaceholderRootVerifiesNothing(t *testing.T) {
	if !slices.Contains(compiledRoots, RootPlaceholder) {
		t.Skip("a real root key is compiled in")
	}
	keys, err := RootKeys()
	if !errors.Is(err, ErrNoRootKey) || keys != nil {
		t.Fatalf("RootKeys with the placeholder: %v %v", keys, err)
	}
	if _, ok := DecodeBase64(RootPlaceholder); ok {
		t.Fatal("the placeholder decodes as base64")
	}
}

func TestSignRoundTrip(t *testing.T) {
	payload := []byte(`{"format":"stav-agent-keylist","seq":4,"issued_at":"2026-12-02T10:00:00Z","keys":[]}`)
	env := Sign(ContextKeyList, RootKeyID, testkeys.Private("root"), payload)
	kl, err := VerifyKeyList(env, nil, nil)
	if !errors.Is(err, ErrBadSignature) || kl != nil {
		t.Fatalf("no roots: %v", err)
	}
	kl, err = VerifyKeyList(env, []ed25519.PublicKey{testkeys.Public("root")}, nil)
	if err != nil || kl.Seq != 4 {
		t.Fatalf("%v %+v", err, kl)
	}
}

func TestErrorStrings(t *testing.T) {
	for _, e := range []error{ErrBadEnvelope, ErrWrongContext, ErrUnknownKey, ErrWrongRole, ErrBadSignature,
		ErrBadPayload, ErrSeqOlder, ErrSeqReused, ErrNotYetValid, ErrLifetimeTooLong, ErrExpired, ErrVersionMismatch, ErrWithdrawn} {
		if strings.ContainsAny(e.Error(), " :") {
			t.Errorf("%q is not a bare code", e.Error())
		}
	}
}

func TestBase64Canonical(t *testing.T) {
	for s, want := range map[string]bool{"AAAA": true, "AA==": true, "AB==": false, "AA": false, "AA=\n=": false, "": true, "A A=": false} {
		if _, ok := DecodeBase64(s); ok != want {
			t.Errorf("%q: got %v", s, ok)
		}
	}
}

// With several compiled roots, a key list signed by any one of them verifies, a key list signed
// by none of them does not, and a malformed root never verifies anything.
func TestSeveralRoots(t *testing.T) {
	payload := []byte(`{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-12-02T10:00:00Z","keys":[]}`)
	byRoot := Sign(ContextKeyList, RootKeyID, testkeys.Private("root"), payload)
	byOther := Sign(ContextKeyList, RootKeyID, testkeys.Private("root-other"), payload)
	byNeither := Sign(ContextKeyList, RootKeyID, testkeys.Private("definition"), payload)
	roots := []ed25519.PublicKey{ed25519.PublicKey(make([]byte, 31)), testkeys.Public("root-other"), testkeys.Public("root")}
	for name, env := range map[string][]byte{"first": byRoot, "second": byOther} {
		if _, err := VerifyKeyList(env, roots, nil); err != nil {
			t.Errorf("signed by the %s root: %v", name, err)
		}
	}
	if _, err := VerifyKeyList(byNeither, roots, nil); !errors.Is(err, ErrBadSignature) {
		t.Errorf("signed by no root: %v", err)
	}
}
