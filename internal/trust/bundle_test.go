package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/testkeys"
)

// The refusals and answers are in the shared vectors; here, what they cannot hold.
func TestBuildBundleVerifiesAndTheSizeLimit(t *testing.T) {
	kl := Sign(ContextKeyList, RootKeyID, testkeys.Private("root"),
		[]byte(`{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-12-02T10:00:00Z","keys":[`+
			`{"id":"rev-1","role":"revocation","public_key":"`+base64.StdEncoding.EncodeToString(testkeys.Public("revocation"))+`"}]}`))
	rev := Sign(ContextRevocation, "rev-1", testkeys.Private("revocation"),
		[]byte(`{"format":"stav-agent-revocation","seq":1,"issued_at":"2026-12-02T10:00:00Z","expires_at":"2026-12-16T10:00:00Z","withdrawn":[]}`))
	raw := BuildBundle(kl, rev, map[string][]byte{"9": []byte("<&>")})
	roots := []ed25519.PublicKey{testkeys.Public("root")}
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	b, err := VerifyBundle(raw, roots, now, nil, nil, map[string]string{"1": "x", "9": "x"})
	if err != nil || b.KeyList.Seq != 1 || !errors.Is(b.Definitions["1"], ErrMissing) || !errors.Is(b.Definitions["9"], ErrBadEnvelope) {
		t.Fatalf("%v %+v", err, b)
	}
	full := append(raw, bytes.Repeat([]byte(" "), MaxBundleBytes-len(raw))...)
	if _, err := VerifyBundle(full, roots, now, nil, nil, nil); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if _, err := VerifyBundle(append(full, ' '), roots, now, nil, nil, nil); !errors.Is(err, ErrBadBundle) {
		t.Errorf("one over the limit: %v", err)
	}
}
