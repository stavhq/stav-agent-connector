// Package signedtest makes bundles signed with the public test keys (package testkeys), for tests.
package signedtest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/stavhq/stav-agent-connector/definitions"
	"github.com/stavhq/stav-agent-connector/internal/testkeys"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// Roots are the root keys the bundles are signed under.
func Roots() []ed25519.PublicKey { return []ed25519.PublicKey{testkeys.Public("root")} }

// Bundle is a bundle issued at now with revocation sequence seq, good for 14 days.
func Bundle(now time.Time, seq int, withdrawn ...string) []byte {
	return Custom(now, seq, 1, withdrawn, map[string][]byte{"1": definitions.V1})
}

// Custom is Bundle with another key list sequence and other definitions.
func Custom(now time.Time, seq, keyListSeq int, withdrawn []string, defs map[string][]byte) []byte {
	pub := func(label string) string { return base64.StdEncoding.EncodeToString(testkeys.Public(label)) }
	keys := fmt.Sprintf(`{"format":"stav-agent-keylist","seq":%d,"issued_at":"2026-12-01T00:00:00Z","keys":[`+
		`{"id":"def-1","role":"definition","public_key":%q},{"id":"rev-1","role":"revocation","public_key":%q}]}`,
		keyListSeq, pub("definition"), pub("revocation"))
	if withdrawn == nil {
		withdrawn = []string{}
	}
	gone, _ := json.Marshal(withdrawn)
	now = now.UTC()
	rev := fmt.Sprintf(`{"format":"stav-agent-revocation","seq":%d,"issued_at":%q,"expires_at":%q,"withdrawn":%s}`,
		seq, now.Format(trust.TimeLayout), now.Add(14*24*time.Hour).Format(trust.TimeLayout), gone)
	envs := map[string][]byte{}
	for v, payload := range defs {
		envs[v] = trust.Sign(trust.ContextDefinition, "def-1", testkeys.Private("definition"), payload)
	}
	return trust.BuildBundle(
		trust.Sign(trust.ContextKeyList, "root", testkeys.Private("root"), []byte(keys)),
		trust.Sign(trust.ContextRevocation, "rev-1", testkeys.Private("revocation"), []byte(rev)), envs)
}
