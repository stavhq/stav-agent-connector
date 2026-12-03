package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// BundleFormat is the format of the one file that holds every signed document.
const BundleFormat = "stav-agent-bundle"

// MaxBundleBytes is the largest bundle a side reads.
const MaxBundleBytes = 262144

// Codes only a bundle can give.
var (
	ErrBadBundle  = errors.New("bad_bundle")  // not a bundle: nothing in it was checked
	ErrMissing    = errors.New("missing")     // a definition this side knows is not in the bundle
	ErrOtherBytes = errors.New("other_bytes") // well signed, but not the definition this side was built with
)

// Bundle is a bundle whose two lists verified.
type Bundle struct {
	KeyList    *KeyList
	Revocation *Revocation
	// Definitions has one answer for each version the caller knows: nil is good. A bad or withdrawn
	// definition never makes the lists bad, or a withdrawal could refuse itself.
	Definitions map[string]error
}

// BuildBundle writes a bundle over finished envelopes. definitions is version -> envelope.
func BuildBundle(keyList, revocation []byte, definitions map[string][]byte) []byte {
	defs := make(map[string]string, len(definitions))
	for v, env := range definitions {
		defs[v] = string(env)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		Format      string            `json:"format"`
		KeyList     string            `json:"keylist"`
		Revocation  string            `json:"revocation"`
		Definitions map[string]string `json:"definitions"`
	}{BundleFormat, string(keyList), string(revocation), defs})
	return buf.Bytes()
}

// VerifyBundle checks a bundle (PROTOCOL.md § The bundle). Its error means: take nothing from it.
// known is each definition version this side was built with and the SHA-256 of its bytes; any other
// version in the bundle is not looked at. lastKeyList and lastRevocation are what this side
// remembers, or nil.
func VerifyBundle(raw []byte, roots []ed25519.PublicKey, now time.Time, lastKeyList, lastRevocation *Seen, known map[string]string) (*Bundle, error) {
	if len(raw) > MaxBundleBytes {
		return nil, ErrBadBundle
	}
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, ErrBadBundle
	}
	obj, ok := tree.(*strictjson.Object)
	if !ok || !obj.HasExactKeys("format", "keylist", "revocation", "definitions") || obj.Values["format"] != BundleFormat {
		return nil, ErrBadBundle
	}
	klEnv, ok1 := obj.Values["keylist"].(string)
	revEnv, ok2 := obj.Values["revocation"].(string)
	defs, ok3 := obj.Values["definitions"].(*strictjson.Object)
	if !ok1 || !ok2 || !ok3 {
		return nil, ErrBadBundle
	}
	b := &Bundle{Definitions: make(map[string]error, len(known))}
	if b.KeyList, err = VerifyKeyList([]byte(klEnv), roots, lastKeyList); err != nil {
		return nil, err
	}
	if b.Revocation, err = VerifyRevocation([]byte(revEnv), b.KeyList, now, lastRevocation); err != nil {
		return nil, err
	}
	for version, sha := range known {
		b.Definitions[version] = b.definition(defs, version, sha)
	}
	return b, nil
}

func (b *Bundle) definition(defs *strictjson.Object, version, sha string) error {
	// First: a withdrawal holds whatever else is wrong with the definition.
	if slices.Contains(b.Revocation.Withdrawn, version) {
		return ErrWithdrawn
	}
	v, ok := defs.Values[version]
	if !ok {
		return ErrMissing
	}
	env, ok := v.(string)
	if !ok {
		return ErrBadEnvelope
	}
	d, err := VerifyDefinition([]byte(env), b.KeyList, b.Revocation, version)
	if err != nil {
		return err
	}
	if d.SHA256 != sha {
		return ErrOtherBytes
	}
	return nil
}
