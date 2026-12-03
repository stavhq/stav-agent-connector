// Package trust verifies the signed documents of PROTOCOL.md § Signing: the key list (signed by a
// compiled root key), the revocation list (signed by a revocation key) and a definition (signed
// by a definition key). The checks run in the order of § Check order and error codes and stop at
// the first failure, so the connector and the broker give the same code.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// Contexts of the three signed documents.
const (
	ContextKeyList    = "stav-agent-keylist-v1"
	ContextDefinition = "stav-agent-definition-v1"
	ContextRevocation = "stav-agent-revocation-v1"
)

// Roles a key in the key list can have.
const (
	RoleDefinition = "definition"
	RoleRevocation = "revocation"
)

// RootKeyID is the key id of every key list envelope.
const RootKeyID = "root"

// MaxLifetime is the longest a revocation list may be valid: expires_at − issued_at.
const MaxLifetime = 31 * 24 * time.Hour

// MaxClockSkew is how far in the future a revocation list's issued_at may be: later than
// now + MaxClockSkew is not_yet_valid.
const MaxClockSkew = 300 * time.Second

// MaxSeq is the highest sequence number (2^53 − 1).
const MaxSeq = strictjson.MaxSafeInt

// TimeLayout is the only time format: UTC, whole seconds.
const TimeLayout = "2006-01-02T15:04:05Z"

// The error codes. Their Error() is the exact code string.
var (
	ErrBadEnvelope     = errors.New("bad_envelope")
	ErrWrongContext    = errors.New("wrong_context")
	ErrUnknownKey      = errors.New("unknown_key")
	ErrWrongRole       = errors.New("wrong_role")
	ErrBadSignature    = errors.New("bad_signature")
	ErrBadPayload      = errors.New("bad_payload")
	ErrSeqOlder        = errors.New("seq_older")
	ErrSeqReused       = errors.New("seq_reused")
	ErrNotYetValid     = errors.New("not_yet_valid")
	ErrLifetimeTooLong = errors.New("lifetime_too_long")
	ErrExpired         = errors.New("expired")
	ErrVersionMismatch = errors.New("version_mismatch")
	ErrWithdrawn       = errors.New("withdrawn")
)

var (
	keyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	timePattern  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// KeyIDOK reports whether s is a valid release key id: ^[a-z0-9][a-z0-9-]{0,63}$, and never
// "root", which is reserved for the root.
func KeyIDOK(s string) bool { return s != RootKeyID && keyIDPattern.MatchString(s) }

// Envelope is a parsed signed document.
type Envelope struct {
	Context   string
	KeyID     string
	Payload   []byte
	Signature []byte
}

// Seen is the newest document of a kind a side has verified: its sequence number and the
// SHA-256 of its payload bytes, lowercase hex. For a revocation list it also holds the seq of the
// key list it was verified under and every version withdrawn so far (PROTOCOL.md § Rules the
// connector applies); both stay empty for a key list.
type Seen struct {
	Seq        uint64
	SHA256     string
	KeyListSeq uint64
	Withdrawn  []string
}

// Key is one release key from a key list.
type Key struct {
	ID        string
	Role      string
	PublicKey ed25519.PublicKey
}

// KeyList is a verified key list.
type KeyList struct {
	Seq           uint64
	IssuedAt      time.Time
	Keys          []Key
	PayloadSHA256 string
}

// Seen returns what to remember after accepting this key list.
func (k *KeyList) Seen() Seen { return Seen{Seq: k.Seq, SHA256: k.PayloadSHA256} }

// Key returns the key with the given id.
func (k *KeyList) Key(id string) (Key, bool) {
	for _, key := range k.Keys {
		if key.ID == id {
			return key, true
		}
	}
	return Key{}, false
}

// Revocation is a verified revocation list. Withdrawn is the whole withdrawn set: the list's own
// versions, then every version remembered as withdrawn before (withdrawals are sticky). KeyListSeq
// is the seq of the key list it was verified under.
type Revocation struct {
	Seq           uint64
	IssuedAt      time.Time
	ExpiresAt     time.Time
	Withdrawn     []string
	KeyListSeq    uint64
	PayloadSHA256 string
}

// Seen returns what to remember after accepting this revocation list.
func (r *Revocation) Seen() Seen {
	return Seen{Seq: r.Seq, SHA256: r.PayloadSHA256, KeyListSeq: r.KeyListSeq, Withdrawn: slices.Clone(r.Withdrawn)}
}

// Definition is a verified definition: its version and the SHA-256 of its exact payload bytes,
// which is its id in a hello.
type Definition struct {
	Version string
	SHA256  string
	Payload []byte
}

// ParseEnvelope is step 1: a JSON object with exactly context, key_id, payload and signature,
// all strings, no key given twice, canonical base64, and a 64-byte signature.
func ParseEnvelope(raw []byte) (*Envelope, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, ErrBadEnvelope
	}
	obj, ok := tree.(*strictjson.Object)
	if !ok || !obj.HasExactKeys("context", "key_id", "payload", "signature") {
		return nil, ErrBadEnvelope
	}
	var s [4]string
	for i, k := range []string{"context", "key_id", "payload", "signature"} {
		if s[i], ok = obj.Values[k].(string); !ok {
			return nil, ErrBadEnvelope
		}
	}
	payload, ok := DecodeBase64(s[2])
	if !ok {
		return nil, ErrBadEnvelope
	}
	sig, ok := DecodeBase64(s[3])
	if !ok || len(sig) != ed25519.SignatureSize {
		return nil, ErrBadEnvelope
	}
	return &Envelope{Context: s[0], KeyID: s[1], Payload: payload, Signature: sig}, nil
}

// DecodeBase64 decodes standard padded base64 and accepts it only when encoding the result again
// gives the same string (no line breaks, no stray padding bits).
func DecodeBase64(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// SignedMessage is what a signature covers: context, one zero byte, the payload bytes.
func SignedMessage(context string, payload []byte) []byte {
	m := make([]byte, 0, len(context)+1+len(payload))
	m = append(m, context...)
	m = append(m, 0)
	return append(m, payload...)
}

// Sign makes an envelope over payload. The result is compact JSON; the verifier reads any
// valid JSON envelope.
func Sign(context, keyID string, priv ed25519.PrivateKey, payload []byte) []byte {
	sig := ed25519.Sign(priv, SignedMessage(context, payload))
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		Context   string `json:"context"`
		KeyID     string `json:"key_id"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{context, keyID, base64.StdEncoding.EncodeToString(payload), base64.StdEncoding.EncodeToString(sig)})
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func payloadSHA256(p []byte) string {
	sum := sha256.Sum256(p)
	return hex.EncodeToString(sum[:])
}

// VerifyKeyList verifies a key list envelope against the compiled root keys. last is the newest
// key list accepted before, or nil.
func VerifyKeyList(env []byte, roots []ed25519.PublicKey, last *Seen) (*KeyList, error) {
	e, err := ParseEnvelope(env)
	if err != nil {
		return nil, err
	}
	if e.Context != ContextKeyList {
		return nil, ErrWrongContext
	}
	if e.KeyID != RootKeyID {
		return nil, ErrUnknownKey
	}
	msg := SignedMessage(e.Context, e.Payload)
	if !slices.ContainsFunc(roots, func(k ed25519.PublicKey) bool {
		return len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, e.Signature)
	}) {
		return nil, ErrBadSignature
	}
	kl, err := ParseKeyListPayload(e.Payload)
	if err != nil {
		return nil, err
	}
	if err := checkSeq(kl.Seq, kl.PayloadSHA256, last); err != nil {
		return nil, err
	}
	return kl, nil
}

// VerifyRevocation verifies a revocation list envelope against a verified key list. now is the
// time to check issue and expiry against; last is the newest revocation list accepted before (its
// Seen()), or nil. The answer's Withdrawn carries last's withdrawn versions over.
func VerifyRevocation(env []byte, keys *KeyList, now time.Time, last *Seen) (*Revocation, error) {
	e, err := ParseEnvelope(env)
	if err != nil {
		return nil, err
	}
	if e.Context != ContextRevocation {
		return nil, ErrWrongContext
	}
	if err := checkKey(e, keys, RoleRevocation); err != nil {
		return nil, err
	}
	r, err := ParseRevocationPayload(e.Payload)
	if err != nil {
		return nil, err
	}
	if err := checkRevocationSeq(r.Seq, r.PayloadSHA256, keys.Seq, last); err != nil {
		return nil, err
	}
	if r.IssuedAt.After(now.Add(MaxClockSkew)) {
		return nil, ErrNotYetValid
	}
	if r.ExpiresAt.Sub(r.IssuedAt) > MaxLifetime {
		return nil, ErrLifetimeTooLong
	}
	if !now.Before(r.ExpiresAt) {
		return nil, ErrExpired
	}
	r.KeyListSeq = keys.Seq
	var remembered []string
	if last != nil {
		remembered = last.Withdrawn
	}
	r.Withdrawn = WithdrawnUnion(r.Withdrawn, remembered)
	return r, nil
}

// WithdrawnUnion is the withdrawn set after a new list: the new list's versions in their order,
// then each remembered version not already in it, in its order; a repeated version is kept once,
// where it first appears.
func WithdrawnUnion(newList, remembered []string) []string {
	out := []string{}
	for _, v := range slices.Concat(newList, remembered) {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// VerifyDefinition verifies a definition envelope against a verified key list and revocation
// list. expectedVersion is the version it is offered as.
func VerifyDefinition(env []byte, keys *KeyList, rev *Revocation, expectedVersion string) (*Definition, error) {
	e, err := ParseEnvelope(env)
	if err != nil {
		return nil, err
	}
	if e.Context != ContextDefinition {
		return nil, ErrWrongContext
	}
	if err := checkKey(e, keys, RoleDefinition); err != nil {
		return nil, err
	}
	version, err := ParseDefinitionPayload(e.Payload)
	if err != nil {
		return nil, err
	}
	if version != expectedVersion {
		return nil, ErrVersionMismatch
	}
	if slices.Contains(rev.Withdrawn, version) {
		return nil, ErrWithdrawn
	}
	return &Definition{Version: version, SHA256: payloadSHA256(e.Payload), Payload: slices.Clone(e.Payload)}, nil
}

// checkKey is steps 3 and 4 for documents signed by a key from the key list.
func checkKey(e *Envelope, keys *KeyList, role string) error {
	k, ok := keys.Key(e.KeyID)
	if !ok {
		return ErrUnknownKey
	}
	if k.Role != role {
		return ErrWrongRole
	}
	if !ed25519.Verify(k.PublicKey, SignedMessage(e.Context, e.Payload), e.Signature) {
		return ErrBadSignature
	}
	return nil
}

// checkRevocationSeq is step 6 for a revocation list: the sequence restarts with each key list.
func checkRevocationSeq(seq uint64, sha string, keyListSeq uint64, last *Seen) error {
	if last == nil {
		return nil
	}
	switch {
	case last.KeyListSeq > keyListSeq:
		return ErrSeqOlder
	case last.KeyListSeq < keyListSeq:
		return nil
	}
	return checkSeq(seq, sha, last)
}

// checkSeq is step 6.
func checkSeq(seq uint64, sha string, last *Seen) error {
	if last == nil {
		return nil
	}
	if seq < last.Seq {
		return ErrSeqOlder
	}
	if seq == last.Seq && sha != last.SHA256 {
		return ErrSeqReused
	}
	return nil
}

func payloadObject(p []byte, format string, keys ...string) (*strictjson.Object, error) {
	tree, err := strictjson.Parse(p)
	if err != nil {
		return nil, ErrBadPayload
	}
	obj, ok := tree.(*strictjson.Object)
	if !ok || !obj.HasExactKeys(keys...) {
		return nil, ErrBadPayload
	}
	if f, ok := obj.Values["format"].(string); !ok || f != format {
		return nil, ErrBadPayload
	}
	return obj, nil
}

func parseSeq(v any) (uint64, bool) {
	n, ok := strictjson.Int64In(v, 0, MaxSeq)
	return uint64(n), ok
}

// ParseTime reads a time in the one format: YYYY-MM-DDTHH:MM:SSZ, a real date and time, year
// 0001 or later, seconds 00 to 59.
func ParseTime(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok || !timePattern.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(TimeLayout, s)
	if err != nil || t.Year() < 1 || t.Format(TimeLayout) != s {
		return time.Time{}, false
	}
	return t, true
}

// ParseKeyListPayload is step 5 for a key list.
func ParseKeyListPayload(p []byte) (*KeyList, error) {
	obj, err := payloadObject(p, "stav-agent-keylist", "format", "seq", "issued_at", "keys")
	if err != nil {
		return nil, err
	}
	kl := &KeyList{PayloadSHA256: payloadSHA256(p)}
	var ok bool
	if kl.Seq, ok = parseSeq(obj.Values["seq"]); !ok {
		return nil, ErrBadPayload
	}
	if kl.IssuedAt, ok = ParseTime(obj.Values["issued_at"]); !ok {
		return nil, ErrBadPayload
	}
	arr, ok := obj.Values["keys"].([]any)
	if !ok {
		return nil, ErrBadPayload
	}
	ids := map[string]bool{}
	for _, item := range arr {
		ko, ok := item.(*strictjson.Object)
		if !ok || !ko.HasExactKeys("id", "role", "public_key") {
			return nil, ErrBadPayload
		}
		id, ok1 := ko.Values["id"].(string)
		role, ok2 := ko.Values["role"].(string)
		pkb64, ok3 := ko.Values["public_key"].(string)
		if !ok1 || !ok2 || !ok3 || !KeyIDOK(id) || ids[id] ||
			(role != RoleDefinition && role != RoleRevocation) {
			return nil, ErrBadPayload
		}
		pk, ok := DecodeBase64(pkb64)
		if !ok || len(pk) != ed25519.PublicKeySize {
			return nil, ErrBadPayload
		}
		ids[id] = true
		kl.Keys = append(kl.Keys, Key{ID: id, Role: role, PublicKey: ed25519.PublicKey(pk)})
	}
	return kl, nil
}

// ParseRevocationPayload is step 5 for a revocation list.
func ParseRevocationPayload(p []byte) (*Revocation, error) {
	obj, err := payloadObject(p, "stav-agent-revocation", "format", "seq", "issued_at", "expires_at", "withdrawn")
	if err != nil {
		return nil, err
	}
	r := &Revocation{PayloadSHA256: payloadSHA256(p), Withdrawn: []string{}}
	var ok bool
	if r.Seq, ok = parseSeq(obj.Values["seq"]); !ok {
		return nil, ErrBadPayload
	}
	if r.IssuedAt, ok = ParseTime(obj.Values["issued_at"]); !ok {
		return nil, ErrBadPayload
	}
	if r.ExpiresAt, ok = ParseTime(obj.Values["expires_at"]); !ok {
		return nil, ErrBadPayload
	}
	if !r.ExpiresAt.After(r.IssuedAt) {
		return nil, ErrBadPayload
	}
	arr, ok := obj.Values["withdrawn"].([]any)
	if !ok {
		return nil, ErrBadPayload
	}
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, ErrBadPayload
		}
		r.Withdrawn = append(r.Withdrawn, s)
	}
	return r, nil
}

// ParseDefinitionPayload is step 5 for a definition: a JSON object, no key given twice, whose
// format is "stav-agent-definition" and whose version is a string. It returns the version. The
// full definition rules are package definition's.
func ParseDefinitionPayload(p []byte) (string, error) {
	tree, err := strictjson.Parse(p)
	if err != nil {
		return "", ErrBadPayload
	}
	obj, ok := tree.(*strictjson.Object)
	if !ok {
		return "", ErrBadPayload
	}
	if f, ok := obj.Values["format"].(string); !ok || f != "stav-agent-definition" {
		return "", ErrBadPayload
	}
	v, ok := obj.Values["version"].(string)
	if !ok {
		return "", ErrBadPayload
	}
	return v, nil
}
