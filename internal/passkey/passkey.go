// Package passkey checks the answer of a passkey (WebAuthn), as WATCH.md § 4 lists it. Stav has no
// part in the check.
package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/url"

	"github.com/stavhq/stav-agent-connector/internal/strictjson"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// Algorithms.
const (
	ES256 = -7
	EdDSA = -8
	RS256 = -257
)

const (
	maxClientData = 4096
	maxAuthData   = 4096
	maxID         = 1023 // WebAuthn's own limit
	maxKey        = 1024
	maxSignature  = 1024

	flagPresent  = 0x01
	flagVerified = 0x04
	flagKey      = 0x40

	labelPair  = "stav-agent-passkey-pair-v1"
	labelWatch = "stav-agent-passkey-watch-v1"
)

// ErrRefused is every refusal. Which check failed is of no use to the other side.
var ErrRefused = errors.New("the passkey answer is not right")

// PairChallenge is what a new passkey is made with. h is the handshake hash.
func PairChallenge(h []byte) []byte { return challenge(labelPair, h, "") }

// WatchChallenge is what the passkey signs when a view starts.
func WatchChallenge(h []byte, number string) []byte { return challenge(labelWatch, h, number) }

func challenge(label string, h []byte, number string) []byte {
	s := sha256.New()
	s.Write([]byte(label))
	s.Write([]byte{0})
	s.Write(h)
	s.Write([]byte(number))
	return s.Sum(nil)
}

// Credential is a paired passkey.
type Credential struct {
	ID        string `json:"id"` // b64url
	Alg       int    `json:"alg"`
	PublicKey string `json:"public_key"` // b64url of the SPKI DER
}

// Answer is what the page gives back. Signature is for a watch, Credential's fields for a pairing.
type Answer struct {
	Credential
	ClientData string `json:"client_data"`
	AuthData   string `json:"auth_data"`
	Signature  string `json:"signature,omitempty"`
}

// Fingerprint is the 10 characters the page shows for a new passkey.
func Fingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	n := binary.BigEndian.Uint64(sum[:8])
	out := make([]byte, 10)
	for i := range out {
		out[i] = watchwire.Alphabet[n>>59]
		n <<= 5
	}
	return string(out)
}

// Site is the portal the passkey is made on.
type Site struct {
	Origin string // https://stav.ai
	host   string
}

// NewSite reads the portal's origin.
func NewSite(origin string) (Site, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Scheme+"://"+u.Host != origin {
		return Site{}, errors.New("the portal address must look like https://stav.ai, with no path")
	}
	return Site{Origin: origin, host: u.Hostname()}, nil
}

// CheckPair checks a new passkey and returns what to store.
func (s Site) CheckPair(challenge []byte, a Answer) (Credential, error) {
	auth, _, id, ok := s.common("webauthn.create", challenge, a)
	if !ok || auth[32]&flagKey == 0 || len(auth) < 55 {
		return Credential{}, ErrRefused
	}
	n := int(binary.BigEndian.Uint16(auth[53:55]))
	if len(auth) < 55+n || !bytes.Equal(auth[55:55+n], id) {
		return Credential{}, ErrRefused
	}
	if _, ok := publicKey(a.Credential); !ok {
		return Credential{}, ErrRefused
	}
	return a.Credential, nil
}

// CheckWatch checks a passkey's signature with the stored credential of this computer.
func (s Site) CheckWatch(challenge []byte, stored Credential, a Answer) error {
	auth, client, _, ok := s.common("webauthn.get", challenge, a)
	if !ok || a.ID != stored.ID {
		return ErrRefused
	}
	sig, ok := decode(a.Signature, maxSignature)
	if !ok {
		return ErrRefused
	}
	key, ok := publicKey(stored)
	if !ok {
		return ErrRefused
	}
	clientSum := sha256.Sum256(client)
	signed := append(bytes.Clone(auth), clientSum[:]...)
	sum := sha256.Sum256(signed)
	good := false
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		good = ecdsa.VerifyASN1(k, sum[:], sig)
	case *rsa.PublicKey:
		good = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
	case ed25519.PublicKey:
		good = ed25519.Verify(k, signed, sig)
	}
	if !good {
		return ErrRefused
	}
	return nil
}

// common is the checks of both kinds of answer.
func (s Site) common(kind string, challenge []byte, a Answer) (auth, client, id []byte, ok bool) {
	if auth, ok = decode(a.AuthData, maxAuthData); !ok {
		return
	}
	if client, ok = decode(a.ClientData, maxClientData); !ok {
		return
	}
	if id, ok = decode(a.ID, maxID); !ok {
		return
	}
	ok = false
	tree, err := strictjson.Parse(client)
	if err != nil {
		return
	}
	o, isObject := tree.(*strictjson.Object)
	if !isObject {
		return
	}
	text := func(key, want string) bool {
		v, isText := o.Values[key]
		return isText && v == any(want)
	}
	if !text("type", kind) || !text("challenge", base64.RawURLEncoding.EncodeToString(challenge)) || !text("origin", s.Origin) {
		return
	}
	if v, has := o.Values["crossOrigin"]; has && v != any(false) {
		return
	}
	host := sha256.Sum256([]byte(s.host))
	if len(auth) < 37 || !bytes.Equal(auth[:32], host[:]) || auth[32]&flagPresent == 0 || auth[32]&flagVerified == 0 {
		return
	}
	return auth, client, id, true
}

// publicKey reads a credential's key. A key that does not fit its algorithm is refused.
func publicKey(c Credential) (any, bool) {
	der, ok := decode(c.PublicKey, maxKey)
	if !ok {
		return nil, false
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, false
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return k, c.Alg == ES256 && k.Curve == elliptic.P256()
	case ed25519.PublicKey:
		return k, c.Alg == EdDSA
	case *rsa.PublicKey:
		return k, c.Alg == RS256 && k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096
	}
	return nil, false
}

// decode reads canonical b64url that is not empty.
func decode(s string, max int) ([]byte, bool) {
	if s == "" || len(s) > base64.RawURLEncoding.EncodedLen(max) {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil && base64.RawURLEncoding.EncodeToString(b) == s
}
