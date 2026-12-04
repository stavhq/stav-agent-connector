// Package watchwire is the wire format of watching an agent (WATCH.md): the pairing code, the two
// Noise handshakes and the relay's 5-byte head. It decides nothing.
//
// Errors from this package never quote a message or a key.
package watchwire

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"

	"github.com/flynn/noise"
)

// Version is the version in the prologue. A change an older side must not skip gets a new one.
const Version = "1"

// Kinds of channel.
const (
	KindPair  = "pair"
	KindWatch = "watch"
)

const (
	MaxFrame = 65535 // one Noise message, and the payload of one binary frame
	MaxInner = 60000 // one inner frame
	KeySize  = 32
)

// Alphabet is Crockford's base32: no I, L, O or U.
const Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// CodeLen is the length of a pairing code: 130 bits.
const CodeLen = 26

// NewCode makes a pairing code. It is a secret: show it, never log or store it.
func NewCode() string {
	b := make([]byte, CodeLen)
	rand.Read(b) // never fails (crypto/rand)
	for i := range b {
		b[i] = Alphabet[b[i]&31]
	}
	return string(b)
}

// GroupCode writes a code in groups, for a person to read.
func GroupCode(code string) string {
	var out []string
	for len(code) > 4 {
		out, code = append(out, code[:4]), code[4:]
	}
	return strings.Join(append(out, code), "-")
}

// ReadCode returns the 26 characters of a code a person typed.
func ReadCode(typed string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch r {
		case ' ', '-', '\t', '\r', '\n':
			continue
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		if !strings.ContainsRune(Alphabet, r) || b.Len() == CodeLen {
			return "", false
		}
		b.WriteRune(r)
	}
	return b.String(), b.Len() == CodeLen
}

// PSK is the key the two sides make from a pairing code.
func PSK(code string) []byte {
	k, err := hkdf.Key(sha256.New, []byte(code), nil, "stav-agent-watch-v1 pair", KeySize)
	if err != nil {
		panic(err) // the length is a constant
	}
	return k
}

// Names is who a channel is between. Both sides put it in the handshake.
type Names struct {
	Kind, AgentID, TeamID, UserID string
	DeviceID                      string // empty for KindPair
}

// Prologue is the bytes both sides mix into the handshake.
func (n Names) Prologue() []byte {
	var b []byte
	for _, s := range []string{"stav-agent-watch", Version, n.Kind, n.AgentID, n.TeamID, n.UserID, n.DeviceID} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
		b = append(b, s...)
	}
	return b
}

// UserIDOK reports whether s can be a user id: 1 to 128 printable ASCII characters, no space.
func UserIDOK(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// Key is an X25519 key pair.
type Key struct{ Private, Public []byte }

// NewKey makes a key pair.
func NewKey() Key {
	k, err := suite.GenerateKeypair(rand.Reader)
	if err != nil {
		panic(err) // never fails (crypto/rand)
	}
	return Key{k.Private, k.Public}
}

// KeyFrom makes the pair of a stored private key.
func KeyFrom(private []byte) (Key, error) {
	if len(private) != KeySize {
		return Key{}, errors.New("an X25519 key has 32 bytes")
	}
	k, err := suite.GenerateKeypair(&once{private})
	return Key{k.Private, k.Public}, err
}

type once struct{ b []byte }

func (o *once) Read(p []byte) (int, error) {
	if len(o.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, o.b)
	o.b = o.b[n:]
	return n, nil
}

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)

// ErrHandshake is every handshake and message error: the cause is of no use to the other side.
var ErrHandshake = errors.New("the handshake or the message is not right")

// Side is one end of a handshake. The viewer is the initiator.
type Side struct {
	Initiator bool
	Names     Names
	Static    Key
	Peer      []byte    // KindWatch: the other side's static key
	PSK       []byte    // KindPair
	Random    io.Reader // nil outside tests
}

// Handshake is a handshake under way.
type Handshake struct {
	hs        *noise.HandshakeState
	initiator bool
	peer      []byte
	done      *Session
}

// Start begins a handshake.
func (s Side) Start() (*Handshake, error) {
	c := noise.Config{CipherSuite: suite, Random: s.Random, Prologue: s.Names.Prologue(), Initiator: s.Initiator,
		StaticKeypair: noise.DHKey{Private: s.Static.Private, Public: s.Static.Public}}
	switch s.Names.Kind {
	case KindPair:
		if len(s.PSK) != KeySize {
			return nil, ErrHandshake
		}
		c.Pattern, c.PresharedKey, c.PresharedKeyPlacement = noise.HandshakeXX, s.PSK, 0
	case KindWatch:
		if len(s.Peer) != KeySize {
			return nil, ErrHandshake
		}
		c.Pattern, c.PeerStatic = noise.HandshakeKK, s.Peer
	default:
		return nil, ErrHandshake
	}
	hs, err := noise.NewHandshakeState(c)
	if err != nil {
		return nil, ErrHandshake
	}
	return &Handshake{hs: hs, initiator: s.Initiator}, nil
}

// Write makes this side's next message.
func (h *Handshake) Write() ([]byte, error) {
	if h.done != nil {
		return nil, ErrHandshake
	}
	m, a, b, err := h.hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, ErrHandshake
	}
	h.finish(a, b)
	return m, nil
}

// Read takes the other side's message. Its payload must be empty.
func (h *Handshake) Read(m []byte) error {
	if h.done != nil || len(m) > MaxFrame {
		return ErrHandshake
	}
	payload, a, b, err := h.hs.ReadMessage(nil, m)
	if err != nil || len(payload) != 0 {
		return ErrHandshake
	}
	h.finish(a, b)
	return nil
}

func (h *Handshake) finish(a, b *noise.CipherState) {
	if a == nil {
		return
	}
	s := &Session{Hash: h.hs.ChannelBinding(), PeerStatic: h.hs.PeerStatic(), send: a, recv: b}
	if !h.initiator {
		s.send, s.recv = b, a
	}
	h.done = s
}

// Session is the finished handshake, or nil while messages are missing.
func (h *Handshake) Session() *Session { return h.done }

// Session is an encrypted channel. Seal and Open are each for one goroutine at a time.
type Session struct {
	Hash       []byte // h in WATCH.md
	PeerStatic []byte
	send, recv *noise.CipherState
}

// Seal encrypts one inner frame.
func (s *Session) Seal(inner []byte) ([]byte, error) {
	if len(inner) > MaxInner {
		return nil, errors.New("the inner frame is too large")
	}
	m, err := s.send.Encrypt(nil, nil, inner)
	if err != nil {
		return nil, ErrHandshake
	}
	return m, nil
}

// Open decrypts one inner frame.
func (s *Session) Open(m []byte) ([]byte, error) {
	if len(m) > MaxFrame {
		return nil, ErrHandshake
	}
	inner, err := s.recv.Decrypt(nil, nil, m)
	if err != nil || len(inner) > MaxInner {
		return nil, ErrHandshake
	}
	return inner, nil
}

// Kinds of the binary frames between the connector and the relay.
const (
	HeadOpen   = 1
	HeadData   = 2
	HeadClose  = 3
	HeadProven = 4
	HeadSize   = 5
)

// Pack puts the head on a payload.
func Pack(kind byte, channel uint32, payload []byte) []byte {
	b := make([]byte, HeadSize, HeadSize+len(payload))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:], channel)
	return append(b, payload...)
}

// Unpack takes the head off. The payload is a part of raw.
func Unpack(raw []byte) (kind byte, channel uint32, payload []byte, ok bool) {
	if len(raw) < HeadSize || len(raw) > HeadSize+MaxFrame {
		return 0, 0, nil, false
	}
	channel = binary.BigEndian.Uint32(raw[1:])
	return raw[0], channel, raw[HeadSize:], channel != 0
}
