package state

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// The files of watching (WATCH.md). The service and the `pair` and `devices` commands both write
// them, each change under the lock.

const (
	lockWait = 5 * time.Second

	// MaxDevices is how many computers may be paired.
	MaxDevices = 50
	// PairingTime is how long a pairing code is valid.
	PairingTime = 10 * time.Minute
)

var (
	// ErrTooManyDevices: MaxDevices computers are paired.
	ErrTooManyDevices = errors.New("too many computers are paired: remove one first")
	// ErrNewEnrolment: the connector was enrolled again while a computer was being paired.
	ErrNewEnrolment = errors.New("the connector was enrolled again")
)

// Device is a paired computer.
type Device struct {
	PublicKey string `json:"public_key"` // X25519, base64
	UserID    string `json:"user_id"`
	Name      string `json:"name"` // as the computer gave it: clean it before a terminal shows it
	CanAnswer bool   `json:"can_answer"`
	PairedAt  int64  `json:"paired_at"`
	// Pairing is the id of the pairing code that was used, for the `pair` command that waits for it.
	Pairing string             `json:"pairing"`
	Passkey passkey.Credential `json:"passkey"`
}

// ID is the connector's own id of the computer. Stav has another one.
func (v Device) ID() string { return passkey.Fingerprint([]byte(v.PublicKey)) }

func (v Device) ok() bool {
	b, err := base64.StdEncoding.DecodeString(v.PublicKey)
	return err == nil && len(b) == watchwire.KeySize && base64.StdEncoding.EncodeToString(b) == v.PublicKey &&
		watchwire.UserIDOK(v.UserID) && v.Passkey.ID != "" && v.Passkey.PublicKey != ""
}

type devicesFile struct {
	Devices []Device `json:"devices"`
}

// Devices reads the paired computers. With an error nobody may watch.
func (d *Dir) Devices() ([]Device, error) {
	raw, err := d.read(DevicesFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f devicesFile
	tree, err := strictjson.Parse(raw)
	if err == nil {
		err = strictjson.Decode(tree, &f)
	}
	seen := map[string]bool{}
	for _, v := range f.Devices {
		if !v.ok() || seen[v.PublicKey] {
			err = errors.New("a computer in it is not valid")
		}
		seen[v.PublicKey] = true
	}
	if err != nil || len(f.Devices) > MaxDevices {
		return nil, fmt.Errorf("%s is not a valid list of computers: pair them again after you remove this file", filepath.Join(d.Path, DevicesFile))
	}
	return f.Devices, nil
}

func (d *Dir) writeDevices(list []Device) error {
	if list == nil {
		list = []Device{}
	}
	b, err := json.Marshal(devicesFile{list})
	if err != nil {
		return err
	}
	return d.write(DevicesFile, append(b, '\n'))
}

// AddDevice stores a computer. One with the same key is replaced. connector is the private key the
// handshake used: a new enrolment makes a new one, and then the pairing is void.
func (d *Dir) AddDevice(v Device, connector []byte) error {
	if !v.ok() {
		return errors.New("the computer is not valid")
	}
	unlock, err := d.lock()
	if err != nil {
		return err
	}
	defer unlock()
	now, err := d.readWatchKey()
	if errors.Is(err, fs.ErrNotExist) || err == nil && subtle.ConstantTimeCompare(now, connector) != 1 {
		return ErrNewEnrolment
	}
	if err != nil {
		return err
	}
	list, err := d.Devices()
	if err != nil {
		return err
	}
	for i := range list {
		if list[i].PublicKey == v.PublicKey {
			list[i] = v
			return d.writeDevices(list)
		}
	}
	if len(list) >= MaxDevices {
		return ErrTooManyDevices
	}
	return d.writeDevices(append(list, v))
}

// RemoveDevice removes the computer with the id. It reports whether there was one.
func (d *Dir) RemoveDevice(id string) (Device, bool, error) {
	unlock, err := d.lock()
	if err != nil {
		return Device{}, false, err
	}
	defer unlock()
	list, err := d.Devices()
	if err != nil {
		return Device{}, false, err
	}
	for i, v := range list {
		if v.ID() == id {
			return v, true, d.writeDevices(append(list[:i:i], list[i+1:]...))
		}
	}
	return Device{}, false, nil
}

// --- the connector's X25519 key ---

func (d *Dir) readWatchKey() ([]byte, error) {
	raw, err := d.read(WatchKeyFile)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSuffix(string(raw), "\n")
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != watchwire.KeySize || base64.StdEncoding.EncodeToString(b) != s {
		return nil, fmt.Errorf("%s: not a 32-byte key in base64", filepath.Join(d.Path, WatchKeyFile))
	}
	return b, nil
}

// WatchKey reads the connector's X25519 key and makes it the first time.
func (d *Dir) WatchKey() (watchwire.Key, error) {
	b, err := d.readWatchKey()
	if errors.Is(err, fs.ErrNotExist) {
		b, err = d.newWatchKey()
	}
	if err != nil {
		return watchwire.Key{}, err
	}
	return watchwire.KeyFrom(b)
}

func (d *Dir) newWatchKey() ([]byte, error) {
	unlock, err := d.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if b, err := d.readWatchKey(); !errors.Is(err, fs.ErrNotExist) {
		return b, err // another process was first
	}
	b := make([]byte, watchwire.KeySize)
	rand.Read(b) // never fails (crypto/rand)
	return b, d.write(WatchKeyFile, []byte(base64.StdEncoding.EncodeToString(b)+"\n"))
}

// --- the pairing code ---

// Pairing is what is kept of a pairing code: the key made from it, never the code.
type Pairing struct {
	PSK       []byte
	ExpiresAt int64
	CanAnswer bool
}

// ID names the pairing in devices.json. It says nothing about the key.
func (p Pairing) ID() string {
	sum := sha256.Sum256(append([]byte("stav-agent-pairing-id\x00"), p.PSK...))
	return hex.EncodeToString(sum[:8])
}

func (p Pairing) valid(now time.Time) bool {
	left := p.ExpiresAt - now.Unix()
	return left > 0 && left <= int64((PairingTime+time.Minute)/time.Second) // a clock may be set back a little
}

type pairingFile struct {
	PSK       string `json:"psk"`
	ExpiresAt int64  `json:"expires_at"`
	CanAnswer bool   `json:"can_answer"`
}

// Pairing reads the pairing that is valid now; nil when there is none.
func (d *Dir) Pairing(now time.Time) (*Pairing, error) {
	raw, err := d.read(PairingFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f pairingFile
	var psk []byte
	tree, err := strictjson.Parse(raw)
	if err == nil {
		err = strictjson.Decode(tree, &f)
	}
	if err == nil {
		psk, err = base64.StdEncoding.DecodeString(f.PSK)
	}
	if err != nil || len(psk) != watchwire.KeySize {
		return nil, fmt.Errorf("%s is not a valid pairing file", filepath.Join(d.Path, PairingFile))
	}
	p := Pairing{psk, f.ExpiresAt, f.CanAnswer}
	if !p.valid(now) {
		return nil, nil
	}
	return &p, nil
}

// NewPairing stores the key of a new code. An older code no longer works.
func (d *Dir) NewPairing(code string, canAnswer bool, now time.Time) (Pairing, error) {
	p := Pairing{watchwire.PSK(code), now.Add(PairingTime).Unix(), canAnswer}
	b, err := json.Marshal(pairingFile{base64.StdEncoding.EncodeToString(p.PSK), p.ExpiresAt, p.CanAnswer})
	if err != nil {
		return p, err
	}
	unlock, err := d.lock()
	if err != nil {
		return p, err
	}
	defer unlock()
	return p, d.write(PairingFile, append(b, '\n'))
}

// UsePairing uses the code up. It is true once, and only while the code is valid.
func (d *Dir) UsePairing(p Pairing, now time.Time) (bool, error) {
	unlock, err := d.lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	got, err := d.Pairing(now)
	if err != nil || got == nil || !bytes.Equal(got.PSK, p.PSK) {
		return false, err
	}
	return true, d.remove(PairingFile)
}

// CleanPairing removes a pairing file whose code no longer works, also a broken one.
func (d *Dir) CleanPairing(now time.Time) error {
	if _, err := d.read(PairingFile); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	unlock, err := d.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if p, _ := d.Pairing(now); p != nil {
		return nil
	}
	return d.remove(PairingFile)
}

// forgetWatch removes what an earlier enrolment paired. The caller holds no lock.
func (d *Dir) forgetWatch() error {
	unlock, err := d.lock()
	if err != nil {
		return err
	}
	defer unlock()
	for _, f := range []string{DevicesFile, PairingFile, WatchKeyFile} {
		if err := d.remove(f); err != nil {
			return err
		}
	}
	return nil
}
