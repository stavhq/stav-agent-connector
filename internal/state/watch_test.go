//go:build unix

package state

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

func device(name string) Device {
	return Device{PublicKey: base64.StdEncoding.EncodeToString(watchwire.NewKey().Public), UserID: "auth0|kari", Name: name,
		PairedAt: 1796371200, Pairing: "0123456789abcdef", Passkey: passkey.Credential{ID: "aWQ", Alg: passkey.ES256, PublicKey: "a2V5"}}
}

func private(t *testing.T, d *Dir) []byte {
	t.Helper()
	k, err := d.WatchKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.Private
}

func TestDevices(t *testing.T) {
	d := enrolled(t)
	key := private(t, d)
	if again := private(t, d); string(again) != string(key) {
		t.Fatal("the key changed")
	}
	a, b := device("a\x1b[2J"), device("b")
	for _, v := range []Device{a, b} {
		if err := d.AddDevice(v, key); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{DevicesFile, WatchKeyFile} {
		if info, err := os.Stat(filepath.Join(d.Path, f)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal(f, err)
		}
	}
	b.CanAnswer = true // paired again with the same key
	if err := d.AddDevice(b, key); err != nil {
		t.Fatal(err)
	}
	if list, err := d.Devices(); err != nil || len(list) != 2 || list[0] != a || list[1] != b || a.ID() == b.ID() {
		t.Fatal(list, err)
	}
	if _, ok, err := d.RemoveDevice("NOTTHERE00"); ok || err != nil {
		t.Fatal(ok, err)
	}
	if got, ok, err := d.RemoveDevice(a.ID()); !ok || err != nil || got != a {
		t.Fatal(got, ok, err)
	}
	if list, err := d.Devices(); err != nil || len(list) != 1 || list[0] != b {
		t.Fatal(list, err)
	}
	if d.AddDevice(Device{Name: "no key"}, key) == nil {
		t.Fatal("a computer without a key was stored")
	}
}

// The file of a full list with the longest values must still be readable.
func TestFullList(t *testing.T) {
	d := enrolled(t)
	key := private(t, d)
	for range MaxDevices {
		v := device(strings.Repeat("\x01", 64))
		v.UserID = strings.Repeat("<", 128)
		v.Passkey = passkey.Credential{ID: strings.Repeat("a", 1364), Alg: passkey.RS256, PublicKey: strings.Repeat("a", 1366)}
		if err := d.AddDevice(v, key); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.AddDevice(device("x"), key); !errors.Is(err, ErrTooManyDevices) {
		t.Fatal(err)
	}
	if list, err := d.Devices(); err != nil || len(list) != MaxDevices {
		t.Fatal(len(list), err)
	}
}

func TestBadDevicesFile(t *testing.T) {
	d := enrolled(t)
	if list, err := d.Devices(); err != nil || list != nil {
		t.Fatal("no file is an empty list", err)
	}
	key := private(t, d)
	if err := d.AddDevice(device("a"), key); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d.Path, DevicesFile)
	good, _ := os.ReadFile(p)
	one := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(string(good)), `{"devices":[`), `]}`)
	for name, text := range map[string]string{
		"empty": "", "cut": string(good[:40]), "null": "null", "no list": "{}",
		"extra key":   strings.Replace(string(good), `"name"`, `"more":1,"name"`, 1),
		"same twice":  `{"devices":[` + one + `,` + one + `]}`,
		"no user":     strings.Replace(string(good), "auth0|kari", "", 1),
		"no passkey":  strings.Replace(string(good), `"aWQ"`, `""`, 1),
		"too large":   string(good) + strings.Repeat(" ", maxDevicesFile),
		"a loose key": strings.Replace(string(good), `"public_key":"`, `"public_key":" `, 1),
	} {
		os.WriteFile(p, []byte(text), 0o600)
		if list, err := d.Devices(); err == nil || list != nil {
			t.Errorf("%s: %v %v", name, list, err)
		}
		if d.AddDevice(device("b"), key) == nil {
			t.Errorf("%s: a computer was added to it", name)
		}
	}
	os.WriteFile(p, good, 0o600)
	os.Chmod(p, 0o644)
	if _, err := d.Devices(); err == nil {
		t.Error("a file others can read was taken")
	}
}

func TestPairingFile(t *testing.T) {
	d := enrolled(t)
	now := time.Now()
	code := watchwire.NewCode()
	p, err := d.NewPairing(code, true, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(d.Path, PairingFile))
	if strings.Contains(string(raw), code) || strings.Contains(string(raw), p.ID()) {
		t.Fatal("the file holds more than the key")
	}
	got, err := d.Pairing(now)
	if err != nil || string(got.PSK) != string(watchwire.PSK(code)) || !got.CanAnswer || got.ID() != p.ID() {
		t.Fatal(got, err)
	}
	if got, _ := d.Pairing(now.Add(PairingTime)); got != nil {
		t.Fatal("valid after its time")
	}
	if ok, _ := d.UsePairing(p, now.Add(PairingTime)); ok {
		t.Fatal("used after its time")
	}
	if err := d.CleanPairing(now); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.UsePairing(Pairing{PSK: watchwire.PSK(watchwire.NewCode())}, now); ok {
		t.Fatal("another code was used")
	}
	if ok, err := d.UsePairing(p, now); !ok || err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.UsePairing(p, now); ok {
		t.Fatal("used twice")
	}
	old, _ := d.NewPairing(watchwire.NewCode(), false, now)
	if _, err := d.NewPairing(watchwire.NewCode(), false, now); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.UsePairing(old, now); ok {
		t.Fatal("an older code still works")
	}
	for _, text := range []string{"", `{"psk":"","expires_at":1,"can_answer":false}`} {
		os.WriteFile(filepath.Join(d.Path, PairingFile), []byte(text), 0o600)
		if p, err := d.Pairing(now); p != nil || err == nil {
			t.Fatal("a broken file was taken")
		}
		if err := d.CleanPairing(now); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(d.Path, PairingFile)); !os.IsNotExist(err) {
			t.Fatal("a broken file stays")
		}
	}
}

func TestNewEnrolmentForgetsComputers(t *testing.T) {
	d := enrolled(t)
	key := private(t, d)
	if err := d.AddDevice(device("a"), key); err != nil {
		t.Fatal(err)
	}
	if _, err := d.NewPairing(watchwire.NewCode(), false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.NewPendingKey(); err != nil {
		t.Fatal(err)
	}
	if err := d.CommitEnrolment(testAgent, testKey); err != nil {
		t.Fatal(err)
	}
	if list, err := d.Devices(); err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	if p, err := d.Pairing(time.Now()); p != nil || err != nil {
		t.Fatal("the code still works", err)
	}
	// A pairing that was under way belongs to the old enrolment.
	if err := d.AddDevice(device("b"), key); !errors.Is(err, ErrNewEnrolment) {
		t.Fatal(err)
	}
	if string(private(t, d)) == string(key) {
		t.Fatal("the key is the old one")
	}
	if err := d.AddDevice(device("b"), key); !errors.Is(err, ErrNewEnrolment) {
		t.Fatal(err)
	}
}

// Writers at the same time lose nothing, and a lock that is held for long is an error.
func TestLock(t *testing.T) {
	d := enrolled(t)
	key := private(t, d)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			other, err := Open(d.Path)
			if err == nil {
				err = other.AddDevice(device(fmt.Sprint(i)), key)
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if list, err := d.Devices(); err != nil || len(list) != 20 {
		t.Fatal(len(list), err)
	}
	f, err := os.Open(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.RemoveDevice("x"); err == nil {
		t.Fatal("the lock was not asked for")
	}
}
