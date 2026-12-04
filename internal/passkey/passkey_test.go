package passkey_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/passkey"
)

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/watch.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Fingerprints []struct {
			PublicKey   string `json:"public_key"`
			Fingerprint string
		}
		Passkeys []struct {
			Name, Mode, Origin, H, Number, Challenge string
			Stored                                   passkey.Credential
			Answer                                   passkey.Answer
			OK                                       bool
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Passkeys) < 20 || len(f.Fingerprints) != 3 {
		t.Fatalf("%d passkeys, %d fingerprints", len(f.Passkeys), len(f.Fingerprints))
	}
	for _, p := range f.Fingerprints {
		der, err := base64.RawURLEncoding.DecodeString(p.PublicKey)
		if got := passkey.Fingerprint(der); err != nil || got != p.Fingerprint {
			t.Errorf("fingerprint %q, want %q", got, p.Fingerprint)
		}
	}
	for _, c := range f.Passkeys {
		site, err := passkey.NewSite(c.Origin)
		if err != nil {
			t.Fatal(err)
		}
		challenge, err := hex.DecodeString(c.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		if c.Mode == "pair" {
			_, err = site.CheckPair(challenge, c.Answer)
		} else {
			err = site.CheckWatch(challenge, c.Stored, c.Answer)
		}
		if (err == nil) != c.OK {
			t.Errorf("%s: %v, want ok=%v", c.Name, err, c.OK)
		}
	}
}

func TestSite(t *testing.T) {
	for _, bad := range []string{"", "stav.ai", "http://stav.ai", "https://stav.ai/", "https://stav.ai/app", "https://u@stav.ai", "https://stav.ai?x", "https://"} {
		if _, err := passkey.NewSite(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	for _, good := range []string{"https://stav.ai", "https://portal.example:8443"} {
		if _, err := passkey.NewSite(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
}
