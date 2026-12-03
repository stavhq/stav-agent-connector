//go:build release

package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stavhq/stav-agent-connector/definitions"
	"github.com/stavhq/stav-agent-connector/internal/testkeys"
)

// A release build must carry the real root key. This test fails while the placeholder is
// compiled in, by design: run `go test -tags release ./internal/trust` before tagging a release.
func TestReleaseHasRealRootKeys(t *testing.T) {
	for _, s := range compiledRoots {
		if s == RootPlaceholder {
			t.Fatal("the root key is still the placeholder")
		}
	}
	keys, err := RootKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 {
		t.Fatal("no root keys")
	}
	// A test key's seed is public (testkeys), so anyone can sign with it. None may be a root.
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		TestKeys map[string]struct {
			PublicKey string `json:"public_key"`
		} `json:"test_keys"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors.TestKeys) == 0 {
		t.Fatalf("cannot read the test keys from trust.json: %v", err)
	}
	test := map[string]string{}
	for label, k := range vectors.TestKeys {
		test[k.PublicKey] = label
		if got := base64.StdEncoding.EncodeToString(testkeys.Public(label)); got != k.PublicKey {
			t.Fatalf("test key %q in trust.json is not testkeys.Public(%q)", label, label)
		}
	}
	for _, s := range compiledRoots {
		if label, ok := test[s]; ok {
			t.Fatalf("a compiled root is the public test key %q: its seed is public", label)
		}
	}
}

// The signed files in this repository must be good under the compiled root: the signing job and
// every connector read them.
func TestReleaseSignedFiles(t *testing.T) {
	roots, err := RootKeys()
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "signed", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	keys, err := VerifyKeyList(read("keylist.json"), roots, nil)
	if err != nil {
		t.Fatal("keylist.json: ", err)
	}
	for _, k := range keys.Keys {
		if isTestKey(k.PublicKey) {
			t.Fatalf("release key %s is a test key", k.ID)
		}
	}
	d, err := VerifyDefinition(read("definition-1.json"), keys, &Revocation{}, "1")
	if err != nil {
		t.Fatal("definition-1.json: ", err)
	}
	sum := sha256.Sum256(definitions.V1)
	if d.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("definition-1.json is not definitions/v1.json")
	}
	var withdrawn []string
	if err := json.Unmarshal(read("withdrawn.json"), &withdrawn); err != nil {
		t.Fatal("withdrawn.json: ", err)
	}
}

func isTestKey(k ed25519.PublicKey) bool {
	for _, label := range []string{"root", "root-other", "definition", "revocation"} {
		if k.Equal(testkeys.Public(label)) {
			return true
		}
	}
	return false
}
