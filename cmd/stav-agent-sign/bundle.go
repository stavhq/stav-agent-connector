package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// listLifetime is how long a revocation list is valid. Without a new one agents go offline after it.
const listLifetime = 14 * 24 * time.Hour

var definitionFile = regexp.MustCompile(`^definition-([0-9]{1,16})\.json$`)

// bundle signs the next revocation list and writes the one file with every signed document. It reads
// only a directory kept in git, never the bundle published before, so an expired list, a replaced
// key and a first run all take the same path:
//
//	keylist.json        the key list envelope
//	definition-<n>.json each definition envelope; kept also after a withdrawal
//	withdrawn.json      the withdrawn versions, a list of strings
func bundle(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("bundle", stderr)
	var rootFlags listFlag
	fs.Var(&rootFlags, "root", "root public key, base64 (repeat for more than one; default: the compiled root)")
	dir := fs.String("signed", "", "directory with keylist.json, definition-<n>.json and withdrawn.json")
	keyPath := fs.String("key", "", "seed file of a revocation key in the key list")
	out := fs.String("out", "", "bundle file to write (never overwritten)")
	nowFlag := fs.String("now", "", "the time of signing (default: now)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *dir == "" || *keyPath == "" || *out == "" {
		return errors.New("-signed, -key and -out are required")
	}
	roots, err := trust.RootKeys()
	if len(rootFlags) > 0 {
		roots, err = parseRoots(rootFlags)
	}
	if err != nil {
		return err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return err
	}

	klEnv, err := os.ReadFile(filepath.Join(*dir, "keylist.json"))
	if err != nil {
		return err
	}
	keys, err := trust.VerifyKeyList(klEnv, roots, nil)
	if err != nil {
		return fmt.Errorf("keylist.json: %w", err)
	}
	defs, err := readDefinitions(*dir)
	if err != nil {
		return err
	}
	withdrawn, err := readWithdrawn(filepath.Join(*dir, "withdrawn.json"), defs)
	if err != nil {
		return err
	}

	priv, err := readSeed(*keyPath, stderr)
	if err != nil {
		return err
	}
	defer clear(priv)
	keyID, err := revocationKeyID(keys, priv)
	if err != nil {
		return err
	}
	// The sequence only has to rise under one key list. Seconds do that with nothing to remember.
	payload, err := json.Marshal(struct {
		Format    string   `json:"format"`
		Seq       int64    `json:"seq"`
		IssuedAt  string   `json:"issued_at"`
		ExpiresAt string   `json:"expires_at"`
		Withdrawn []string `json:"withdrawn"`
	}{"stav-agent-revocation", now.Unix(), now.Format(trust.TimeLayout), now.Add(listLifetime).Format(trust.TimeLayout), withdrawn})
	if err != nil {
		return err
	}
	if err := checkPayload(trust.ContextRevocation, payload); err != nil {
		return fmt.Errorf("the new revocation list: %w", err)
	}
	raw := trust.BuildBundle(klEnv, trust.Sign(trust.ContextRevocation, keyID, priv, payload), defs)

	if err := checkBundle(raw, roots, now, defs); err != nil {
		return err
	}
	if err := writeNew(*out, raw, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "bundle: key list %d, revocation list %d signed as %s, expires %s, withdrawn %v, definitions %d: %s\n",
		keys.Seq, now.Unix(), keyID, now.Add(listLifetime).Format(trust.TimeLayout), withdrawn, len(defs), *out)
	return nil
}

func readDefinitions(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	defs := map[string][]byte{}
	for _, e := range entries {
		if m := definitionFile.FindStringSubmatch(e.Name()); m != nil {
			if defs[m[1]], err = os.ReadFile(filepath.Join(dir, e.Name())); err != nil {
				return nil, err
			}
		}
	}
	return defs, nil
}

// readWithdrawn reads the withdrawn versions. A version with no signed definition is a typing error:
// the list would be signed and would stop nothing.
func readWithdrawn(path string, defs map[string][]byte) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	tree, err := strictjson.Parse(raw)
	items, ok := tree.([]any)
	if err != nil || !ok {
		return nil, fmt.Errorf("%s is not a JSON list", path)
	}
	out := []string{}
	for _, item := range items {
		v, ok := item.(string)
		if !ok || slices.Contains(out, v) {
			return nil, fmt.Errorf("%s: each version is a string, once", path)
		}
		if _, ok := defs[v]; !ok {
			return nil, fmt.Errorf("%s withdraws %q, but there is no definition-%s.json", path, v, v)
		}
		out = append(out, v)
	}
	return out, nil
}

func revocationKeyID(keys *trust.KeyList, priv ed25519.PrivateKey) (string, error) {
	for _, k := range keys.Keys {
		if k.Role == trust.RoleRevocation && k.PublicKey.Equal(priv.Public()) {
			return k.ID, nil
		}
	}
	return "", errors.New("the signing key is not a revocation key in keylist.json")
}

// checkBundle reads the new bundle as a connector would, and is stricter: every definition in it must
// be good or withdrawn, and the one this code was built with must be there.
func checkBundle(raw []byte, roots []ed25519.PublicKey, now time.Time, defs map[string][]byte) error {
	v1, err := definition.V1()
	if err != nil {
		return err
	}
	known := map[string]string{v1.Version: v1.SHA256()}
	for version, env := range defs {
		if _, ok := known[version]; ok {
			continue
		}
		e, err := trust.ParseEnvelope(env)
		if err != nil {
			return fmt.Errorf("definition-%s.json: %w", version, err)
		}
		sum := sha256.Sum256(e.Payload)
		known[version] = hex.EncodeToString(sum[:])
	}
	b, err := trust.VerifyBundle(raw, roots, now, nil, nil, known)
	if err != nil {
		return fmt.Errorf("the new bundle does not verify: %w", err)
	}
	for version, err := range b.Definitions {
		if err != nil && !errors.Is(err, trust.ErrWithdrawn) {
			return fmt.Errorf("definition %s: %w", version, err)
		}
	}
	return nil
}
