// Command stav-agent-sign makes and checks the signed documents of PROTOCOL.md § Signing.
//
//	stav-agent-sign keygen -out <seed file>
//	stav-agent-sign sign-keylist    -key <seed file> -in <payload> -out <envelope>
//	stav-agent-sign sign-definition -key <seed file> -key-id <id> -in <payload> -out <envelope>
//	stav-agent-sign sign-revocation -key <seed file> -key-id <id> -in <payload> -out <envelope>
//	stav-agent-sign verify -root <public key> -keylist <envelope> -revocation <envelope>
//	                       -definition <envelope> [-version 1] [-now YYYY-MM-DDTHH:MM:SSZ]
//	stav-agent-sign bundle -signed <directory> -key <seed file> -out <bundle> [-root <public key>]
//	                       [-now YYYY-MM-DDTHH:MM:SSZ]
//	stav-agent-sign newer  -new <bundle> -published <bundle> [-root <public key>]
//
// A seed file holds the 32-byte Ed25519 seed in standard base64. The tool never prints a private
// key or a seed. Keep seed files off this repository: real keys are never committed.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  stav-agent-sign keygen -out <seed file>
  stav-agent-sign sign-keylist    -key <seed file> [-key-id root] -in <payload> -out <envelope>
  stav-agent-sign sign-definition -key <seed file> -key-id <id> -in <payload> -out <envelope>
  stav-agent-sign sign-revocation -key <seed file> -key-id <id> -in <payload> -out <envelope>
  stav-agent-sign verify -root <public key base64> [-root ...] -keylist <envelope>
                         -revocation <envelope> -definition <envelope>
                         [-version 1] [-now YYYY-MM-DDTHH:MM:SSZ]
  stav-agent-sign bundle -signed <directory> -key <seed file> -out <bundle>
                         [-root <public key base64> ...] [-now YYYY-MM-DDTHH:MM:SSZ]
  stav-agent-sign newer  -new <bundle> -published <bundle> [-root <public key base64> ...]
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout, stderr)
	case "sign-keylist":
		err = sign(args[1:], trust.ContextKeyList, stdout, stderr)
	case "sign-definition":
		err = sign(args[1:], trust.ContextDefinition, stdout, stderr)
	case "sign-revocation":
		err = sign(args[1:], trust.ContextRevocation, stdout, stderr)
	case "verify":
		err = verify(args[1:], stdout, stderr)
	case "bundle":
		err = bundle(args[1:], stdout, stderr)
	case "newer":
		err = newer(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "stav-agent-sign %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

// writeNew writes data to path, refusing to replace a file that exists.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func keygen(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("keygen", stderr)
	out := fs.String("out", "", "file to write the new seed to (mode 0600, never overwritten)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	if err := writeNew(*out, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return err
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	clear(seed)
	fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(pub))
	return nil
}

// readSeed reads a seed file: 32 bytes in canonical standard base64, one optional line break.
func readSeed(path string, stderr io.Writer) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// Windows reports every file as 0666, so the check means nothing there.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users (mode %o): run chmod 600 on it first", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, ok := trust.DecodeBase64(strings.TrimSuffix(string(raw), "\n"))
	if !ok || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: not a 32-byte seed in base64", path)
	}
	key := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	return key, nil
}

// checkPayload refuses a payload that the verifier would refuse at step 5, so nothing broken is
// ever signed.
func checkPayload(context string, payload []byte) error {
	switch context {
	case trust.ContextKeyList:
		_, err := trust.ParseKeyListPayload(payload)
		return err
	case trust.ContextRevocation:
		_, err := trust.ParseRevocationPayload(payload)
		return err
	case trust.ContextDefinition:
		if _, err := trust.ParseDefinitionPayload(payload); err != nil {
			return err
		}
		_, err := definition.Parse(payload)
		return err
	}
	return errors.New("unknown context")
}

func sign(args []string, context string, stdout, stderr io.Writer) error {
	fs := newFlags("sign", stderr)
	keyPath := fs.String("key", "", "seed file of the signing key")
	keyID := fs.String("key-id", "", "key id the envelope names")
	in := fs.String("in", "", "payload file, signed byte for byte")
	out := fs.String("out", "", "envelope file to write (never overwritten)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if context == trust.ContextKeyList {
		if *keyID == "" {
			*keyID = trust.RootKeyID
		}
		if *keyID != trust.RootKeyID {
			return errors.New("a key list is always signed as key id root")
		}
	}
	if *keyPath == "" || *keyID == "" || *in == "" || *out == "" {
		return errors.New("-key, -key-id, -in and -out are required")
	}
	if context != trust.ContextKeyList && (*keyID == trust.RootKeyID || !trust.KeyIDOK(*keyID)) {
		return fmt.Errorf("bad key id %q", *keyID)
	}
	payload, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	if err := checkPayload(context, payload); err != nil {
		return fmt.Errorf("%s: payload refused: %v", *in, err)
	}
	priv, err := readSeed(*keyPath, stderr)
	if err != nil {
		return err
	}
	env := trust.Sign(context, *keyID, priv, payload)
	clear(priv)
	if err := writeNew(*out, append(env, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed %s as %s: %s\n", context, *keyID, *out)
	return nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func parseRoots(roots listFlag) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, r := range roots {
		b, ok := trust.DecodeBase64(r)
		if !ok || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("-root %q is not a 32-byte public key in base64", r)
		}
		out = append(out, ed25519.PublicKey(b))
	}
	return out, nil
}

func parseNow(s string) (time.Time, error) {
	if s == "" {
		return time.Now().UTC().Truncate(time.Second), nil
	}
	t, ok := trust.ParseTime(s)
	if !ok {
		return time.Time{}, errors.New("-now must be YYYY-MM-DDTHH:MM:SSZ")
	}
	return t, nil
}

func verify(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("verify", stderr)
	var roots listFlag
	fs.Var(&roots, "root", "root public key, base64 (repeat for more than one)")
	klPath := fs.String("keylist", "", "key list envelope")
	revPath := fs.String("revocation", "", "revocation list envelope")
	defPath := fs.String("definition", "", "definition envelope")
	version := fs.String("version", "1", "the version the definition is offered as")
	nowFlag := fs.String("now", "", "the time to check expiry against (default: now)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if len(roots) == 0 || *klPath == "" || *revPath == "" || *defPath == "" {
		return errors.New("-root, -keylist, -revocation and -definition are required")
	}
	rootKeys, err := parseRoots(roots)
	if err != nil {
		return err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return err
	}
	read := func(p string) ([]byte, error) { return os.ReadFile(p) }
	klEnv, err := read(*klPath)
	if err != nil {
		return err
	}
	revEnv, err := read(*revPath)
	if err != nil {
		return err
	}
	defEnv, err := read(*defPath)
	if err != nil {
		return err
	}
	kl, err := trust.VerifyKeyList(klEnv, rootKeys, nil)
	if err != nil {
		return fmt.Errorf("key list: %w", err)
	}
	fmt.Fprintf(stdout, "key list: ok, seq %d, %d keys, sha256 %s\n", kl.Seq, len(kl.Keys), kl.PayloadSHA256)
	rev, err := trust.VerifyRevocation(revEnv, kl, now, nil)
	if err != nil {
		return fmt.Errorf("revocation list: %w", err)
	}
	fmt.Fprintf(stdout, "revocation list: ok, seq %d, expires %s, withdrawn %v\n", rev.Seq, rev.ExpiresAt.Format(trust.TimeLayout), rev.Withdrawn)
	d, err := trust.VerifyDefinition(defEnv, kl, rev, *version)
	if err != nil {
		return fmt.Errorf("definition: %w", err)
	}
	fmt.Fprintf(stdout, "definition: ok, version %s, sha256 %s\n", d.Version, d.SHA256)
	return nil
}
