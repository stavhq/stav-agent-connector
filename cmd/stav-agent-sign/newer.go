package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// newer refuses a bundle that is not newer than the published one, or that forgets a withdrawal: a
// connector that is installed later never saw the old list. A published file that no reader takes
// protects nothing, so it is never a reason to refuse: the new bundle repairs it. An expired one
// still counts. Lines that start with "warning:" need a person's eyes.
func newer(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("newer", stderr)
	var rootFlags listFlag
	fs.Var(&rootFlags, "root", "root public key, base64 (repeat for more than one; default: the compiled root)")
	newPath := fs.String("new", "", "the new bundle")
	oldPath := fs.String("published", "", "the published bundle; a missing file is no bundle")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *newPath == "" || *oldPath == "" {
		return errors.New("-new and -published are required")
	}
	roots, err := trust.RootKeys()
	if len(rootFlags) > 0 {
		roots, err = parseRoots(rootFlags)
	}
	if err != nil {
		return err
	}

	raw, err := os.ReadFile(*newPath)
	if err != nil {
		return err
	}
	published, err := os.ReadFile(*oldPath)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stdout, "warning: no bundle is published yet")
		return nil
	}
	if err != nil {
		return err
	}
	old, err := verifyWhenIssued(published, roots, nil)
	if err != nil {
		fmt.Fprintf(stdout, "warning: the published file is not a good bundle (%v): no reader takes it, and the new one replaces it\n", err)
		return nil
	}
	gone := map[string]string{}
	for _, v := range old.Revocation.Withdrawn {
		gone[v] = ""
	}
	b, err := verifyWhenIssued(raw, roots, gone)
	if err != nil {
		return fmt.Errorf("the new bundle does not verify: %w", err)
	}

	if b.KeyList.Seq < old.KeyList.Seq || b.KeyList.Seq == old.KeyList.Seq && b.Revocation.Seq <= old.Revocation.Seq {
		return fmt.Errorf("the new lists (key list %d, revocation list %d) are not newer than the published ones (%d, %d)",
			b.KeyList.Seq, b.Revocation.Seq, old.KeyList.Seq, old.Revocation.Seq)
	}
	for _, v := range old.Revocation.Withdrawn {
		if slices.Contains(b.Revocation.Withdrawn, v) {
			continue
		}
		// A leaked revocation key can withdraw a version nobody signed. withdrawn.json cannot name
		// that one, and the new key list that replaces the key must still go out.
		if errors.Is(b.Definitions[v], trust.ErrMissing) {
			if b.KeyList.Seq == old.KeyList.Seq {
				return fmt.Errorf("%q was withdrawn and has no definition file. If its file was removed, put it back, and the version in withdrawn.json. If it never had one, the revocation key has leaked: replace it with a new key list", v)
			}
			fmt.Fprintf(stdout, "warning: %q was withdrawn under the old key list and has no definition: never use that version\n", v)
			continue
		}
		return fmt.Errorf("%q was withdrawn and is not in the new list. A withdrawal is for good: put it back in withdrawn.json", v)
	}
	fmt.Fprintf(stdout, "newer: key list %d, revocation list %d; published %d, %d\n",
		b.KeyList.Seq, b.Revocation.Seq, old.KeyList.Seq, old.Revocation.Seq)
	return nil
}

// verifyWhenIssued checks a bundle as a reader did at the time its revocation list was issued.
func verifyWhenIssued(raw []byte, roots []ed25519.PublicKey, known map[string]string) (*trust.Bundle, error) {
	var outer struct {
		Revocation string `json:"revocation"`
	}
	if json.Unmarshal(raw, &outer) != nil {
		return nil, trust.ErrBadBundle
	}
	e, err := trust.ParseEnvelope([]byte(outer.Revocation))
	if err != nil {
		return nil, err
	}
	r, err := trust.ParseRevocationPayload(e.Payload)
	if err != nil {
		return nil, err
	}
	return trust.VerifyBundle(raw, roots, r.IssuedAt, nil, nil, known)
}
