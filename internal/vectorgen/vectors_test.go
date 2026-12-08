package vectorgen

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/screen"
)

var vectorsDir = filepath.Join("..", "..", "testdata", "vectors")

// TestVectorsUpToDate regenerates the files in memory and fails if the committed files differ.
// UPDATE_VECTORS=1 writes them instead.
func TestVectorsUpToDate(t *testing.T) {
	for name, gen := range map[string]func() ([]byte, error){"bits.json": Bits, "trust.json": Trust, "frames.json": Frames, "request.json": Request, "watch.json": Watch} {
		want, err := gen()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		again, err := gen()
		if err != nil || !bytes.Equal(want, again) {
			t.Fatalf("%s: generation is not deterministic", name)
		}
		path := filepath.Join(vectorsDir, name)
		if os.Getenv("UPDATE_VECTORS") == "1" {
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (regenerate with UPDATE_VECTORS=1 go test ./internal/vectorgen)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s differs from what the generator makes: regenerate with UPDATE_VECTORS=1 go test ./internal/vectorgen", name)
		}
	}
}

// TestBitsVectors runs every committed bits vector against the implementation.
func TestBitsVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "bits.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Definition string `json:"definition"`
		FormBits   []struct {
			Name      string           `json:"name"`
			Form      json.RawMessage  `json:"form"`
			CodeIndex *CodeIndexCounts `json:"code_index"`
			Bits      *int             `json:"bits"`
			Error     string           `json:"error"`
		} `json:"form_bits"`
		OutcomeAllowance []allowanceCase `json:"outcome_allowance"`
		HelloChangeBits  []helloCase     `json:"hello_change_bits"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	if f.Definition != def.Version {
		t.Fatalf("vectors are for definition %q", f.Definition)
	}
	if len(f.FormBits) == 0 || len(f.OutcomeAllowance) == 0 || len(f.HelloChangeBits) == 0 {
		t.Fatal("empty vector lists")
	}
	for _, c := range f.FormBits {
		var idx *bits.CodeCounts
		if c.CodeIndex != nil {
			idx = &bits.CodeCounts{Files: c.CodeIndex.Files, Symbols: c.CodeIndex.Symbols, Lines: c.CodeIndex.Lines}
		}
		form, err := bits.CheckForm(c.Form, def, idx)
		switch {
		case c.Error != "":
			if err == nil || err.Error() != c.Error {
				t.Errorf("%s: got %v, want %s", c.Name, err, c.Error)
			}
			if !errors.Is(err, bits.ErrFormInvalid) && !errors.Is(err, bits.ErrUnknownFieldType) {
				t.Errorf("%s: not one of the two refusal errors", c.Name)
			}
		case c.Bits != nil:
			if err != nil {
				t.Errorf("%s: %v", c.Name, err)
			} else if got := bits.FormBits(form); got != *c.Bits {
				t.Errorf("%s: %d bits, want %d", c.Name, got, *c.Bits)
			}
		default:
			t.Errorf("%s: neither bits nor error", c.Name)
		}
	}
	for _, c := range f.OutcomeAllowance {
		a, err := bits.OutcomeAllowance(def, c.MaxMinutes)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []struct {
			got  *big.Int
			want string
		}{{a.NEnd, c.Parts.NEnd}, {a.NCounters, c.Parts.NCounters}, {a.NTime, c.Parts.NTime},
			{a.NQueue, c.Parts.NQueue}, {a.NWaits, c.Parts.NWaits}} {
			if p.got.String() != p.want {
				t.Errorf("%s: part %s, want %s", c.Name, p.got, p.want)
			}
		}
		if a.Bits != c.Bits {
			t.Errorf("%s: %d bits, want %d", c.Name, a.Bits, c.Bits)
		}
	}
	for _, c := range f.HelloChangeBits {
		got, err := bits.HelloChangeBits(def, c.OfferedDefinitions)
		if err != nil || got != c.Bits {
			t.Errorf("%s: got %d %v, want %d", c.Name, got, err, c.Bits)
		}
	}
}

// TestTrustVectors runs every committed trust vector against the implementation.
func TestTrustVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f trustFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 || len(f.RootPublicKeys) == 0 {
		t.Fatal("empty vectors")
	}
	codes := map[string]bool{}
	for _, c := range f.Cases {
		got, err := RunTrustCase(c, f.RootPublicKeys)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if !expectEqual(got, c.Expect) {
			t.Errorf("%s: got %+v, want %+v", c.Name, got, c.Expect)
		}
		if c.Expect.Error != "" {
			codes[c.Check+"/"+c.Expect.Error] = true
		}
		for _, code := range c.Expect.Definitions {
			codes["bundle definition/"+code] = true
		}
	}
	// Every code at least once in each step where it can occur.
	for _, want := range []string{
		"keylist/bad_envelope", "keylist/wrong_context", "keylist/unknown_key", "keylist/bad_signature",
		"keylist/bad_payload", "keylist/seq_older", "keylist/seq_reused",
		"revocation/bad_envelope", "revocation/wrong_context", "revocation/unknown_key", "revocation/wrong_role",
		"revocation/bad_signature", "revocation/bad_payload", "revocation/seq_older", "revocation/seq_reused",
		"revocation/not_yet_valid", "revocation/lifetime_too_long", "revocation/expired",
		"definition/bad_envelope", "definition/wrong_context", "definition/unknown_key", "definition/wrong_role",
		"definition/bad_signature", "definition/bad_payload", "definition/version_mismatch", "definition/withdrawn",
		"bundle/bad_bundle", "bundle/bad_signature", "bundle/seq_older", "bundle/expired",
		"bundle definition/ok", "bundle definition/withdrawn", "bundle definition/missing", "bundle definition/other_bytes",
	} {
		if !codes[want] {
			t.Errorf("no vector for %s", want)
		}
	}
}

// TestFramesVectors runs every committed frames vector against the implementation.
func TestFramesVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "frames.json"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := unmarshalFrames(raw)
	if err != nil {
		t.Fatal(err)
	}
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	if f.Definition != def.Version || len(f.CodeIndexFiles) == 0 || f.About == "" {
		t.Fatal("not the vectors of definition 1")
	}
	if err := f.check(def); err != nil {
		t.Error(err)
	}

	names := map[string]bool{}
	seen := map[string]int{}
	for _, c := range f.Templates {
		names["template/"+c.Name] = true
		seen["template/"+c.Error]++
	}
	for _, c := range f.ConnectorFrames {
		names["connector/"+c.Name] = true
		seen["connector/"+c.Expect]++
	}
	for _, c := range f.BrokerFrames {
		names["broker/"+c.Name] = true
		seen["broker/"+c.Expect]++
	}
	if len(names) != len(f.Templates)+len(f.ConnectorFrames)+len(f.BrokerFrames) {
		t.Error("two cases have the same name")
	}
	for _, want := range []string{"template/", "template/template_invalid", "template/needs_refused", "template/form_invalid",
		"template/unknown_field_type", "template/budget_refused", "connector/ok", "connector/connector_invalid",
		"broker/ok", "broker/refused"} {
		if seen[want] == 0 {
			t.Errorf("no vector for %s", want)
		}
	}
}

// TestScreenVectors reads the committed screen vectors back as a consumer would: every parse case
// through the connector's parser, and every batch's frames drawn on top of the screen before.
func TestScreenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "watch.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Screens screenFile `json:"screens"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Screens.Parse) < 40 || len(f.Screens.Batches) != 5 {
		t.Fatalf("%d parse cases, %d batches", len(f.Screens.Parse), len(f.Screens.Batches))
	}
	for _, c := range f.Screens.Parse {
		var in [][]byte
		for _, b := range c.Frames {
			if b.BodyBase64 != "" {
				d, err := base64.StdEncoding.DecodeString(b.BodyBase64)
				if err != nil {
					t.Fatal(c.Name, err)
				}
				in = append(in, d)
			} else {
				in = append(in, []byte(b.Body))
			}
		}
		last, code := screen.Replay(in)
		if code != c.Closes || !sameJSON(grid(last), c.Screen) {
			t.Errorf("%s: %q %s", c.Name, code, mustJSON(grid(last)))
		}
	}
	for _, b := range f.Screens.Batches {
		for _, inner := range b.Inner {
			// No HTML escapes (SetEscapeHTML(false)): `<` and `&` go as they are.
			if len(inner) > b.Max || strings.Contains(inner, `\u003c`) || strings.Contains(inner, `\u0026`) {
				t.Errorf("%s: %s", b.Name, inner)
			}
		}
	}
}
