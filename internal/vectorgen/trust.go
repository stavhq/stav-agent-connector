package vectorgen

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/stavhq/stav-agent-connector/definitions"
	"github.com/stavhq/stav-agent-connector/internal/testkeys"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// The test keys, by label (testkeys: seed = SHA-256("stav-agent-test-key/" + label)).
var testKeyLabels = []string{"root", "root-other", "definition", "revocation"}

const (
	defKeyID = "def-test-1"
	revKeyID = "rev-test-1"
	now0     = "2026-12-03T00:00:00Z"
)

type seenJSON struct {
	Seq    uint64 `json:"seq"`
	SHA256 string `json:"sha256"`
}

// revSeenJSON is a remembered revocation list: also the key list seq it was verified under and
// every version withdrawn so far (absent = none).
type revSeenJSON struct {
	Seq        uint64   `json:"seq"`
	SHA256     string   `json:"sha256"`
	KeyListSeq uint64   `json:"keylist_seq"`
	Withdrawn  []string `json:"withdrawn,omitempty"`
}

type expectJSON struct {
	OK        bool      `json:"ok,omitempty"`
	Error     string    `json:"error,omitempty"`
	Seq       *uint64   `json:"seq,omitempty"`
	Withdrawn *[]string `json:"withdrawn,omitempty"`
	Version   string    `json:"version,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	// Only for a "bundle" case: known version -> "ok" or the code.
	Definitions map[string]string `json:"definitions,omitempty"`
}

type trustCase struct {
	Name            string       `json:"name"`
	Check           string       `json:"check"`
	KeyList         string       `json:"keylist"`
	Revocation      *string      `json:"revocation"`
	Definition      *string      `json:"definition"`
	Now             string       `json:"now"`
	LastKeyList     *seenJSON    `json:"last_keylist"`
	LastRevocation  *revSeenJSON `json:"last_revocation"`
	ExpectedVersion *string      `json:"expected_version"`
	// Only in a "bundle" case: the file's text, and the versions this side knows with their hashes.
	Bundle *string           `json:"bundle,omitempty"`
	Known  map[string]string `json:"known,omitempty"`
	Expect expectJSON        `json:"expect"`
}

type publicKeyJSON struct {
	PublicKey string `json:"public_key"`
}

type trustFile struct {
	TestKeys       map[string]publicKeyJSON `json:"test_keys"`
	RootPublicKeys []string                 `json:"root_public_keys"`
	Cases          []trustCase              `json:"cases"`
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func pub(label string) string { return b64(testkeys.Public(label)) }

func hexSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// envelope writes an envelope by hand, keys in the order the protocol shows them.
func envelope(context, keyID, payloadB64, sigB64 string) string {
	return fmt.Sprintf(`{"context":%q,"key_id":%q,"payload":%q,"signature":%q}`, context, keyID, payloadB64, sigB64)
}

// signed signs payload under context with the key of label and names it keyID.
func signed(context, keyID, label, payload string) string {
	sig := ed25519.Sign(testkeys.Private(label), trust.SignedMessage(context, []byte(payload)))
	return envelope(context, keyID, b64([]byte(payload)), b64(sig))
}

func sigOf(context, label, payload string) string {
	return b64(ed25519.Sign(testkeys.Private(label), trust.SignedMessage(context, []byte(payload))))
}

// flipPaddingBit changes the unused low bit of the last base64 character before the padding:
// it decodes to the same bytes, but is not canonical.
func flipPaddingBit(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	end := strings.TrimRight(s, "=")
	i := strings.IndexByte(alphabet, end[len(end)-1])
	return end[:len(end)-1] + string(alphabet[i^1]) + s[len(end):]
}

func keyListPayload(seq string, keys string) string {
	return `{"format":"stav-agent-keylist","seq":` + seq + `,"issued_at":"2026-12-02T10:00:00Z","keys":` + keys + `}`
}

func standardKeys() string {
	return `[{"id":"` + defKeyID + `","role":"definition","public_key":"` + pub("definition") + `"},` +
		`{"id":"` + revKeyID + `","role":"revocation","public_key":"` + pub("revocation") + `"}]`
}

func revPayload(seq, issued, expires, withdrawn string) string {
	return `{"format":"stav-agent-revocation","seq":` + seq + `,"issued_at":"` + issued +
		`","expires_at":"` + expires + `","withdrawn":` + withdrawn + `}`
}

// quote writes s as a JSON string without escaping <, > and &.
func quote(s string) string {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(buf.String(), "\n")
}

func strp(s string) *string { return &s }
func u64p(n uint64) *uint64 { return &n }

// A hand-written trust case and its expected answer.
type trustSpec struct {
	c        trustCase
	payload  string // the payload whose hash an ok answer gives
	seq      uint64 // the seq an ok answer gives
	withdraw []string
	version  string
	defs     map[string]string // the answer per known version, for a bundle
	err      string            // the expected code, or "" for ok
}

func trustSpecs() []trustSpec {
	klPayload := keyListPayload("1", standardKeys())
	kl := signed(trust.ContextKeyList, "root", "root", klPayload)
	klSHA := hexSHA([]byte(klPayload))
	// A newer key list with the same keys, for a revocation sequence that starts again.
	kl2 := signed(trust.ContextKeyList, "root", "root", keyListPayload("2", standardKeys()))
	// last revocation: seq, payload hash, the key list seq it was verified under, withdrawn so far.
	lastRev := func(seq uint64, sha string, klSeq uint64, withdrawn ...string) *revSeenJSON {
		return &revSeenJSON{Seq: seq, SHA256: sha, KeyListSeq: klSeq, Withdrawn: withdrawn}
	}

	revOKPayload := revPayload("7", "2026-12-02T10:00:00Z", "2026-12-16T10:00:00Z", `["0"]`)
	revOK := signed(trust.ContextRevocation, revKeyID, "revocation", revOKPayload)
	revOKSHA := hexSHA([]byte(revOKPayload))

	defPayload := string(definitions.V1)
	defOK := signed(trust.ContextDefinition, defKeyID, "definition", defPayload)

	var out []trustSpec
	add := func(s trustSpec) { out = append(out, s) }

	// ---- key list
	klCase := func(name, env string, last *seenJSON) trustCase {
		return trustCase{Name: name, Check: "keylist", KeyList: env, Now: now0, LastKeyList: last}
	}
	klBad := func(name, env, code string) {
		add(trustSpec{c: klCase(name, env, nil), err: code})
	}
	klBadPayload := func(name, payload string) {
		klBad(name, signed(trust.ContextKeyList, "root", "root", payload), "bad_payload")
	}
	add(trustSpec{c: klCase("keylist_ok", kl, nil), payload: klPayload, seq: 1})
	add(trustSpec{c: klCase("keylist_newer_than_seen", kl, &seenJSON{0, hexSHA([]byte("older"))}), payload: klPayload, seq: 1})
	add(trustSpec{c: klCase("keylist_same_seq_same_bytes", kl, &seenJSON{1, klSHA}), payload: klPayload, seq: 1})
	add(trustSpec{c: klCase("keylist_seq_older", kl, &seenJSON{2, hexSHA([]byte("newer"))}), err: "seq_older"})
	add(trustSpec{c: klCase("keylist_seq_reused_other_bytes", kl, &seenJSON{1, hexSHA([]byte("other"))}), err: "seq_reused"})
	klSig := sigOf(trust.ContextKeyList, "root", klPayload)
	klBad("keylist_not_json", `{"context":`, "bad_envelope")
	klBad("keylist_not_object", `["stav-agent-keylist-v1"]`, "bad_envelope")
	klBad("keylist_envelope_extra_key", strings.TrimSuffix(kl, "}")+`,"note":"x"}`, "bad_envelope")
	klBad("keylist_envelope_missing_key", fmt.Sprintf(`{"context":%q,"key_id":"root","payload":%q}`, trust.ContextKeyList, b64([]byte(klPayload))), "bad_envelope")
	klBad("keylist_envelope_duplicate_key", `{"context":"`+trust.ContextKeyList+`",`+strings.TrimPrefix(kl, "{"), "bad_envelope")
	klBad("keylist_envelope_key_id_not_string", fmt.Sprintf(`{"context":%q,"key_id":1,"payload":%q,"signature":%q}`, trust.ContextKeyList, b64([]byte(klPayload)), klSig), "bad_envelope")
	klBad("keylist_signature_noncanonical_base64", envelope(trust.ContextKeyList, "root", b64([]byte(klPayload)), flipPaddingBit(klSig)), "bad_envelope")
	klBad("keylist_payload_base64_with_line_break", envelope(trust.ContextKeyList, "root", b64([]byte(klPayload))[:40]+"\n"+b64([]byte(klPayload))[40:], klSig), "bad_envelope")
	padded := klPayload // a payload whose base64 ends in padding
	for len(padded)%3 == 0 {
		padded += " "
	}
	klBad("keylist_payload_base64_no_padding", envelope(trust.ContextKeyList, "root", strings.TrimRight(b64([]byte(padded)), "="), sigOf(trust.ContextKeyList, "root", padded)), "bad_envelope")
	klBad("keylist_signature_63_bytes", envelope(trust.ContextKeyList, "root", b64([]byte(klPayload)), b64(make([]byte, 63))), "bad_envelope")
	klBad("keylist_wrong_context", signed(trust.ContextDefinition, "root", "root", klPayload), "wrong_context")
	// Two failures: the context is wrong and the signature covers the other context. Context first.
	klBad("keylist_wrong_context_and_bad_signature", envelope(trust.ContextDefinition, "root", b64([]byte(klPayload)), klSig), "wrong_context")
	klBad("keylist_key_id_not_root", signed(trust.ContextKeyList, defKeyID, "definition", klPayload), "unknown_key")
	klBad("keylist_key_id_not_root_signed_by_root", signed(trust.ContextKeyList, defKeyID, "root", klPayload), "unknown_key")
	klBad("keylist_root_id_signed_by_other_key", signed(trust.ContextKeyList, "root", "root-other", klPayload), "bad_signature")
	klBad("keylist_payload_changed_after_signing", envelope(trust.ContextKeyList, "root", b64([]byte(keyListPayload("2", standardKeys()))), klSig), "bad_signature")
	klBadPayload("keylist_payload_not_object", `[]`)
	klBadPayload("keylist_payload_duplicate_key", `{"format":"stav-agent-keylist","seq":1,"seq":1,"issued_at":"2026-12-02T10:00:00Z","keys":[]}`)
	klBadPayload("keylist_payload_extra_key", `{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-12-02T10:00:00Z","keys":[],"note":"x"}`)
	klBadPayload("keylist_payload_wrong_format", `{"format":"stav-agent-revocation","seq":1,"issued_at":"2026-12-02T10:00:00Z","keys":[]}`)
	klBadPayload("keylist_seq_negative", keyListPayload("-1", standardKeys()))
	klBadPayload("keylist_release_key_named_root", keyListPayload("1", `[{"id":"root","role":"definition","public_key":"`+pub("definition")+`"}]`))
	klBadPayload("keylist_seq_fraction", keyListPayload("1.0", standardKeys()))
	klBadPayload("keylist_seq_over_limit", keyListPayload("9007199254740992", standardKeys()))
	klBadPayload("keylist_seq_string", keyListPayload(`"1"`, standardKeys()))
	klBadPayload("keylist_time_with_offset", `{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-12-02T10:00:00+00:00","keys":[]}`)
	klBadPayload("keylist_time_fraction", `{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-12-02T10:00:00.5Z","keys":[]}`)
	klBadPayload("keylist_time_not_a_date", `{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-02-30T10:00:00Z","keys":[]}`)
	klBadPayload("keylist_time_year_zero", `{"format":"stav-agent-keylist","seq":1,"issued_at":"0000-01-01T00:00:00Z","keys":[]}`)
	klBadPayload("keylist_time_second_60", `{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-12-31T23:59:60Z","keys":[]}`)
	klBadPayload("keylist_time_short_month", `{"format":"stav-agent-keylist","seq":1,"issued_at":"2026-2-03T10:00:00Z","keys":[]}`)
	klBadPayload("keylist_bad_role", keyListPayload("1", `[{"id":"adm-1","role":"admin","public_key":"`+pub("definition")+`"}]`))
	klBadPayload("keylist_key_31_bytes", keyListPayload("1", `[{"id":"def-1","role":"definition","public_key":"`+b64(make([]byte, 31))+`"}]`))
	klBadPayload("keylist_repeated_id", keyListPayload("1", `[{"id":"k-1","role":"definition","public_key":"`+pub("definition")+`"},{"id":"k-1","role":"revocation","public_key":"`+pub("revocation")+`"}]`))
	klBadPayload("keylist_bad_id", keyListPayload("1", `[{"id":"Def-1","role":"definition","public_key":"`+pub("definition")+`"}]`))
	klBadPayload("keylist_key_extra_field", keyListPayload("1", `[{"id":"def-1","role":"definition","public_key":"`+pub("definition")+`","note":"x"}]`))
	// Two failures: a broken payload and an older seq. The payload is checked first.
	add(trustSpec{c: klCase("keylist_bad_payload_and_seq_older", signed(trust.ContextKeyList, "root", "root", keyListPayload("-1", standardKeys())), &seenJSON{5, hexSHA([]byte("x"))}), err: "bad_payload"})
	add(trustSpec{c: klCase("keylist_no_keys_ok", signed(trust.ContextKeyList, "root", "root", keyListPayload("3", `[]`)), nil), payload: keyListPayload("3", `[]`), seq: 3})

	// ---- revocation list
	revCase := func(name, env, now string, last *revSeenJSON) trustCase {
		return trustCase{Name: name, Check: "revocation", KeyList: kl, Revocation: strp(env), Now: now, LastRevocation: last}
	}
	revBad := func(name, env, code string) {
		add(trustSpec{c: revCase(name, env, now0, nil), err: code})
	}
	revSigned := func(payload string) string {
		return signed(trust.ContextRevocation, revKeyID, "revocation", payload)
	}
	add(trustSpec{c: revCase("revocation_ok", revOK, now0, nil), payload: revOKPayload, seq: 7, withdraw: []string{"0"}})
	add(trustSpec{c: revCase("revocation_same_seq_same_bytes", revOK, now0, lastRev(7, revOKSHA, 1)), payload: revOKPayload, seq: 7, withdraw: []string{"0"}})
	add(trustSpec{c: revCase("revocation_seq_older", revOK, now0, lastRev(8, hexSHA([]byte("newer")), 1)), err: "seq_older"})
	add(trustSpec{c: revCase("revocation_seq_reused_other_bytes", revOK, now0, lastRev(7, hexSHA([]byte("other")), 1)), err: "seq_reused"})
	// Withdrawals are sticky: a newer list that leaves "2" out does not bring it back.
	add(trustSpec{c: revCase("revocation_newer_list_omits_withdrawn_2_stays_withdrawn", revOK, now0, lastRev(6, hexSHA([]byte("older")), 1, "2")), payload: revOKPayload, seq: 7, withdraw: []string{"0", "2"}})
	// The union: the new list's order first, then remembered ones not in it; each version once.
	pUnion := revPayload("8", "2026-12-02T10:00:00Z", "2026-12-16T10:00:00Z", `["0","0","3"]`)
	add(trustSpec{c: revCase("revocation_withdrawn_union_each_version_once", revSigned(pUnion), now0, lastRev(7, revOKSHA, 1, "3", "2", "2")), payload: pUnion, seq: 8, withdraw: []string{"0", "3", "2"}})
	// The revocation sequence starts again under a newer key list; withdrawals carry over.
	restart := revCase("revocation_seq_restarts_under_newer_keylist", revOK, now0, lastRev(9, hexSHA([]byte("newer")), 1, "2"))
	restart.KeyList = kl2
	add(trustSpec{c: restart, payload: revOKPayload, seq: 7, withdraw: []string{"0", "2"}})
	sameSeq := revCase("revocation_same_seq_other_bytes_under_newer_keylist", revOK, now0, lastRev(7, hexSHA([]byte("other")), 1))
	sameSeq.KeyList = kl2
	add(trustSpec{c: sameSeq, payload: revOKPayload, seq: 7, withdraw: []string{"0"}})
	// Remembered under a newer key list than the current one: older, whatever its own seq.
	add(trustSpec{c: revCase("revocation_last_under_newer_keylist_is_seq_older", revOK, now0, lastRev(1, hexSHA([]byte("x")), 2)), err: "seq_older"})
	revBad("revocation_envelope_extra_key", strings.TrimSuffix(revOK, "}")+`,"note":"x"}`, "bad_envelope")
	revBad("revocation_wrong_context", signed(trust.ContextKeyList, revKeyID, "revocation", revOKPayload), "wrong_context")
	revBad("revocation_unknown_key", signed(trust.ContextRevocation, "rev-unknown", "revocation", revOKPayload), "unknown_key")
	revBad("revocation_signed_by_definition_key", signed(trust.ContextRevocation, defKeyID, "definition", revOKPayload), "wrong_role")
	revBad("revocation_root_key_id", signed(trust.ContextRevocation, "root", "root", revOKPayload), "unknown_key")
	revBad("revocation_bad_signature", signed(trust.ContextRevocation, revKeyID, "definition", revOKPayload), "bad_signature")
	revBad("revocation_expires_at_issued_at", revSigned(revPayload("7", "2026-12-02T10:00:00Z", "2026-12-02T10:00:00Z", `[]`)), "bad_payload")
	revBad("revocation_expires_before_issued", revSigned(revPayload("7", "2026-12-02T10:00:00Z", "2026-12-01T10:00:00Z", `[]`)), "bad_payload")
	revBad("revocation_payload_duplicate_key", revSigned(`{"format":"stav-agent-revocation","seq":7,"issued_at":"2026-12-02T10:00:00Z","expires_at":"2026-12-16T10:00:00Z","withdrawn":[],"withdrawn":[]}`), "bad_payload")
	revBad("revocation_payload_missing_withdrawn", revSigned(`{"format":"stav-agent-revocation","seq":7,"issued_at":"2026-12-02T10:00:00Z","expires_at":"2026-12-16T10:00:00Z"}`), "bad_payload")
	revBad("revocation_withdrawn_not_strings", revSigned(revPayload("7", "2026-12-02T10:00:00Z", "2026-12-16T10:00:00Z", `[1]`)), "bad_payload")
	revBad("revocation_wrong_format", revSigned(`{"format":"stav-agent-keylist","seq":7,"issued_at":"2026-12-02T10:00:00Z","expires_at":"2026-12-16T10:00:00Z","withdrawn":[]}`), "bad_payload")
	p31 := revPayload("8", "2026-12-01T10:00:00Z", "2027-01-01T10:00:00Z", `[]`)
	add(trustSpec{c: revCase("revocation_lifetime_31_days_ok", revSigned(p31), now0, nil), payload: p31, seq: 8, withdraw: []string{}})
	// issued_at at most 300 s after now.
	pSkew := revPayload("8", "2026-12-03T00:05:00Z", "2026-12-17T00:00:00Z", `[]`)
	add(trustSpec{c: revCase("revocation_issued_300_seconds_ahead_ok", revSigned(pSkew), now0, nil), payload: pSkew, seq: 8, withdraw: []string{}})
	revBad("revocation_issued_301_seconds_ahead", revSigned(revPayload("8", "2026-12-03T00:05:01Z", "2026-12-17T00:00:00Z", `[]`)), "not_yet_valid")
	revBad("revocation_lifetime_31_days_and_1_second", revSigned(revPayload("8", "2026-12-01T10:00:00Z", "2027-01-01T10:00:01Z", `[]`)), "lifetime_too_long")
	add(trustSpec{c: revCase("revocation_one_second_before_expiry", revOK, "2026-12-16T09:59:59Z", nil), payload: revOKPayload, seq: 7, withdraw: []string{"0"}})
	add(trustSpec{c: revCase("revocation_expired_exactly_at_expires_at", revOK, "2026-12-16T10:00:00Z", nil), err: "expired"})
	add(trustSpec{c: revCase("revocation_expired_after", revOK, "2027-01-01T00:00:00Z", nil), err: "expired"})
	// Two failures each, to pin the order.
	add(trustSpec{c: revCase("revocation_lifetime_too_long_and_expired", revSigned(revPayload("8", "2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z", `[]`)), now0, nil), err: "lifetime_too_long"})
	add(trustSpec{c: revCase("revocation_seq_older_and_expired", revOK, "2027-01-01T00:00:00Z", lastRev(9, hexSHA([]byte("newer")), 1)), err: "seq_older"})
	add(trustSpec{c: revCase("revocation_not_yet_valid_and_lifetime_too_long", revSigned(revPayload("8", "2026-12-04T00:00:00Z", "2027-02-01T00:00:00Z", `[]`)), now0, nil), err: "not_yet_valid"})
	add(trustSpec{c: revCase("revocation_seq_older_and_not_yet_valid", revSigned(revPayload("8", "2026-12-04T00:00:00Z", "2026-12-10T00:00:00Z", `[]`)), now0, lastRev(9, hexSHA([]byte("newer")), 1)), err: "seq_older"})

	// ---- definition
	defCase := func(name, env, rev, version string) trustCase {
		return trustCase{Name: name, Check: "definition", KeyList: kl, Revocation: strp(rev), Definition: strp(env), Now: now0, ExpectedVersion: strp(version)}
	}
	defBad := func(name, env, code string) {
		add(trustSpec{c: defCase(name, env, revOK, "1"), err: code})
	}
	defSigned := func(payload string) string {
		return signed(trust.ContextDefinition, defKeyID, "definition", payload)
	}
	revWithdraws1Payload := revPayload("9", "2026-12-02T10:00:00Z", "2026-12-16T10:00:00Z", `["0","1"]`)
	revWithdraws1 := revSigned(revWithdraws1Payload)
	add(trustSpec{c: defCase("definition_ok_v1", defOK, revOK, "1"), payload: defPayload, version: "1"})
	defBad("definition_envelope_line_break_in_base64", envelope(trust.ContextDefinition, defKeyID, b64([]byte(defPayload))[:76]+"\n"+b64([]byte(defPayload))[76:], sigOf(trust.ContextDefinition, "definition", defPayload)), "bad_envelope")
	defBad("definition_wrong_context", signed(trust.ContextRevocation, defKeyID, "definition", defPayload), "wrong_context")
	defBad("definition_unknown_key", signed(trust.ContextDefinition, "def-unknown", "definition", defPayload), "unknown_key")
	defBad("definition_signed_by_revocation_key", signed(trust.ContextDefinition, revKeyID, "revocation", defPayload), "wrong_role")
	defBad("definition_bad_signature", signed(trust.ContextDefinition, defKeyID, "root-other", defPayload), "bad_signature")
	defBad("definition_payload_not_object", defSigned(`[]`), "bad_payload")
	defBad("definition_payload_not_json", defSigned(`{"format":`), "bad_payload")
	defBad("definition_payload_duplicate_key", defSigned(`{"format":"stav-agent-definition","version":"1","version":"1"}`), "bad_payload")
	defBad("definition_payload_wrong_format", defSigned(`{"format":"stav-agent-keylist","version":"1"}`), "bad_payload")
	defBad("definition_version_not_string", defSigned(`{"format":"stav-agent-definition","version":1}`), "bad_payload")
	add(trustSpec{c: defCase("definition_version_mismatch", defOK, revOK, "2"), err: "version_mismatch"})
	add(trustSpec{c: defCase("definition_withdrawn", defOK, revWithdraws1, "1"), err: "withdrawn"})
	add(trustSpec{c: defCase("definition_version_mismatch_and_withdrawn", defOK, revWithdraws1, "2"), err: "version_mismatch"})
	// "1" was withdrawn by a remembered list; the newest list leaves it out. Still withdrawn.
	stillWithdrawn := defCase("definition_withdrawn_by_remembered_list", defOK, revOK, "1")
	stillWithdrawn.LastRevocation = lastRev(6, hexSHA([]byte("older")), 1, "1")
	add(trustSpec{c: stillWithdrawn, err: "withdrawn"})

	// ---- bundle
	known := map[string]string{"1": hexSHA(definitions.V1)}
	bundle := func(keyList, revocation, definitions string) string {
		return `{"format":"stav-agent-bundle","keylist":` + quote(keyList) + `,"revocation":` + quote(revocation) + `,"definitions":` + definitions + `}`
	}
	one := func(env string) string { return `{"1":` + quote(env) + `}` }
	bundleCase := func(name, raw string) trustCase {
		return trustCase{Name: name, Check: "bundle", Now: now0, Bundle: strp(raw), Known: known}
	}
	// The lists are good; the answer is per known version.
	good := func(c trustCase, payload string, seq uint64, withdrawn []string, answer string) {
		add(trustSpec{c: c, payload: payload, seq: seq, withdraw: withdrawn, defs: map[string]string{"1": answer}})
	}
	takes := func(name, raw, answer string) {
		good(bundleCase(name, raw), revOKPayload, 7, []string{"0"}, answer)
	}
	refuses := func(name, raw, code string) { add(trustSpec{c: bundleCase(name, raw), err: code}) }

	whole := bundle(kl, revOK, one(defOK))
	takes("bundle_ok", whole, "ok")
	same := bundleCase("bundle_ok_again", whole)
	same.LastKeyList, same.LastRevocation = &seenJSON{1, klSHA}, lastRev(7, revOKSHA, 1, "0")
	good(same, revOKPayload, 7, []string{"0"}, "ok")
	// A bundle that withdraws the version it still holds is taken: a withdrawal never refuses itself.
	good(bundleCase("bundle_withdraws_its_own_version", bundle(kl, revWithdraws1, one(defOK))), revWithdraws1Payload, 9, []string{"0", "1"}, "withdrawn")
	damaged := signed(trust.ContextDefinition, defKeyID, "root-other", defPayload)
	good(bundleCase("bundle_withdrawn_and_damaged_is_withdrawn", bundle(kl, revWithdraws1, one(damaged))), revWithdraws1Payload, 9, []string{"0", "1"}, "withdrawn")
	good(bundleCase("bundle_withdrawn_and_missing_is_withdrawn", bundle(kl, revWithdraws1, `{}`)), revWithdraws1Payload, 9, []string{"0", "1"}, "withdrawn")
	remembered := bundleCase("bundle_withdrawn_by_remembered_list", whole)
	remembered.LastRevocation = lastRev(6, hexSHA([]byte("older")), 1, "1")
	good(remembered, revOKPayload, 7, []string{"0", "1"}, "withdrawn")
	// A bad definition leaves the lists good.
	takes("bundle_definition_damaged", bundle(kl, revOK, one(damaged)), "bad_signature")
	takes("bundle_definition_missing", bundle(kl, revOK, `{}`), "missing")
	takes("bundle_definition_not_a_string", bundle(kl, revOK, `{"1":1}`), "bad_envelope")
	takes("bundle_definition_signed_with_other_bytes", bundle(kl, revOK, one(defSigned(defPayload+"\n"))), "other_bytes")
	takes("bundle_definition_offered_as_another_version", bundle(kl, revOK, one(defSigned(`{"format":"stav-agent-definition","version":"2"}`))), "version_mismatch")
	// A version this side does not know is not looked at, whatever it holds.
	takes("bundle_unknown_version_2", bundle(kl, revOK, `{"1":`+quote(defOK)+`,"2":`+quote(defSigned(`{"format":"stav-agent-definition","version":"2","new":true}`))+`}`), "ok")
	takes("bundle_unknown_version_is_not_read", bundle(kl, revOK, `{"1":`+quote(defOK)+`,"x":[1]}`), "ok")
	// A new key list without the definition key: the lists are good, the definition is not.
	noDefPayload := keyListPayload("2", `[{"id":"`+revKeyID+`","role":"revocation","public_key":"`+pub("revocation")+`"}]`)
	noDef := bundleCase("bundle_definition_key_gone", bundle(signed(trust.ContextKeyList, "root", "root", noDefPayload), revOK, one(defOK)))
	noDef.LastKeyList, noDef.LastRevocation = &seenJSON{1, klSHA}, lastRev(9, hexSHA([]byte("x")), 1)
	good(noDef, revOKPayload, 7, []string{"0"}, "unknown_key")
	// The lists are taken together or not at all.
	refuses("bundle_keylist_by_another_root", bundle(signed(trust.ContextKeyList, "root", "root-other", klPayload), revOK, one(defOK)), "bad_signature")
	refuses("bundle_lists_swapped", bundle(revOK, kl, one(defOK)), "wrong_context")
	refuses("bundle_revocation_damaged", bundle(kl, signed(trust.ContextRevocation, revKeyID, "definition", revOKPayload), one(defOK)), "bad_signature")
	older := bundleCase("bundle_keylist_older", whole)
	older.LastKeyList = &seenJSON{2, hexSHA([]byte("newer"))}
	add(trustSpec{c: older, err: "seq_older"})
	olderRev := bundleCase("bundle_revocation_older", whole)
	olderRev.LastKeyList, olderRev.LastRevocation = &seenJSON{1, klSHA}, lastRev(8, hexSHA([]byte("newer")), 1)
	add(trustSpec{c: olderRev, err: "seq_older"})
	expired := bundleCase("bundle_revocation_expired", whole)
	expired.Now = "2026-12-16T10:00:00Z"
	add(trustSpec{c: expired, err: "expired"})
	refuses("bundle_not_json", `<html>502</html>`, "bad_bundle")
	refuses("bundle_empty", ``, "bad_bundle")
	refuses("bundle_not_an_object", `[]`, "bad_bundle")
	refuses("bundle_wrong_format", strings.Replace(whole, "stav-agent-bundle", "stav-agent-keylist", 1), "bad_bundle")
	refuses("bundle_extra_key", strings.Replace(whole, "{", `{"note":"x",`, 1), "bad_bundle")
	refuses("bundle_key_twice", strings.Replace(whole, "{", `{"format":"stav-agent-bundle",`, 1), "bad_bundle")
	refuses("bundle_version_twice", bundle(kl, revOK, `{"1":`+quote(defOK)+`,"1":`+quote(defOK)+`}`), "bad_bundle")
	refuses("bundle_no_revocation", `{"format":"stav-agent-bundle","keylist":`+quote(kl)+`,"definitions":{}}`, "bad_bundle")
	refuses("bundle_keylist_not_a_string", `{"format":"stav-agent-bundle","keylist":`+kl+`,"revocation":`+quote(revOK)+`,"definitions":{}}`, "bad_bundle")
	refuses("bundle_definitions_a_list", bundle(kl, revOK, `[`+quote(defOK)+`]`), "bad_bundle")
	return out
}

// Trust returns the bytes of testdata/vectors/trust.json. It fails if the implementation
// disagrees with any hand-written answer.
func Trust() ([]byte, error) {
	out := trustFile{TestKeys: map[string]publicKeyJSON{}, RootPublicKeys: []string{pub("root")}}
	for _, l := range testKeyLabels {
		out.TestKeys[l] = publicKeyJSON{PublicKey: pub(l)}
	}
	for _, s := range trustSpecs() {
		c := s.c
		if s.err != "" {
			c.Expect = expectJSON{Error: s.err}
		} else {
			c.Expect = expectJSON{OK: true, SHA256: hexSHA([]byte(s.payload))}
			switch c.Check {
			case "keylist":
				c.Expect.Seq = u64p(s.seq)
			case "revocation":
				c.Expect.Seq = u64p(s.seq)
				w := slices.Clone(s.withdraw)
				c.Expect.Withdrawn = &w
			case "definition":
				c.Expect.Version = s.version
			case "bundle":
				c.Expect.Seq = u64p(s.seq)
				w := slices.Clone(s.withdraw)
				c.Expect.Withdrawn = &w
				c.Expect.Definitions = s.defs
			}
		}
		got, err := RunTrustCase(c, out.RootPublicKeys)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Name, err)
		}
		if !expectEqual(got, c.Expect) {
			return nil, fmt.Errorf("%s: got %+v, want %+v", c.Name, got, c.Expect)
		}
		out.Cases = append(out.Cases, c)
	}
	return encode(out)
}

func expectEqual(a, b expectJSON) bool {
	if a.OK != b.OK || a.Error != b.Error || a.Version != b.Version || a.SHA256 != b.SHA256 || !maps.Equal(a.Definitions, b.Definitions) {
		return false
	}
	if (a.Seq == nil) != (b.Seq == nil) || (a.Seq != nil && *a.Seq != *b.Seq) {
		return false
	}
	if (a.Withdrawn == nil) != (b.Withdrawn == nil) || (a.Withdrawn != nil && !slices.Equal(*a.Withdrawn, *b.Withdrawn)) {
		return false
	}
	return true
}

func toSeen(s *seenJSON) *trust.Seen {
	if s == nil {
		return nil
	}
	return &trust.Seen{Seq: s.Seq, SHA256: s.SHA256}
}

func toRevSeen(s *revSeenJSON) *trust.Seen {
	if s == nil {
		return nil
	}
	return &trust.Seen{Seq: s.Seq, SHA256: s.SHA256, KeyListSeq: s.KeyListSeq, Withdrawn: slices.Clone(s.Withdrawn)}
}

// RunTrustCase runs one case the way every runner must:
//   - bundle: VerifyBundle(bundle, root keys, now, last_keylist, last_revocation, known).
//   - keylist: VerifyKeyList(keylist, root keys, last_keylist).
//   - revocation: the key list is verified first (no last seen) and must pass; then
//     VerifyRevocation(revocation, key list, now, last_revocation).
//   - definition: the key list and then the revocation list (at now, with last_revocation when
//     given) are verified first and must pass; then VerifyDefinition(definition, key list,
//     revocation, expected_version).
//
// The answer is {"error": code} for the final step's failure, else its outputs. A failing
// precondition is an error, not an answer.
func RunTrustCase(c trustCase, rootsB64 []string) (expectJSON, error) {
	var roots []ed25519.PublicKey
	for _, r := range rootsB64 {
		b, ok := trust.DecodeBase64(r)
		if !ok {
			return expectJSON{}, fmt.Errorf("bad root key")
		}
		roots = append(roots, ed25519.PublicKey(b))
	}
	now, err := time.Parse(trust.TimeLayout, c.Now)
	if err != nil {
		return expectJSON{}, err
	}
	fail := func(e error) expectJSON { return expectJSON{Error: e.Error()} }

	if c.Check == "bundle" {
		if c.Bundle == nil {
			return expectJSON{}, fmt.Errorf("no bundle")
		}
		b, err := trust.VerifyBundle([]byte(*c.Bundle), roots, now, toSeen(c.LastKeyList), toRevSeen(c.LastRevocation), c.Known)
		if err != nil {
			return fail(err), nil
		}
		w, defs := slices.Clone(b.Revocation.Withdrawn), map[string]string{}
		for v, err := range b.Definitions {
			if defs[v] = "ok"; err != nil {
				defs[v] = err.Error()
			}
		}
		return expectJSON{OK: true, Seq: u64p(b.Revocation.Seq), Withdrawn: &w, SHA256: b.Revocation.PayloadSHA256, Definitions: defs}, nil
	}
	if c.Check == "keylist" {
		kl, err := trust.VerifyKeyList([]byte(c.KeyList), roots, toSeen(c.LastKeyList))
		if err != nil {
			return fail(err), nil
		}
		return expectJSON{OK: true, Seq: u64p(kl.Seq), SHA256: kl.PayloadSHA256}, nil
	}
	kl, err := trust.VerifyKeyList([]byte(c.KeyList), roots, nil)
	if err != nil {
		return expectJSON{}, fmt.Errorf("precondition: key list: %w", err)
	}
	if c.Revocation == nil {
		return expectJSON{}, fmt.Errorf("no revocation list")
	}
	if c.Check == "revocation" {
		r, err := trust.VerifyRevocation([]byte(*c.Revocation), kl, now, toRevSeen(c.LastRevocation))
		if err != nil {
			return fail(err), nil
		}
		w := slices.Clone(r.Withdrawn)
		return expectJSON{OK: true, Seq: u64p(r.Seq), Withdrawn: &w, SHA256: r.PayloadSHA256}, nil
	}
	if c.Check != "definition" || c.Definition == nil || c.ExpectedVersion == nil {
		return expectJSON{}, fmt.Errorf("bad case")
	}
	r, err := trust.VerifyRevocation([]byte(*c.Revocation), kl, now, toRevSeen(c.LastRevocation))
	if err != nil {
		return expectJSON{}, fmt.Errorf("precondition: revocation: %w", err)
	}
	d, err := trust.VerifyDefinition([]byte(*c.Definition), kl, r, *c.ExpectedVersion)
	if err != nil {
		return fail(err), nil
	}
	return expectJSON{OK: true, Version: d.Version, SHA256: d.SHA256}, nil
}
