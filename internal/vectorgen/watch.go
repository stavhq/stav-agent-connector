package vectorgen

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
	"github.com/stavhq/stav-agent-connector/testdata/captures"
)

type watchCode struct {
	Typed string `json:"typed"`
	Code  string `json:"code"` // "" when it must be refused
	PSK   string `json:"psk"`  // hex
}

type watchNames struct {
	AgentID  string `json:"agent_id"`
	TeamID   string `json:"team_id"`
	UserID   string `json:"user_id"`
	DeviceID string `json:"device_id"`
}

// watchShake is one whole handshake and the first messages after it. Everything is hex but the
// inner frames.
type watchShake struct {
	Kind               string         `json:"kind"`
	Names              watchNames     `json:"names"`
	Code               string         `json:"code,omitempty"`
	Prologue           string         `json:"prologue"`
	ViewerStatic       string         `json:"viewer_static"`
	ViewerStaticPub    string         `json:"viewer_static_public"`
	ViewerEphemeral    string         `json:"viewer_ephemeral"`
	ConnectorStatic    string         `json:"connector_static"`
	ConnectorStaticPub string         `json:"connector_static_public"`
	ConnectorEphemeral string         `json:"connector_ephemeral"`
	Messages           []string       `json:"messages"` // in turn, the viewer first
	Hash               string         `json:"hash"`
	Transport          []watchMessage `json:"transport"`
}

type watchMessage struct {
	From    string `json:"from"` // viewer or connector
	Inner   string `json:"inner"`
	Message string `json:"message"`
}

type watchHead struct {
	Name    string `json:"name"`
	Kind    int    `json:"kind"`
	Channel uint32 `json:"channel"`
	Payload string `json:"payload"`
	Frame   string `json:"frame"`
}

type watchPasskey struct {
	Name      string             `json:"name"`
	Mode      string             `json:"mode"`
	Origin    string             `json:"origin"`
	Hash      string             `json:"h"`
	Number    string             `json:"number,omitempty"`
	Challenge string             `json:"challenge"` // hex
	Stored    passkey.Credential `json:"stored,omitzero"`
	Answer    passkey.Answer     `json:"answer"`
	OK        bool               `json:"ok"`
}

type watchPrint struct {
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

// watchAsk is a frame the connector sends about a question (WATCH.md § 6).
type watchAsk struct {
	Name  string `json:"name"`
	Frame string `json:"frame"`
}

// watchAnswer is an `answer` frame to the question with the id AskID, and what it gives: the text the
// harness gets, or the code of `answer_refused`.
type watchAnswer struct {
	Name    string   `json:"name"`
	Choices []string `json:"choices"` // null: the person writes text
	Frame   string   `json:"frame"`
	Answer  string   `json:"answer"`
	Code    string   `json:"code"`
}

type watchQuestions struct {
	ID      string        `json:"id"`
	Asks    []watchAsk    `json:"asks"`
	Answers []watchAnswer `json:"answers"`
}

type watchFile struct {
	About        string         `json:"about"`
	Codes        []watchCode    `json:"codes"`
	Handshakes   []watchShake   `json:"handshakes"`
	Heads        []watchHead    `json:"heads"`
	Fingerprints []watchPrint   `json:"fingerprints"`
	Passkeys     []watchPasskey `json:"passkeys"`
	Questions    watchQuestions `json:"questions"`
	Screens      screenFile     `json:"screens"`
}

type capture struct {
	Alg  string `json:"alg"`
	ID   string `json:"id"`
	Pair struct {
		Alg        int    `json:"alg"`
		PublicKey  string `json:"public_key"`
		ClientData string `json:"client_data"`
		AuthData   string `json:"auth_data"`
	} `json:"pair"`
	Watch struct {
		ClientData string `json:"client_data"`
		AuthData   string `json:"auth_data"`
		Signature  string `json:"signature"`
	} `json:"watch"`
}

func seed(label string) []byte {
	s := sha256.Sum256([]byte("stav-agent-watch-test/" + label))
	return s[:]
}

func watchHandshake(kind string) (watchShake, error) {
	names := watchwire.Names{Kind: kind, AgentID: "0198f7a0-0000-7000-8000-000000000001",
		TeamID: "0198f7a0-0000-7000-8000-000000000002", UserID: "auth0|0123456789abcdef"}
	if kind == watchwire.KindWatch {
		names.DeviceID = "0198f7a0-0000-7000-8000-000000000003"
	}
	viewer, err := watchwire.KeyFrom(seed("viewer"))
	if err != nil {
		return watchShake{}, err
	}
	conn, err := watchwire.KeyFrom(seed("connector"))
	if err != nil {
		return watchShake{}, err
	}
	const code = "0123456789ABCDEFGHJKMNPQRS"
	ve, ce := seed("viewer ephemeral "+kind), seed("connector ephemeral "+kind)
	a := watchwire.Side{Initiator: true, Names: names, Static: viewer, Random: bytes.NewReader(ve)}
	b := watchwire.Side{Names: names, Static: conn, Random: bytes.NewReader(ce)}
	out := watchShake{Kind: kind, Names: watchNames{names.AgentID, names.TeamID, names.UserID, names.DeviceID},
		Prologue: hex.EncodeToString(names.Prologue()), ViewerStatic: hex.EncodeToString(viewer.Private),
		ViewerStaticPub: hex.EncodeToString(viewer.Public), ViewerEphemeral: hex.EncodeToString(ve),
		ConnectorStatic: hex.EncodeToString(conn.Private), ConnectorStaticPub: hex.EncodeToString(conn.Public),
		ConnectorEphemeral: hex.EncodeToString(ce)}
	if kind == watchwire.KindPair {
		out.Code = code
		a.PSK, b.PSK = watchwire.PSK(code), watchwire.PSK(code)
	} else {
		a.Peer, b.Peer = conn.Public, viewer.Public
	}
	from, err := a.Start()
	if err != nil {
		return out, err
	}
	to, err := b.Start()
	if err != nil {
		return out, err
	}
	va, vb := from, to
	for from.Session() == nil || to.Session() == nil {
		m, err := from.Write()
		if err != nil {
			return out, err
		}
		if err := to.Read(m); err != nil {
			return out, err
		}
		out.Messages = append(out.Messages, hex.EncodeToString(m))
		from, to = to, from
	}
	s := map[string]*watchwire.Session{"viewer": va.Session(), "connector": vb.Session()}
	if !bytes.Equal(s["viewer"].Hash, s["connector"].Hash) {
		return out, errors.New("the two sides have different hashes")
	}
	out.Hash = hex.EncodeToString(s["viewer"].Hash)
	for _, m := range []watchMessage{
		{From: "connector", Inner: `{"t":"number","number":"042917"}`},
		{From: "viewer", Inner: `{"t":"resume","secret":"AAAA","after":0}`},
		{From: "connector", Inner: `{"t":"step","n":1,"kind":"text","text":"æ <b> 🙂"}`},
		{From: "viewer", Inner: `{"t":"read","n":1}`},
	} {
		c, err := s[m.From].Seal([]byte(m.Inner))
		if err != nil {
			return out, err
		}
		m.Message = hex.EncodeToString(c)
		out.Transport = append(out.Transport, m)
	}
	return out, nil
}

// rewrite changes text inside a b64url value.
func rewrite(v, old, with string) string {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || !bytes.Contains(b, []byte(old)) {
		panic("the capture does not hold " + old)
	}
	return base64.RawURLEncoding.EncodeToString(bytes.Replace(b, []byte(old), []byte(with), 1))
}

// setFlags changes the flags byte of auth_data.
func setFlags(v string, clear byte) string {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		panic(err)
	}
	b[32] &^= clear
	return base64.RawURLEncoding.EncodeToString(b)
}

func watchPasskeys() ([]watchPasskey, []watchPrint, error) {
	var f struct {
		H        string    `json:"h"`
		Number   string    `json:"number"`
		Origin   string    `json:"origin"`
		Captures []capture `json:"captures"`
	}
	if err := json.Unmarshal(captures.Passkeys, &f); err != nil {
		return nil, nil, err
	}
	h, err := base64.RawURLEncoding.DecodeString(f.H)
	if err != nil {
		return nil, nil, err
	}
	pairHex := hex.EncodeToString(passkey.PairChallenge(h))
	watchHex := hex.EncodeToString(passkey.WatchChallenge(h, f.Number))
	var out []watchPasskey
	var prints []watchPrint
	creds := map[string]passkey.Credential{}
	for _, c := range f.Captures {
		name := strings.ToLower(c.Alg)
		cred := passkey.Credential{ID: c.ID, Alg: c.Pair.Alg, PublicKey: c.Pair.PublicKey}
		creds[name] = cred
		der, err := base64.RawURLEncoding.DecodeString(c.Pair.PublicKey)
		if err != nil {
			return nil, nil, err
		}
		prints = append(prints, watchPrint{c.Pair.PublicKey, passkey.Fingerprint(der)})
		pair := watchPasskey{Name: name + "_pair", Mode: "pair", Origin: f.Origin, Hash: hex.EncodeToString(h), Challenge: pairHex,
			Answer: passkey.Answer{Credential: cred, ClientData: c.Pair.ClientData, AuthData: c.Pair.AuthData}, OK: true}
		watch := watchPasskey{Name: name + "_watch", Mode: "watch", Origin: f.Origin, Hash: hex.EncodeToString(h), Number: f.Number,
			Challenge: watchHex, Stored: cred, OK: true, Answer: passkey.Answer{Credential: passkey.Credential{ID: c.ID},
				ClientData: c.Watch.ClientData, AuthData: c.Watch.AuthData, Signature: c.Watch.Signature}}
		out = append(out, pair, watch)
		bad := func(from watchPasskey, why string, change func(*watchPasskey)) {
			from.Name, from.OK = from.Name+"_"+why, false
			change(&from)
			out = append(out, from)
		}
		bad(watch, "other_number", func(p *watchPasskey) {
			p.Number, p.Challenge = "042918", hex.EncodeToString(passkey.WatchChallenge(h, "042918"))
		})
		bad(watch, "changed_signed_bytes", func(p *watchPasskey) { p.Answer.ClientData = rewrite(p.Answer.ClientData, "}", " }") })
		if name != "es256" {
			continue
		}
		bad(pair, "used_to_watch", func(p *watchPasskey) { p.Mode, p.Stored = "watch", cred })
		bad(pair, "watch_challenge", func(p *watchPasskey) { p.Challenge = watchHex })
		bad(pair, "other_origin", func(p *watchPasskey) { p.Origin = "https://portal.example" })
		bad(pair, "cross_origin", func(p *watchPasskey) {
			p.Answer.ClientData = rewrite(p.Answer.ClientData, `"crossOrigin":false`, `"crossOrigin":true`)
		})
		bad(pair, "user_not_verified", func(p *watchPasskey) { p.Answer.AuthData = setFlags(p.Answer.AuthData, 4) })
		bad(pair, "user_not_present", func(p *watchPasskey) { p.Answer.AuthData = setFlags(p.Answer.AuthData, 1) })
		bad(pair, "no_key_flag", func(p *watchPasskey) { p.Answer.AuthData = setFlags(p.Answer.AuthData, 0x40) })
		bad(pair, "wrong_algorithm", func(p *watchPasskey) { p.Answer.Alg = passkey.RS256 })
		bad(pair, "other_id", func(p *watchPasskey) { p.Answer.ID = "AAAA" })
		bad(pair, "key_is_not_a_key", func(p *watchPasskey) { p.Answer.PublicKey = "AAAA" })
		bad(watch, "user_not_verified", func(p *watchPasskey) { p.Answer.AuthData = setFlags(p.Answer.AuthData, 4) })
		bad(watch, "signature_missing", func(p *watchPasskey) { p.Answer.Signature = "" })
		bad(watch, "not_canonical", func(p *watchPasskey) { p.Answer.Signature += "=" })
	}
	// The right passkey of another paired computer.
	other := out[1]
	other.Name, other.OK, other.Stored = "es256_watch_other_computer", false, creds["rs256"]
	out = append(out, other)
	sameID := out[1]
	sameID.Name, sameID.OK, sameID.Stored = "es256_watch_other_key_same_id", false, creds["eddsa"]
	sameID.Stored.ID = sameID.Answer.ID
	return append(out, sameID), prints, nil
}

func questions() watchQuestions {
	const id, task = "00112233445566778899aabbccddeeff", "0f0e0d0c0b0a09080706050403020100"
	pick := []string{"prod", "staging"}
	answer := func(rest string) string { return `{"t":"answer","id":"` + id + `"` + rest + `}` }
	text := func(s string) string {
		b, err := json.Marshal(s)
		if err != nil {
			panic(err)
		}
		return answer(`,"text":` + string(b))
	}
	return watchQuestions{ID: id, Asks: []watchAsk{
		{"ask_choices", `{"t":"ask","id":"` + id + `","task":"` + task + `","reason":"needs_answer","text":"Which database?\nSay one.","choices":["prod","staging"],"ends_at":1796372100}`},
		{"ask_text", `{"t":"ask","id":"` + id + `","task":"` + task + `","reason":"needs_answer","text":"Which town? 🙂","ends_at":1796372100}`},
		{"over_answered_by_you", `{"t":"ask_over","id":"` + id + `","state":"answered","you":true}`},
		{"over_answered", `{"t":"ask_over","id":"` + id + `","state":"answered","you":false}`},
		{"over_no_answer", `{"t":"ask_over","id":"` + id + `","state":"no_answer","you":false}`},
		{"over_ended", `{"t":"ask_over","id":"` + id + `","state":"ended","you":false}`},
		{"refused", `{"t":"answer_refused","id":"` + id + `","code":"not_allowed"}`},
		{"open_with_question", `{"t":"open","resume":"AAAA","ends_at":1796373000,"can_answer":true,"question":"` + id + `"}`},
		{"open", `{"t":"open","resume":"AAAA","ends_at":1796373000,"can_answer":false}`},
	}, Answers: []watchAnswer{
		{"first_choice", pick, answer(`,"choice":0`), "prod", ""},
		{"last_choice", pick, answer(`,"choice":1`), "staging", ""},
		{"choice_past_the_end", pick, answer(`,"choice":2`), "", "bad_answer"},
		{"choice_below_zero", pick, answer(`,"choice":-1`), "", "bad_answer"},
		{"choice_not_whole", pick, answer(`,"choice":0.5`), "", "bad_answer"},
		{"choice_as_text", pick, answer(`,"choice":"0"`), "", "bad_answer"},
		{"text_for_choices", pick, text("prod"), "", "bad_answer"},
		{"both", pick, answer(`,"choice":0,"text":"prod"`), "", "bad_answer"},
		{"nothing", pick, answer(``), "", "bad_answer"},
		{"text", nil, text("the one in Oslo"), "the one in Oslo", ""},
		{"text_is_trimmed", nil, text("  Tromsø 🙂\n"), "Tromsø 🙂", ""},
		{"longest_text", nil, text(strings.Repeat("🙂", 4000)), strings.Repeat("🙂", 4000), ""},
		{"text_too_long", nil, text(strings.Repeat("a", 4001)), "", "bad_answer"},
		{"only_spaces", nil, text(" \t\n"), "", "bad_answer"},
		{"choice_for_text", nil, answer(`,"choice":0`), "", "bad_answer"},
		{"other_question", pick, `{"t":"answer","id":"ff112233445566778899aabbccddeeff","choice":0}`, "", "over"},
		{"no_id", pick, `{"t":"answer","choice":0}`, "", "over"},
	}}
}

// Watch returns the bytes of testdata/vectors/watch.json.
func Watch() ([]byte, error) {
	out := watchFile{About: "Watching an agent (WATCH.md). Test keys; they protect nothing. The passkey answers come from a real browser with a virtual authenticator."}
	const code = "0123456789ABCDEFGHJKMNPQRS"
	for _, typed := range []string{code, "0123-4567-89AB-CDEF-GHJK-MNPQ-RS", " oi23 4567 89ab cdef ghjk mnpq rs\n", "0L23456789ABCDEFGHJKMNPQRS",
		code + "T", code[:25], "U123456789ABCDEFGHJKMNPQRS", "", "ø123456789ABCDEFGHJKMNPQRS"} {
		c := watchCode{Typed: typed}
		if read, ok := watchwire.ReadCode(typed); ok {
			c.Code, c.PSK = read, hex.EncodeToString(watchwire.PSK(read))
		}
		out.Codes = append(out.Codes, c)
	}
	for _, kind := range []string{watchwire.KindPair, watchwire.KindWatch} {
		s, err := watchHandshake(kind)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", kind, err)
		}
		out.Handshakes = append(out.Handshakes, s)
	}
	for _, h := range []watchHead{
		{Name: "open", Kind: watchwire.HeadOpen, Channel: 1, Payload: hex.EncodeToString([]byte(`{"kind":"pair","user_id":"u"}`))},
		{Name: "data", Kind: watchwire.HeadData, Channel: 1<<32 - 1, Payload: "00ff"},
		{Name: "close", Kind: watchwire.HeadClose, Channel: 2, Payload: hex.EncodeToString([]byte("not_paired"))},
		{Name: "proven", Kind: watchwire.HeadProven, Channel: 258},
	} {
		p, err := hex.DecodeString(h.Payload)
		if err != nil {
			return nil, err
		}
		h.Frame = hex.EncodeToString(watchwire.Pack(byte(h.Kind), h.Channel, p))
		out.Heads = append(out.Heads, h)
	}
	var err error
	if out.Passkeys, out.Fingerprints, err = watchPasskeys(); err != nil {
		return nil, err
	}
	out.Questions = questions()
	if out.Screens, err = screens(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
