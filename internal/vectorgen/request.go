package vectorgen

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/meter"
	"github.com/stavhq/stav-agent-connector/internal/testkeys"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// Answers of the gateway's check of a signed model call. A caller never sees which one it was.
const (
	requestOK        = "ok"
	requestTimestamp = "bad_timestamp"
	requestClock     = "clock"
	requestSignature = "bad_signature"
)

// requestCase is one model call as it arrives: the header values and the body, and the time there.
type requestCase struct {
	Name      string `json:"name"`
	RunID     string `json:"run_id"`
	Timestamp string `json:"timestamp"`
	Signature string `json:"signature"`
	Path      string `json:"path"`
	BodyB64   string `json:"body_b64"`
	Now       int64  `json:"now"`
	Expect    string `json:"expect"`
}

type requestFile struct {
	About     string        `json:"about"`
	PublicKey string        `json:"public_key"`
	Cases     []requestCase `json:"cases"`
}

const (
	requestRun   = "0123456789abcdef0123456789abcdef"
	requestAt    = 1796212800 // 2026-12-02T12:00:00Z
	requestBody  = `{"model":"m","messages":[{"role":"user","content":"a <b> & æ æ"}]}`
	requestChat  = "/v1/chat/completions"
	requestLabel = "connector"
	// SHA-256 of requestBody and of no bytes, worked out with shasum.
	requestBodySHA  = "b01a8a45ddd0682667b0c4dabc8e2c08eb39b87669e353185d47d2ba21588cab"
	requestEmptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// signRequest signs the five parts as PROTOCOL.md writes them, without the code under test.
func signRequest(label, context, run, timestamp, path, bodySHA string) string {
	msg := context + "\x00" + run + "\n" + timestamp + "\n" + path + "\n" + bodySHA
	return b64(ed25519.Sign(testkeys.Private(label), []byte(msg)))
}

func requestCases() []requestCase {
	const at = "1796212800"
	good := func(path, sha string) string {
		return signRequest(requestLabel, meter.RequestContext, requestRun, at, path, sha)
	}
	chat := good(requestChat, requestBodySHA)
	base := func(name, expect string, change func(*requestCase)) requestCase {
		c := requestCase{Name: name, RunID: requestRun, Timestamp: at, Signature: chat, Path: requestChat,
			BodyB64: b64([]byte(requestBody)), Now: requestAt, Expect: expect}
		if change != nil {
			change(&c)
		}
		return c
	}
	stamped := func(name, expect, timestamp string) requestCase {
		return base(name, expect, func(c *requestCase) {
			c.Timestamp = timestamp
			c.Signature = signRequest(requestLabel, meter.RequestContext, requestRun, timestamp, requestChat, requestBodySHA)
		})
	}
	return []requestCase{
		base("chat", requestOK, nil),
		base("messages", requestOK, func(c *requestCase) {
			c.Path, c.Signature = "/v1/messages", good("/v1/messages", requestBodySHA)
		}),
		base("responses", requestOK, func(c *requestCase) {
			c.Path, c.Signature = "/v1/responses", good("/v1/responses", requestBodySHA)
		}),
		base("empty_body", requestOK, func(c *requestCase) {
			c.BodyB64, c.Signature = "", good(requestChat, requestEmptySHA)
		}),
		base("300_seconds_old", requestOK, func(c *requestCase) { c.Now = requestAt + 300 }),
		base("300_seconds_ahead", requestOK, func(c *requestCase) { c.Now = requestAt - 300 }),
		base("301_seconds_old", requestClock, func(c *requestCase) { c.Now = requestAt + 301 }),
		base("301_seconds_ahead", requestClock, func(c *requestCase) { c.Now = requestAt - 301 }),
		// Well signed, but not whole seconds written the one way.
		stamped("timestamp_empty", requestTimestamp, ""),
		stamped("timestamp_leading_zero", requestTimestamp, "01796212800"),
		stamped("timestamp_plus", requestTimestamp, "+1796212800"),
		stamped("timestamp_space", requestTimestamp, " 1796212800"),
		stamped("timestamp_fraction", requestTimestamp, "1796212800.0"),
		stamped("timestamp_negative", requestTimestamp, "-1"),
		stamped("timestamp_rfc3339", requestTimestamp, "2026-12-02T12:00:00Z"),
		stamped("timestamp_13_digits", requestTimestamp, "1796212800000"),
		stamped("timestamp_other_digits", requestTimestamp, "١٧٩٦٢١٢٨٠٠"),
		// Each signed part changed after it was signed.
		base("other_run", requestSignature, func(c *requestCase) { c.RunID = strings.Repeat("f", 32) }),
		base("other_timestamp", requestSignature, func(c *requestCase) { c.Timestamp = "1796212801" }),
		base("other_path", requestSignature, func(c *requestCase) { c.Path = "/v1/messages" }),
		base("one_byte_more", requestSignature, func(c *requestCase) { c.BodyB64 = b64([]byte(requestBody + " ")) }),
		base("same_json_other_bytes", requestSignature, func(c *requestCase) {
			c.BodyB64 = b64([]byte(strings.Replace(requestBody, `":"m"`, `": "m"`, 1)))
		}),
		base("other_key", requestSignature, func(c *requestCase) {
			c.Signature = signRequest("other", meter.RequestContext, requestRun, at, requestChat, requestBodySHA)
		}),
		base("context_of_the_relay", requestSignature, func(c *requestCase) {
			c.Signature = signRequest(requestLabel, "stav-agent-auth-v1", requestRun, at, requestChat, requestBodySHA)
		}),
		// The signature's own form.
		base("signature_empty", requestSignature, func(c *requestCase) { c.Signature = "" }),
		base("signature_not_base64", requestSignature, func(c *requestCase) { c.Signature = "!" + chat[1:] }),
		base("signature_no_padding", requestSignature, func(c *requestCase) { c.Signature = strings.TrimRight(chat, "=") }),
		base("signature_not_canonical", requestSignature, func(c *requestCase) { c.Signature = flipPaddingBit(chat) }),
		base("signature_63_bytes", requestSignature, func(c *requestCase) { c.Signature = chat[:84] }),
		base("signature_trailing_space", requestSignature, func(c *requestCase) { c.Signature = chat + " " }),
	}
}

// Request returns the bytes of testdata/vectors/request.json. It fails if the connector's own
// signature of a good call is not the hand-made one.
func Request() ([]byte, error) {
	out := requestFile{
		About:     "Signed model calls (PROTOCOL.md § Model calls). Test keys; they protect nothing.",
		PublicKey: pub(requestLabel), Cases: requestCases(),
	}
	for _, c := range out.Cases {
		if c.Expect != requestOK {
			continue
		}
		at, err := strconv.ParseInt(c.Timestamp, 10, 64)
		if err != nil {
			return nil, err
		}
		body, ok := trust.DecodeBase64(c.BodyB64)
		if !ok {
			return nil, fmt.Errorf("%s: the body is not base64", c.Name)
		}
		if got := meter.RequestSignature(testkeys.Private(requestLabel), c.RunID, at, c.Path, body); got != c.Signature {
			return nil, fmt.Errorf("%s: the connector signs something else", c.Name)
		}
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
