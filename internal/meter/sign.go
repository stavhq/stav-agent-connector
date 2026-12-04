package meter

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"

	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// RequestContext keeps the signature of a model call apart from every other one the key makes.
const RequestContext = "stav-agent-request-v1"

// Headers of a signed model call (PROTOCOL.md § Model calls).
const (
	HeaderRunID     = "X-Stav-Run-Id"
	HeaderTimestamp = "X-Stav-Agent-Timestamp"
	HeaderSignature = "X-Stav-Agent-Signature"
)

// RequestPayload is what the signature of a model call covers, after the context and the zero byte.
func RequestPayload(taskID string, timestamp int64, path string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(taskID + "\n" + strconv.FormatInt(timestamp, 10) + "\n" + path + "\n" + hex.EncodeToString(sum[:]))
}

// RequestSignature signs one model call with the connector's own key. body is the exact bytes sent.
func RequestSignature(priv ed25519.PrivateKey, taskID string, timestamp int64, path string, body []byte) string {
	return base64.StdEncoding.EncodeToString(
		ed25519.Sign(priv, trust.SignedMessage(RequestContext, RequestPayload(taskID, timestamp, path, body))))
}
