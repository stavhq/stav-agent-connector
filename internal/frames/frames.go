// Package frames builds the frames the connector sends and reads the frames the relay sends
// (PROTOCOL.md § Frames, § Connecting). Every incoming frame is read strictly: exact key sets,
// no key given twice, the right kind of value for each key.
//
// Errors from this package never quote a frame: a welcome carries the agent's Stav key.
package frames

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/stavhq/stav-agent-connector/internal/answer"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// Limits from PROTOCOL.md § Frames.
const (
	MaxConnectorFrame = 16384
	MaxBrokerFrame    = 131072
	MaxHandshakeFrame = 16384
)

// AuthContext is the signing context of the handshake signature.
const AuthContext = "stav-agent-auth-v1"

// NonceSize is the challenge nonce length in bytes.
const NonceSize = 32

// Error codes the relay sends in an `error` frame (PROTOCOL.md § Connecting).
const (
	ErrTokenInvalid = "token_invalid"
	ErrKeyRejected  = "key_rejected"
	ErrNotEnabled   = "not_enabled"
	ErrStopped      = "stopped"
	ErrRemoved      = "removed"
	ErrProtocol     = "protocol"
	ErrInternal     = "internal"
)

var errorCodes = map[string]bool{
	ErrTokenInvalid: true, ErrKeyRejected: true, ErrNotEnabled: true, ErrStopped: true,
	ErrRemoved: true, ErrProtocol: true, ErrInternal: true,
}

// Permanent reports whether an error code means "do not retry with this credential".
func Permanent(code string) bool {
	return code == ErrTokenInvalid || code == ErrKeyRejected || code == ErrRemoved
}

// Stop reasons (PROTOCOL.md § Frames, `stop`).
const (
	StopForbiddenAccess = "forbidden_access"
	StopUnclassified    = "unclassified"
	StopSetupCheck      = "setup_check"
	StopTrust           = "trust"
)

// Close codes the broker uses.
const (
	CloseReplaced   = 4000
	CloseInvalid    = 4001
	CloseNotEnabled = 4002
	CloseStopped    = 4003
	CloseRefused    = 4004
)

var (
	versionPattern = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)
	tokenPattern   = regexp.MustCompile(`^sda_[A-Za-z0-9_-]{8,256}$`)
	taskIDPattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hexPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// VersionOK reports whether v is a valid connector_version.
func VersionOK(v string) bool { return versionPattern.MatchString(v) }

// TokenOK reports whether t has the shape of an enrolment token.
func TokenOK(t string) bool { return tokenPattern.MatchString(t) }

// TaskIDOK reports whether s is a valid task id.
func TaskIDOK(s string) bool { return taskIDPattern.MatchString(s) }

// ErrBadFrame is every refusal of an incoming frame. It never carries the frame.
var ErrBadFrame = errors.New("the relay sent a frame that breaks the protocol")

// --- handshake ---

// ParseChallenge reads a `challenge` frame and returns its nonce.
func ParseChallenge(raw []byte) ([]byte, error) {
	o, err := object(raw, MaxHandshakeFrame)
	if err != nil {
		return nil, err
	}
	typ, _ := o.Values["type"].(string)
	if typ == "error" {
		return nil, parseError(o) // the relay may refuse before it sends a challenge
	}
	if typ != "challenge" || !o.HasExactKeys("type", "nonce") {
		return nil, ErrBadFrame
	}
	s, ok := o.Values["nonce"].(string)
	if !ok {
		return nil, ErrBadFrame
	}
	nonce, ok := trust.DecodeBase64(s)
	if !ok || len(nonce) != NonceSize {
		return nil, ErrBadFrame
	}
	return nonce, nil
}

// AuthSignature is Ed25519 over "stav-agent-auth-v1", one zero byte, then the nonce.
func AuthSignature(priv ed25519.PrivateKey, nonce []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, trust.SignedMessage(AuthContext, nonce)))
}

type authToken struct {
	Type             string `json:"type"`
	Mode             string `json:"mode"`
	Token            string `json:"token"`
	PublicKey        string `json:"public_key"`
	Signature        string `json:"signature"`
	ConnectorVersion string `json:"connector_version"`
}

type authKey struct {
	Type             string `json:"type"`
	Mode             string `json:"mode"`
	AgentID          string `json:"agent_id"`
	Signature        string `json:"signature"`
	ConnectorVersion string `json:"connector_version"`
}

// AuthToken builds the first-connect `auth` frame. The returned bytes hold the enrolment token:
// never log them.
func AuthToken(token string, priv ed25519.PrivateKey, nonce []byte, version string) ([]byte, error) {
	if !TokenOK(token) {
		return nil, errors.New("the enrolment token does not have the expected shape (sda_…)")
	}
	if !VersionOK(version) {
		return nil, errors.New("connector version is not N.N.N")
	}
	pub := priv.Public().(ed25519.PublicKey)
	return marshal(authToken{"auth", "token", token, base64.StdEncoding.EncodeToString(pub), AuthSignature(priv, nonce), version})
}

// AuthKey builds the `auth` frame for every later connect.
func AuthKey(agentID string, priv ed25519.PrivateKey, nonce []byte, version string) ([]byte, error) {
	if !state.IDOK(agentID) {
		return nil, errors.New("the stored agent id is not valid")
	}
	if !VersionOK(version) {
		return nil, errors.New("connector version is not N.N.N")
	}
	return marshal(authKey{"auth", "key", agentID, AuthSignature(priv, nonce), version})
}

// Welcome is a `welcome` frame. APIKey is a secret. It is set after a token-mode auth, and after a
// key-mode auth when a person rotated the agent's Stav key.
type Welcome struct {
	AgentID string
	TeamID  string
	APIKey  string
}

// RelayError is an `error` frame.
type RelayError struct {
	Code    string
	Message string
}

func (e *RelayError) Error() string {
	if e.Message == "" {
		return "Stav refused the connection: " + e.Code
	}
	return "Stav refused the connection: " + e.Code + ": " + e.Message
}

// ParseWelcome reads the frame after `auth`: a welcome, or an error (returned as *RelayError).
// tokenMode says which auth was sent: a token-mode welcome must carry api_key, a key-mode
// welcome may.
func ParseWelcome(raw []byte, tokenMode bool) (Welcome, error) {
	o, err := object(raw, MaxHandshakeFrame)
	if err != nil {
		return Welcome{}, err
	}
	typ, _ := o.Values["type"].(string)
	if typ == "error" {
		return Welcome{}, parseError(o)
	}
	if typ != "welcome" {
		return Welcome{}, ErrBadFrame
	}
	withKey := o.HasExactKeys("type", "agent_id", "team_id", "api_key")
	if !withKey && (tokenMode || !o.HasExactKeys("type", "agent_id", "team_id")) {
		return Welcome{}, ErrBadFrame
	}
	var w Welcome
	var ok1, ok2 bool
	w.AgentID, ok1 = o.Values["agent_id"].(string)
	w.TeamID, ok2 = o.Values["team_id"].(string)
	if !ok1 || !ok2 || !state.IDOK(w.AgentID) || !state.IDOK(w.TeamID) {
		return Welcome{}, ErrBadFrame
	}
	if withKey {
		k, ok := o.Values["api_key"].(string)
		if !ok || !state.StavKeyOK(k) {
			return Welcome{}, ErrBadFrame
		}
		w.APIKey = k
	}
	return w, nil
}

func parseError(o *strictjson.Object) error {
	if !o.HasExactKeys("type", "code", "message") {
		return ErrBadFrame
	}
	code, ok1 := o.Values["code"].(string)
	msg, ok2 := o.Values["message"].(string)
	if !ok1 || !ok2 || !errorCodes[code] {
		return ErrBadFrame
	}
	return &RelayError{Code: code, Message: Printable(msg, 300)}
}

// Printable keeps a relay message fit for a terminal: printable characters only, at most n runes.
func Printable(s string, n int) string {
	var b strings.Builder
	i := 0
	for _, r := range s {
		if i >= n {
			b.WriteString("…")
			break
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune(' ')
		}
		i++
	}
	return b.String()
}

// --- connector frames ---

// Trust is the `trust` object of a hello.
type Trust struct {
	KeylistSeq    uint64 `json:"keylist_seq"`
	RevocationSeq uint64 `json:"revocation_seq"`
}

type hello struct {
	Type         string            `json:"type"`
	Protocol     int               `json:"protocol"`
	Definitions  map[string]string `json:"definitions"`
	CodeIndex    *string           `json:"code_index"`
	Access       []string          `json:"access"`
	Unclassified string            `json:"unclassified"`
	Trust        Trust             `json:"trust"`
}

// Hello is what a hello carries.
type Hello struct {
	Definitions  map[string]string // version -> sha256 of the file bytes
	CodeIndex    string            // sha256 of the code index file, "" for none
	Access       []string          // sorted, no repeats, none forbidden (the caller checks)
	Unclassified string
	Trust        Trust
}

// BuildHello encodes a hello. Access must already be sorted, unique and free of forbidden codes.
func BuildHello(h Hello) ([]byte, error) {
	if len(h.Definitions) == 0 {
		return nil, errors.New("a hello needs at least one definition")
	}
	for v, sum := range h.Definitions {
		if v == "" || !hexPattern.MatchString(sum) {
			return nil, errors.New("a hello definition id must be 64 lowercase hex")
		}
	}
	for i := 1; i < len(h.Access); i++ {
		if h.Access[i-1] >= h.Access[i] {
			return nil, errors.New("hello access codes must be sorted with no repeats")
		}
	}
	f := hello{
		Type: "hello", Protocol: 3, Definitions: h.Definitions,
		Access: h.Access, Unclassified: h.Unclassified, Trust: h.Trust,
	}
	if f.Access == nil {
		f.Access = []string{} // never null on the wire
	}
	if h.CodeIndex != "" {
		if !hexPattern.MatchString(h.CodeIndex) {
			return nil, errors.New("code_index must be 64 lowercase hex")
		}
		ci := h.CodeIndex
		f.CodeIndex = &ci
	}
	return marshal(f)
}

// BuildStop encodes a stop frame.
func BuildStop(reason string) ([]byte, error) {
	switch reason {
	case StopForbiddenAccess, StopUnclassified, StopSetupCheck, StopTrust:
	default:
		return nil, errors.New("unknown stop reason")
	}
	return marshal(struct {
		Type   string `json:"type"`
		Reason string `json:"reason"`
	}{"stop", reason})
}

// Counters are what a task has used so far. Cost is in millionths of Currency, which is "" while
// no cost is known.
type Counters struct {
	ModelCalls   int64
	ToolCalls    int64
	SubAgents    int64
	InputTokens  int64
	OutputTokens int64
	CostMicro    int64
	Currency     string
}

// Counter limits from PROTOCOL.md § Frames. Check 2 refuses a frame over one of them.
const (
	MaxCalls     = 100_000
	MaxSubAgents = 1_000
	MaxTokens    = 1_000_000_000
	MaxCostMicro = 1_000_000_000_000
)

// Currencies a cost may be in.
var Currencies = []string{"EUR", "USD", "NOK", "SEK", "DKK"}

// OK reports whether every counter is one a frame may carry.
func (c Counters) OK() bool {
	in := func(n, max int64) bool { return n >= 0 && n <= max }
	return in(c.ModelCalls, MaxCalls) && in(c.ToolCalls, MaxCalls) && in(c.SubAgents, MaxSubAgents) &&
		in(c.InputTokens, MaxTokens) && in(c.OutputTokens, MaxTokens) && in(c.CostMicro, MaxCostMicro) &&
		(slices.Contains(Currencies, c.Currency) || c.Currency == "" && c.CostMicro == 0)
}

type wireCounters struct {
	ModelCalls   int64   `json:"model_calls"`
	ToolCalls    int64   `json:"tool_calls"`
	SubAgents    int64   `json:"sub_agents"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostMicro    int64   `json:"cost_micro"`
	Currency     *string `json:"currency"`
}

type progress struct {
	Type    string  `json:"type"`
	TaskID  string  `json:"task_id"`
	Waiting *string `json:"waiting"`
	Waits   *int64  `json:"waits,omitempty"`
	WaitedS *int64  `json:"waited_s,omitempty"`
	wireCounters
}

// Wait is a task's waits for a person so far (PROTOCOL.md § Waiting for a person). The zero value is a
// task that never waited.
type Wait struct {
	Reason string // of the open wait, "" when none is open
	Waits  int64  // one up when a wait starts and one when it ends
	Waited int64  // seconds the task's clock has stood still
}

// OK reports whether w is one a frame may carry.
func (w Wait) OK(def *definition.Definition) bool {
	return w.Waits >= 0 && w.Waits <= 2*int64(def.Waits.MaxPerTask) && w.Waited >= 0 && w.Waited <= def.Waits.MaxTotalSeconds &&
		(w.Waits > 0 || w.Waited == 0) && (w.Waits%2 == 1) == (w.Reason != "") &&
		(w.Reason == "" || slices.Contains(def.WaitingReasons, w.Reason))
}

type result struct {
	Type       string         `json:"type"`
	TaskID     string         `json:"task_id"`
	State      string         `json:"state"`
	Fields     *answer.Fields `json:"fields"`
	Reason     *string        `json:"reason"`
	Missing    *string        `json:"missing"`
	BudgetPart *string        `json:"budget_part"`
	ErrorCode  *string        `json:"error_code"`
	wireCounters
}

// v1 holds the closed lists of the result frame. Definition 1 is the only version there is.
var v1 = sync.OnceValues(definition.V1)

// orNil is how a frame writes a value that may be absent: "" is null.
func orNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func buildCounted(taskID string, c Counters, frame func(wireCounters) any) ([]byte, error) {
	if !TaskIDOK(taskID) {
		return nil, errors.New("task id is not 32 lowercase hex")
	}
	if !c.OK() {
		return nil, errors.New("a task counter is out of range")
	}
	return marshal(frame(wireCounters{c.ModelCalls, c.ToolCalls, c.SubAgents, c.InputTokens, c.OutputTokens,
		c.CostMicro, orNil(c.Currency)}))
}

// BuildAccepted encodes an `accepted` frame.
func BuildAccepted(taskID string) ([]byte, error) {
	if !TaskIDOK(taskID) {
		return nil, errors.New("task id is not 32 lowercase hex")
	}
	return marshal(struct {
		Type   string `json:"type"`
		TaskID string `json:"task_id"`
	}{"accepted", taskID})
}

// BuildProgress encodes a `progress` frame.
func BuildProgress(taskID string, c Counters, w Wait) ([]byte, error) {
	def, err := v1()
	if err != nil {
		return nil, err
	}
	if !w.OK(def) {
		return nil, errors.New("not a wait a frame may carry")
	}
	return buildCounted(taskID, c, func(wc wireCounters) any {
		p := progress{Type: "progress", TaskID: taskID, Waiting: orNil(w.Reason), wireCounters: wc}
		if w.Waits > 0 {
			p.Waits, p.WaitedS = &w.Waits, &w.Waited
		}
		return p
	})
}

// BuildDone encodes a `result` with state `done`.
func BuildDone(taskID string, fields answer.Fields, c Counters) ([]byte, error) {
	if fields.Empty() {
		return nil, errors.New("a done result needs its fields")
	}
	return buildCounted(taskID, c, func(w wireCounters) any {
		return result{Type: "result", TaskID: taskID, State: "done", Fields: &fields, wireCounters: w}
	})
}

// MissingOK reports whether code may be the `missing` of a `no_access` result: an access code that
// is not forbidden. Only those are in the outcome allowance.
func MissingOK(code string) bool {
	def, err := v1()
	if err != nil {
		return false
	}
	a, known := def.AccessCode(code)
	return known && !a.Forbidden
}

// BuildCannot encodes a `result` with state `cannot`. missing is "" or, with reason `no_access`
// only, a code MissingOK allows. budgetPart is one of the definition's budget_parts with reason
// `budget`, else "".
func BuildCannot(taskID, reason, missing, budgetPart string, c Counters) ([]byte, error) {
	def, err := v1()
	if err != nil {
		return nil, err
	}
	// offline is the one reason only the broker gives.
	if reason == "offline" || !slices.Contains(def.CannotReasons, reason) {
		return nil, errors.New("not a cannot reason a connector may send")
	}
	if missing != "" && (reason != "no_access" || !MissingOK(missing)) {
		return nil, errors.New("missing must be an access code that is not forbidden, with no_access only")
	}
	if reason == "budget" && !slices.Contains(def.BudgetParts, budgetPart) || reason != "budget" && budgetPart != "" {
		return nil, errors.New("a budget part goes with the reason budget, and only with it")
	}
	return buildCounted(taskID, c, func(w wireCounters) any {
		return result{Type: "result", TaskID: taskID, State: "cannot", Reason: &reason, Missing: orNil(missing),
			BudgetPart: orNil(budgetPart), wireCounters: w}
	})
}

// BuildFailed encodes a `result` with state `failed`. errorCode must be one of the definition's
// error_codes. Give the task's counters when it has any; without them every counter is 0.
func BuildFailed(taskID, errorCode string, counters ...Counters) ([]byte, error) {
	def, err := v1()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(def.ErrorCodes, errorCode) {
		return nil, errors.New("unknown error code")
	}
	var c Counters
	switch len(counters) {
	case 0:
	case 1:
		c = counters[0]
	default:
		return nil, errors.New("a result carries one set of counters")
	}
	return buildCounted(taskID, c, func(w wireCounters) any {
		return result{Type: "result", TaskID: taskID, State: "failed", ErrorCode: &errorCode, wireCounters: w}
	})
}

// Incoming is a broker frame after the handshake.
type Incoming struct {
	Type   string // "task", "cancel" or "error"
	TaskID string
	Err    *RelayError

	// A task's definition version and template, not yet checked. Template is the exact text in the
	// frame (template.Check reads it): a template that is refused must still end its task, so it
	// never makes the frame itself bad.
	Definition string
	Template   json.RawMessage
}

// ParseIncoming reads a frame the broker sends after the hello.
func ParseIncoming(raw []byte) (Incoming, error) {
	o, err := object(raw, MaxBrokerFrame)
	if err != nil {
		return Incoming{}, err
	}
	in := Incoming{}
	in.Type, _ = o.Values["type"].(string)
	switch in.Type {
	case "task":
		if !o.HasExactKeys("type", "task_id", "definition", "template") {
			return Incoming{}, ErrBadFrame
		}
		var ok bool
		if in.Definition, ok = o.Values["definition"].(string); !ok {
			return Incoming{}, ErrBadFrame
		}
		// The key set is exact, so encoding/json cannot match another key here.
		var f struct {
			Template json.RawMessage `json:"template"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			return Incoming{}, ErrBadFrame
		}
		in.Template = f.Template
	case "cancel":
		if !o.HasExactKeys("type", "task_id") {
			return Incoming{}, ErrBadFrame
		}
	case "error":
		e := parseError(o)
		var re *RelayError
		if errors.As(e, &re) {
			return Incoming{Type: "error", Err: re}, nil
		}
		return Incoming{}, e
	default:
		return Incoming{}, ErrBadFrame
	}
	id, ok := o.Values["task_id"].(string)
	if !ok || !TaskIDOK(id) {
		return Incoming{}, ErrBadFrame
	}
	in.TaskID = id
	return in, nil
}

// --- helpers ---

func object(raw []byte, max int) (*strictjson.Object, error) {
	if len(raw) > max {
		return nil, ErrBadFrame
	}
	v, err := strictjson.Parse(raw)
	if err != nil {
		return nil, ErrBadFrame
	}
	o, ok := v.(*strictjson.Object)
	if !ok {
		return nil, ErrBadFrame
	}
	return o, nil
}

func marshal(v any) ([]byte, error) {
	// No HTML escapes: "&" as six bytes would make a frame too large because of a file's name.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, errors.New("encoding a frame failed")
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(b) > MaxConnectorFrame {
		return nil, errors.New("a connector frame would be over 16384 bytes")
	}
	return b, nil
}
