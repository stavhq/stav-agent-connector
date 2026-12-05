package frames

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/answer"
	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/definition"
)

func TestHelloBytes(t *testing.T) {
	sum := strings.Repeat("a", 64)
	b, err := BuildHello(Hello{Definitions: map[string]string{"1": sum}, Unclassified: "0"})
	want := `{"type":"hello","protocol":3,"definitions":{"1":"` + sum + `"},"code_index":null,"access":[],"unclassified":"0","trust":{"keylist_seq":0,"revocation_seq":0}}`
	if err != nil || string(b) != want {
		t.Fatalf("%v\n%s", err, b)
	}
	b, _ = BuildHello(Hello{Definitions: map[string]string{"1": sum}, CodeIndex: sum, Access: []string{"git.read", "sql.read"}, Unclassified: "0"})
	if !strings.Contains(string(b), `"code_index":"`+sum+`","access":["git.read","sql.read"]`) {
		t.Fatalf("%s", b)
	}
	if _, err := BuildHello(Hello{Definitions: map[string]string{"1": sum}, Access: []string{"b", "a"}, Unclassified: "0"}); err == nil {
		t.Fatal("unsorted access was accepted")
	}
}

func TestBadChallenges(t *testing.T) {
	for _, raw := range []string{
		``, `[]`, `{"type":"challenge"}`, `{"type":"challenge","nonce":"AAAA"}`,
		`{"type":"challenge","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","x":1}`,
		`{"type":"challenge","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`,
	} {
		if _, err := ParseChallenge([]byte(raw)); !errors.Is(err, ErrBadFrame) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if n, err := ParseChallenge([]byte(`{"type":"challenge","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`)); err != nil || len(n) != 32 {
		t.Fatal(err)
	}
	var re *RelayError
	if _, err := ParseChallenge([]byte(`{"type":"error","code":"not_enabled","message":"off"}`)); !errors.As(err, &re) || re.Code != ErrNotEnabled {
		t.Fatal(err)
	}
}

func TestWelcome(t *testing.T) {
	const ids = `"agent_id":"00000000-0000-4000-8000-000000000001","team_id":"00000000-0000-4000-8000-000000000002"`
	// Split so the publish workflow's secret check does not match it.
	const key = "sk_stav_live_" + "TESTONLY_not_a_real_key_0000000000000000"
	withKey := `{"type":"welcome",` + ids + `,"api_key":"` + key + `"}`
	for _, c := range []struct {
		raw              string
		token, inKeyMode bool // is it taken after this auth
		key              string
	}{
		{withKey, true, true, key},
		{`{"type":"welcome",` + ids + `}`, false, true, ""},
		{`{"type":"welcome",` + ids + `,"api_key":null}`, false, false, ""},
		{`{"type":"welcome",` + ids + `,"api_key":""}`, false, false, ""},
		{`{"type":"welcome",` + ids + `,"api_key":"` + key + ` "}`, false, false, ""},
		{`{"type":"welcome",` + ids + `,"key":"` + key + `"}`, false, false, ""},
		{`{"type":"welcome",` + ids + `,"api_key":"` + key + `","x":1}`, false, false, ""},
		{`{"type":"welcome","agent_id":"a","team_id":"b","api_key":"` + key + `"}`, false, false, ""},
	} {
		for tokenMode, ok := range map[bool]bool{true: c.token, false: c.inKeyMode} {
			w, err := ParseWelcome([]byte(c.raw), tokenMode)
			if (err == nil) != ok || ok && w.APIKey != c.key || !ok && w != (Welcome{}) {
				t.Errorf("token mode %v: %s: %v", tokenMode, c.raw, err)
			}
		}
	}
}

func TestIncoming(t *testing.T) {
	id := strings.Repeat("0f", 16)
	if in, err := ParseIncoming([]byte(`{"type":"cancel","task_id":"` + id + `"}`)); err != nil || in.TaskID != id {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"type":"cancel","task_id":"` + strings.ToUpper(id) + `"}`,
		`{"type":"task","task_id":"` + id + `"}`,
		`{"type":"other"}`,
		`{"type":"error","code":"new_code","message":""}`,
	} {
		if _, err := ParseIncoming([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", raw)
		}
	}
}

// The template reaches template.Check as the exact text in the frame.
func TestIncomingKeepsTheTemplate(t *testing.T) {
	id := strings.Repeat("0f", 16)
	const tpl = `{ "task" : "\u00e5 <b>", "answer":{"a": {"type":"bool"}} }`
	in, err := ParseIncoming([]byte(`{"template": ` + tpl + ` ,"definition":"1","task_id":"` + id + `","type":"task"}`))
	if err != nil || in.Type != "task" || in.TaskID != id || in.Definition != "1" || string(in.Template) != tpl {
		t.Fatalf("%v %+v", err, in)
	}
}

// The bytes the builders make are pinned by testdata/vectors/frames.json (internal/vectorgen).
func TestBuildersRefuse(t *testing.T) {
	id := strings.Repeat("0f", 16)
	ok := Counters{Currency: "NOK", CostMicro: 1}
	cannot := func(reason, missing, part string) func() ([]byte, error) {
		return func() ([]byte, error) { return BuildCannot(id, reason, missing, part, ok) }
	}
	progress := func(c Counters) func() ([]byte, error) {
		return func() ([]byte, error) { return BuildProgress(id, c, Wait{}) }
	}
	for name, build := range map[string]func() ([]byte, error){
		"accepted: bad id":             func() ([]byte, error) { return BuildAccepted("x") },
		"progress: bad id":             func() ([]byte, error) { return BuildProgress(strings.ToUpper(id), ok, Wait{}) },
		"progress: a reason, no wait":  func() ([]byte, error) { return BuildProgress(id, ok, Wait{Reason: "needs_answer"}) },
		"progress: a wait, no reason":  func() ([]byte, error) { return BuildProgress(id, ok, Wait{Waits: 1}) },
		"progress: unknown reason":     func() ([]byte, error) { return BuildProgress(id, ok, Wait{Reason: "say yes", Waits: 1}) },
		"progress: a reason when over": func() ([]byte, error) { return BuildProgress(id, ok, Wait{Reason: "needs_answer", Waits: 2}) },
		"progress: three waits":        func() ([]byte, error) { return BuildProgress(id, ok, Wait{Reason: "needs_answer", Waits: 5}) },
		"progress: waited too long":    func() ([]byte, error) { return BuildProgress(id, ok, Wait{Waits: 2, Waited: 901}) },
		"progress: time, no wait":      func() ([]byte, error) { return BuildProgress(id, ok, Wait{Waited: 1}) },
		"done: no checked fields":      func() ([]byte, error) { return BuildDone(id, answer.Fields{}, ok) },
		"failed: text as a code":       func() ([]byte, error) { return BuildFailed(id, "the disk is full") },
		"failed: bad counters":         func() ([]byte, error) { return BuildFailed(id, "cancelled", Counters{ToolCalls: -1}) },
		"cannot: text as a reason":     cannot("the customer is away", "", ""),
		"cannot: offline":              cannot("offline", "", ""),
		"cannot: text as missing":      cannot("no_access", "orders_db", ""),
		"cannot: forbidden missing":    cannot("no_access", "github.write", ""),
		"cannot: missing, other":       cannot("not_found", "git.read", ""),
		"cannot: budget, no part":      cannot("budget", "", ""),
		"cannot: text as a part":       cannot("budget", "", "the cost"),
		"cannot: part, other reason":   cannot("no_access", "", "cost"),
		"counters: model calls":        progress(Counters{ModelCalls: MaxCalls + 1}),
		"counters: tool calls":         progress(Counters{ToolCalls: MaxCalls + 1}),
		"counters: sub-agents":         progress(Counters{SubAgents: MaxSubAgents + 1}),
		"counters: input":              progress(Counters{InputTokens: MaxTokens + 1}),
		"counters: output":             progress(Counters{OutputTokens: -1}),
		"counters: cost":               progress(Counters{CostMicro: MaxCostMicro + 1, Currency: "EUR"}),
		"counters: cost, no currency":  progress(Counters{CostMicro: 1}),
		"counters: text as a currency": progress(Counters{Currency: "kroner"}),
	} {
		if b, err := build(); err == nil || b != nil {
			t.Errorf("%s: built %s", name, b)
		}
	}
}

// Every answer a form allows fits in a frame, whatever signs the file names hold. Else it would
// depend on the data whether a task can end.
func TestTheLargestAnswerFits(t *testing.T) {
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	for _, sign := range []string{"a", "&", "<", `"`} {
		path := strings.Repeat(sign, 200)
		quoted, _ := json.Marshal(path)
		idx, err := codeindex.Parse([]byte(`{"repo":"r","files":{`+string(quoted)+`:9},"symbols":[]}`), def)
		if err != nil {
			t.Fatal(err)
		}
		value, _ := json.Marshal(path + ":9")
		var form, fields []string
		for i := range 32 {
			name := fmt.Sprintf("f%02d_%s", i, strings.Repeat("x", 28))
			form = append(form, `"`+name+`":{"type":"code","kind":"location"}`)
			fields = append(fields, `"`+name+`":`+string(value))
		}
		counts := idx.Counts()
		f, err := bits.CheckForm([]byte("{"+strings.Join(form, ",")+"}"), def, counts)
		if err != nil {
			t.Fatal(err)
		}
		got, err := answer.ValidateFields([]byte("{"+strings.Join(fields, ",")+"}"), f, idx)
		if err != nil {
			t.Fatal(err)
		}
		b, err := BuildDone(strings.Repeat("0f", 16), got, Counters{Currency: "NOK", CostMicro: MaxCostMicro})
		if err != nil {
			t.Errorf("%q: %v", sign, err)
			continue
		}
		if !json.Valid(b) || bytes.HasSuffix(b, []byte("\n")) {
			t.Errorf("%q: not one JSON document: %s", sign, b)
		}
	}
}
