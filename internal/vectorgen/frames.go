package vectorgen

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/stavhq/stav-agent-connector/internal/answer"
	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/template"
)

const framesAbout = `How to read this file. ` +
	`Bytes: a case gives its exact document as "raw" (the UTF-8 encoding of the string), or as "raw_base64" when the bytes are not valid UTF-8. ` +
	`With "pad_to", add spaces to the end until the document is that many bytes long. Check those bytes, never a re-serialised copy. ` +
	`"code_index" is the exact text of the code index both sides share in the cases below. ` +
	`"code_index_files": code index files, with "sha256", "files", "symbols" and "lines" when valid, else "error": "invalid". The limits of 20000 files and 100000 symbols are not here (too large); test them on each side. ` +
	`"templates": task templates, checked with the shared code index, or with none when "no_code_index" is true. "form_bits" is the answer form's bit count of an accepted template; "error" is the first refusal in the order of PROTOCOL.md § The task template. The agent's own limits (budget_max, bits_per_task, frame size) are not applied here. ` +
	`"forms": answer forms by name, each the exact text of a form. ` +
	`"connector_frames": frames a connector sends for a task whose form is forms[form]. "expect" is "ok" or "connector_invalid" for the frame on its own: no earlier frame, no counters to compare with. "built": true marks the exact bytes the connector's own code makes. ` +
	`"broker_frames": frames a broker sends after the hello. "expect" is "ok" or "refused" by the connector's reader, which does not check the template: a refused template must still end its task.`

type rawDoc struct {
	Raw       *string `json:"raw,omitempty"`
	RawBase64 string  `json:"raw_base64,omitempty"`
	PadTo     int     `json:"pad_to,omitempty"`
}

func docOf(s string, padTo int) rawDoc {
	if !utf8.ValidString(s) {
		return rawDoc{RawBase64: b64([]byte(s)), PadTo: padTo}
	}
	return rawDoc{Raw: &s, PadTo: padTo}
}

func (d rawDoc) bytes() ([]byte, error) {
	var b []byte
	if d.Raw != nil {
		b = []byte(*d.Raw)
	} else {
		var err error
		if b, err = base64.StdEncoding.DecodeString(d.RawBase64); err != nil {
			return nil, err
		}
	}
	if n := d.PadTo - len(b); n > 0 {
		b = append(b, strings.Repeat(" ", n)...)
	}
	return b, nil
}

type indexCase struct {
	Name string `json:"name"`
	rawDoc
	SHA256  string `json:"sha256,omitempty"`
	Files   *int64 `json:"files,omitempty"`
	Symbols *int64 `json:"symbols,omitempty"`
	Lines   *int64 `json:"lines,omitempty"`
	Error   string `json:"error,omitempty"`
}

type templateCase struct {
	Name string `json:"name"`
	rawDoc
	NoCodeIndex bool   `json:"no_code_index,omitempty"`
	FormBits    *int   `json:"form_bits,omitempty"`
	Error       string `json:"error,omitempty"`
}

type frameCase struct {
	Name string `json:"name"`
	rawDoc
	Form   string `json:"form,omitempty"`
	Built  bool   `json:"built,omitempty"`
	Expect string `json:"expect"`
}

type framesFile struct {
	About           string            `json:"about"`
	Definition      string            `json:"definition"`
	CodeIndex       string            `json:"code_index"`
	CodeIndexFiles  []indexCase       `json:"code_index_files"`
	Templates       []templateCase    `json:"templates"`
	Forms           map[string]string `json:"forms"`
	ConnectorFrames []frameCase       `json:"connector_frames"`
	BrokerFrames    []frameCase       `json:"broker_frames"`
}

// check runs every case through the Go code.
func (f *framesFile) check(def *definition.Definition) error {
	idx, err := codeindex.Parse([]byte(f.CodeIndex), def)
	if err != nil {
		return err
	}
	for _, c := range f.CodeIndexFiles {
		raw, err := c.bytes()
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		x, err := codeindex.Parse(raw, def)
		if c.Error != "" {
			if err == nil || c.Error != "invalid" {
				return fmt.Errorf("%s: accepted, want %s", c.Name, c.Error)
			}
			continue
		}
		if err != nil || c.Files == nil || c.Symbols == nil || c.Lines == nil || x.SHA256() != c.SHA256 ||
			*x.Counts() != (bits.CodeCounts{Files: *c.Files, Symbols: *c.Symbols, Lines: *c.Lines}) {
			return fmt.Errorf("%s: got %v %v", c.Name, x.Counts(), err)
		}
	}
	for _, c := range f.Templates {
		raw, err := c.bytes()
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		shared := idx
		if c.NoCodeIndex {
			shared = nil
		}
		t, err := template.Check(raw, def, shared)
		switch {
		case c.Error != "":
			if err == nil || err.Error() != c.Error {
				return fmt.Errorf("%s: got %v, want %s", c.Name, err, c.Error)
			}
		case c.FormBits == nil:
			return fmt.Errorf("%s: neither form_bits nor error", c.Name)
		case err != nil:
			return fmt.Errorf("%s: %w", c.Name, err)
		case bits.FormBits(t.Form) != *c.FormBits:
			return fmt.Errorf("%s: got %d bits, want %d", c.Name, bits.FormBits(t.Form), *c.FormBits)
		}
	}
	for _, c := range f.ConnectorFrames {
		raw, err := c.bytes()
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		form, err := bits.CheckForm([]byte(f.Forms[c.Form]), def, idx.Counts())
		if err != nil {
			return fmt.Errorf("%s: form %q: %w", c.Name, c.Form, err)
		}
		got := "connector_invalid"
		if connectorFrameOK(raw, def, form, idx) {
			got = "ok"
		}
		if got != c.Expect {
			return fmt.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
	}
	for _, c := range f.BrokerFrames {
		raw, err := c.bytes()
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		got := "ok"
		if _, err := frames.ParseIncoming(raw); err != nil {
			got = "refused"
		}
		if got != c.Expect {
			return fmt.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
	}
	return nil
}

// Frames returns the bytes of testdata/vectors/frames.json. It fails if the implementation
// disagrees with any hand-worked answer, or a builder with any hand-written frame.
func Frames() ([]byte, error) {
	def, err := definition.V1()
	if err != nil {
		return nil, err
	}
	out := framesFile{About: framesAbout, Definition: def.Version, CodeIndex: sharedIndex, Forms: forms,
		CodeIndexFiles: indexCases(), Templates: templateCases(), ConnectorFrames: connectorCases(), BrokerFrames: brokerCases()}
	built, err := builtFrames(def)
	if err != nil {
		return nil, err
	}
	out.ConnectorFrames = append(built, out.ConnectorFrames...)
	if err := out.check(def); err != nil {
		return nil, err
	}
	return encode(out)
}

// --- the shared code index and index files

const sharedIndex = `{"repo": "demo-repo", "files": {"README.md": 12, "billing/wallet.py": 48, "empty.txt": 0}, "symbols": ["Wallet", "_hold", "debit"]}` + "\n"

func indexCases() []indexCase {
	good := func(name, raw string, files, symbols, lines int64) indexCase {
		return indexCase{Name: name, rawDoc: docOf(raw, 0), SHA256: hexSHA([]byte(raw)), Files: &files, Symbols: &symbols, Lines: &lines}
	}
	bad := func(name, raw string) indexCase {
		return indexCase{Name: name, rawDoc: docOf(raw, 0), Error: "invalid"}
	}
	file := func(path, lines string) string {
		return `{"repo":"r","files":{` + path + `:` + lines + `},"symbols":[]}`
	}
	symbols := func(list string) string { return `{"repo":"r","files":{},"symbols":` + list + `}` }
	return []indexCase{
		good("shared", sharedIndex, 3, 3, 60),
		good("same_content_other_bytes", `{"files":{"README.md":12,"billing/wallet.py":48,"empty.txt":0},"repo":"demo-repo","symbols":["Wallet","_hold","debit"]}`, 3, 3, 60),
		good("empty", `{"repo":"","files":{},"symbols":[]}`, 0, 0, 0),
		good("path_200_chars", file(`"`+strings.Repeat("a", 200)+`"`, "1"), 1, 0, 1),
		good("single_dots_and_slashes", file(`"./.a/b.-_/"`, "1"), 1, 0, 1),
		good("path_brackets_and_three_dots", file(`"src/app/(admin)/[id]/[...slug]/page.tsx"`, "1"), 1, 0, 1),
		good("path_dot_dot_in_a_name", file(`"(..)x/a..b"`, "1"), 1, 0, 1),
		good("path_every_other_sign", file(`"!\"#$%&'()*+,-./09;<=>?@AZ[]^_\u0060az{|}~"`, "1"), 1, 0, 1),
		good("symbol_200_chars", symbols(`["`+strings.Repeat("a", 200)+`"]`), 0, 1, 0),
		good("symbol_dollar", symbols(`["$","$store","a$1"]`), 0, 3, 0),
		good("total_lines_at_safe_limit", `{"repo":"r","files":{"a":9007199254740990,"b":1},"symbols":[]}`, 2, 0, 9007199254740991),
		bad("total_lines_over_safe_limit", `{"repo":"r","files":{"a":9007199254740991,"b":1},"symbols":[]}`),
		bad("path_201_chars", file(`"`+strings.Repeat("a", 201)+`"`, "1")),
		bad("path_empty", file(`""`, "1")),
		bad("path_dot_dot", file(`"a/../b"`, "1")),
		bad("path_dot_dot_first", file(`"../a"`, "1")),
		bad("path_dot_dot_last", file(`"a/.."`, "1")),
		bad("path_backslash", file(`"a\\b"`, "1")),
		bad("path_space", file(`"a b"`, "1")),
		bad("path_colon", file(`"a:1"`, "1")),
		bad("path_not_ascii", file(`"å.py"`, "1")),
		bad("path_newline_at_the_end", file(`"a.py\n"`, "1")),
		bad("path_given_twice", `{"repo":"r","files":{"a":1,"a":1},"symbols":[]}`),
		bad("lines_negative", file(`"a"`, "-1")),
		bad("lines_fraction", file(`"a"`, "1.0")),
		bad("lines_exponent", file(`"a"`, "1e2")),
		bad("lines_string", file(`"a"`, `"1"`)),
		bad("lines_true", file(`"a"`, "true")),
		bad("lines_null", file(`"a"`, "null")),
		bad("lines_over_safe_limit", file(`"a"`, "9007199254740992")),
		bad("symbols_not_sorted", symbols(`["b","a"]`)),
		bad("symbols_not_in_byte_order", symbols(`["debit","Wallet"]`)),
		bad("symbols_repeat", symbols(`["a","a"]`)),
		bad("symbol_201_chars", symbols(`["`+strings.Repeat("a", 201)+`"]`)),
		bad("symbol_empty", symbols(`[""]`)),
		bad("symbol_digit_first", symbols(`["1a"]`)),
		bad("symbol_dot", symbols(`["a.b"]`)),
		bad("symbol_newline_at_the_end", symbols(`["a\n"]`)),
		bad("symbol_not_a_string", symbols(`[1]`)),
		bad("symbols_null", symbols(`null`)),
		bad("files_list", `{"repo":"r","files":["a"],"symbols":[]}`),
		bad("repo_missing", `{"files":{},"symbols":[]}`),
		bad("repo_null", `{"repo":null,"files":{},"symbols":[]}`),
		bad("extra_key", `{"repo":"r","files":{},"symbols":[],"x":1}`),
		bad("byte_order_mark", "\ufeff"+`{"repo":"r","files":{},"symbols":[]}`),
		bad("two_values", `{"repo":"r","files":{},"symbols":[]}{}`),
		bad("not_an_object", `[]`),
		bad("empty_file", ``),
	}
}

// --- templates

const (
	tInvalid = "template_invalid"
	nRefused = "needs_refused"
	bRefused = "budget_refused"
	oneBool  = `{"a":{"type":"bool"}}`
)

// tpl is a template with the task "x", the answer form of one bool, and more keys in front.
func tpl(more string) string {
	if more != "" {
		more += ","
	}
	return `{` + more + `"task":"x","answer":` + oneBool + `}`
}

func withTask(task string) string { return `{"task":"` + task + `","answer":` + oneBool + `}` }

func withAnswer(form string) string { return `{"task":"x","answer":` + form + `}` }

func input(body string) string { return tpl(`"inputs":{"in":` + body + `}`) }

// quoted is a JSON list of strings.
func quoted(items ...string) string { return `["` + strings.Join(items, `","`) + `"]` }

func templateCases() []templateCase {
	good := func(name, raw string, formBits int) templateCase {
		return templateCase{Name: name, rawDoc: docOf(raw, 0), FormBits: &formBits}
	}
	bad := func(name, raw, code string) templateCase {
		return templateCase{Name: name, rawDoc: docOf(raw, 0), Error: code}
	}
	noIndex := func(c templateCase) templateCase { c.NoCodeIndex = true; return c }

	// The definition's access codes a template may ask for: not forbidden, not ".write". The first 17
	// of them, in file order.
	needs17 := []string{"kubernetes.read", "postgres.read", "mysql.read", "sql.read", "documents.read", "cache.read",
		"logs.read", "metrics.read", "traces.read", "errors.read", "git.read", "files.read", "secrets.read", "cloud.read",
		"queue.read", "payments.read", "shell.exec"}
	code20 := make([]string, 20)
	for i := range code20 {
		code20[i] = fmt.Sprintf("billing/wallet.py:%d", i+1)
	}
	inputs := func(n int) string {
		var in []string
		for i := range n {
			in = append(in, fmt.Sprintf(`"i%d":{"type":"bool","value":true}`, i))
		}
		return tpl(`"inputs":{` + strings.Join(in, ",") + `}`)
	}
	a := func(n int) string { return strings.Repeat("a", n) }
	nested := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }

	out := []templateCase{
		good("smallest", tpl(""), 1),
		good("every_key", `{"task":"Find why {env} fails at {at}. {n} times, {on}, {none}. Keep {other} and {}.",`+
			`"inputs":{"env":{"type":"enum","values":["prod","test"],"value":"prod"},"at":{"type":"code","kind":"location","value":"billing/wallet.py:48"},`+
			`"n":{"type":"int","min":0,"max":100,"value":7},"on":{"type":"bool","value":false},"none":{"type":"bool","nullable":true,"value":null}},`+
			`"code":["billing/wallet.py","Wallet","billing/wallet.py:1"],"needs":["postgres.read","logs.read"],`+
			`"answer":{"refill_seen":{"type":"bool"},"errors":{"type":"int","min":0,"max":65535},"where":{"type":"code","kind":"location","nullable":true},"why":{"type":"enum","values":["timeout","lock","other"]}},`+
			`"budget":{"tokens":200000,"cost_micro":5000000,"minutes":10,"tool_calls":40,"sub_agents":2}}`, 25),
		good("white_space_around_it", " \n\t"+tpl("")+"\r\n", 1),
		good("empty_lists_and_objects", tpl(`"inputs":{},"code":[],"needs":[],"budget":{}`), 1),
		noIndex(good("empty_code_with_no_index", tpl(`"code":[]`), 1)),

		// The document itself.
		bad("empty", ``, tInvalid),
		bad("not_json", `{"task":"x"`, tInvalid),
		bad("not_an_object", `[]`, tInvalid),
		bad("null", `null`, tInvalid),
		bad("two_values", tpl("")+tpl(""), tInvalid),
		bad("byte_order_mark", "\ufeff"+tpl(""), tInvalid),
		bad("invalid_utf8", withTask("a\xff"), tInvalid),
		bad("surrogate_as_utf8_bytes", withTask("a\xed\xa0\x80"), tInvalid),
		bad("trailing_comma", `{"task":"x","answer":`+oneBool+`,}`, tInvalid),
		bad("unknown_key", tpl(`"note":"x"`), tInvalid),
		bad("key_in_upper_case", tpl(`"Code":[]`), tInvalid),
		bad("task_missing", `{"answer":`+oneBool+`}`, tInvalid),
		bad("answer_missing", `{"task":"x"}`, tInvalid),
		bad("answer_missing_and_bad_needs", `{"needs":["x"],"task":"x"}`, tInvalid),
		bad("key_given_twice", `{"task":"x","task":"x","answer":`+oneBool+`}`, tInvalid),

		// A document that is not strict JSON is template_invalid wherever the break is.
		bad("key_twice_in_the_answer", withAnswer(`{"a":{"type":"bool"},"a":{"type":"bool"}}`), tInvalid),
		bad("key_twice_in_an_answer_field", withAnswer(`{"a":{"type":"bool","type":"bool"}}`), tInvalid),
		bad("key_twice_in_the_budget", tpl(`"budget":{"tokens":1,"tokens":1}`), tInvalid),
		bad("lone_surrogate_keys_are_one_key", tpl(`"budget":{"\ud800":1,"\udfff":1}`), tInvalid),
		bad("lone_surrogate_key_once", tpl(`"budget":{"\ud800":1}`), bRefused),
		bad("nan_in_the_budget", tpl(`"budget":{"tokens":NaN}`), tInvalid),
		bad("infinity_in_the_budget", tpl(`"budget":{"tokens":-Infinity}`), tInvalid),
		bad("leading_zero_in_the_budget", tpl(`"budget":{"tokens":01}`), tInvalid),
		bad("other_digits_in_the_budget", tpl(`"budget":{"tokens":１}`), tInvalid),
		bad("depth_65_in_the_budget", tpl(`"budget":`+nested(64)), tInvalid),
		bad("depth_64_in_the_budget", tpl(`"budget":`+nested(63)), bRefused),
		bad("depth_64_in_needs", tpl(`"needs":`+nested(63)), nRefused),
		bad("depth_64_in_the_answer", withAnswer(nested(63)), invalid),

		// The task: 1 to 4000 code points, whatever their size in bytes or UTF-16 units.
		good("task_4000_ascii", withTask(a(4000)), 1),
		bad("task_4001_ascii", withTask(a(4001)), tInvalid),
		good("task_4000_with_an_astral_character", withTask(a(3999)+"😀"), 1),
		bad("task_4001_with_an_astral_character", withTask(a(4000)+"😀"), tInvalid),
		good("task_4000_with_an_escaped_pair", withTask(a(3999)+`\ud83d\ude00`), 1),
		good("task_4000_with_a_lone_surrogate", withTask(a(3999)+`\ud800`), 1),
		bad("task_4001_with_two_lone_surrogates", withTask(a(3999)+`\udc00\ud800`), tInvalid),
		bad("task_4001_with_a_combining_accent", withTask(a(3999)+"e\u0301"), tInvalid),
		good("task_one_space", withTask(" "), 1),
		good("task_escaped_control_characters", withTask(`\u0000\u001f\n`), 1),
		good("task_braces_that_are_text", withTask(`{ {} {{a}} {A} }{ {nothing}`), 1),
		bad("task_raw_tab", withTask("\t"), tInvalid),
		bad("task_empty", withTask(""), tInvalid),
		bad("task_number", `{"task":1,"answer":`+oneBool+`}`, tInvalid),
		bad("task_null", `{"task":null,"answer":`+oneBool+`}`, tInvalid),

		// Inputs.
		good("inputs_8", inputs(8), 1),
		bad("inputs_9", inputs(9), tInvalid),
		bad("inputs_list", tpl(`"inputs":[]`), tInvalid),
		bad("inputs_null", tpl(`"inputs":null`), tInvalid),
		good("input_name_32_chars", tpl(`"inputs":{"`+a(32)+`":{"type":"bool","value":true}}`), 1),
		bad("input_name_33_chars", tpl(`"inputs":{"`+a(33)+`":{"type":"bool","value":true}}`), tInvalid),
		bad("input_name_upper_case", tpl(`"inputs":{"In":{"type":"bool","value":true}}`), tInvalid),
		bad("input_name_newline_at_the_end", tpl(`"inputs":{"in\n":{"type":"bool","value":true}}`), tInvalid),
		bad("input_not_an_object", input(`true`), tInvalid),
		bad("input_no_value", input(`{"type":"bool"}`), tInvalid),
		bad("input_no_type", input(`{"value":true}`), tInvalid),
		bad("input_extra_key", input(`{"type":"bool","value":true,"label":"x"}`), tInvalid),
		bad("input_unknown_type", input(`{"type":"text","value":"x"}`), tInvalid),
		bad("input_bool_as_number", input(`{"type":"bool","value":1}`), tInvalid),
		bad("input_null_not_nullable", input(`{"type":"bool","value":null}`), tInvalid),
		bad("input_null_nullable_false", input(`{"type":"bool","nullable":false,"value":null}`), tInvalid),
		bad("input_nullable_not_bool", input(`{"type":"bool","nullable":1,"value":true}`), tInvalid),
		good("input_int_at_min", input(`{"type":"int","min":-5,"max":5,"value":-5}`), 1),
		good("input_int_at_max", input(`{"type":"int","min":-5,"max":5,"value":5}`), 1),
		good("input_int_minus_zero", input(`{"type":"int","min":0,"max":5,"value":-0}`), 1),
		bad("input_int_below_min", input(`{"type":"int","min":-5,"max":5,"value":-6}`), tInvalid),
		bad("input_int_above_max", input(`{"type":"int","min":-5,"max":5,"value":6}`), tInvalid),
		bad("input_int_fraction", input(`{"type":"int","min":0,"max":5,"value":1.0}`), tInvalid),
		bad("input_int_exponent", input(`{"type":"int","min":0,"max":500,"value":1e2}`), tInvalid),
		bad("input_int_string", input(`{"type":"int","min":0,"max":5,"value":"1"}`), tInvalid),
		bad("input_int_true", input(`{"type":"int","min":0,"max":5,"value":true}`), tInvalid),
		bad("input_int_range_65536", input(`{"type":"int","min":0,"max":65536,"value":1}`), tInvalid),
		bad("input_enum_other_value", input(`{"type":"enum","values":["a","b"],"value":"c"}`), tInvalid),
		bad("input_enum_one_value", input(`{"type":"enum","values":["a"],"value":"a"}`), tInvalid),
		good("input_code_file", input(`{"type":"code","kind":"file","value":"empty.txt"}`), 1),
		good("input_code_symbol", input(`{"type":"code","kind":"symbol","value":"_hold"}`), 1),
		bad("input_code_not_in_the_index", input(`{"type":"code","kind":"file","value":"other.py"}`), tInvalid),
		bad("input_code_of_another_kind", input(`{"type":"code","kind":"file","value":"Wallet"}`), tInvalid),
		noIndex(bad("input_code_with_no_index", input(`{"type":"code","kind":"file","value":"README.md"}`), tInvalid)),
		noIndex(bad("input_code_nullable_with_no_index", input(`{"type":"code","kind":"file","nullable":true,"value":null}`), tInvalid)),

		// Code names.
		good("code_20", tpl(`"code":`+quoted(code20...)), 1),
		bad("code_21", tpl(`"code":`+quoted(append(code20[:20:20], "Wallet")...)), tInvalid),
		good("code_may_repeat", tpl(`"code":["Wallet","Wallet"]`), 1),
		bad("code_not_in_the_index", tpl(`"code":["wallet"]`), tInvalid),
		bad("code_line_0", tpl(`"code":["billing/wallet.py:0"]`), tInvalid),
		good("code_last_line", tpl(`"code":["billing/wallet.py:48"]`), 1),
		bad("code_line_after_the_last", tpl(`"code":["billing/wallet.py:49"]`), tInvalid),
		bad("code_line_of_an_empty_file", tpl(`"code":["empty.txt:1"]`), tInvalid),
		bad("code_line_leading_zero", tpl(`"code":["billing/wallet.py:01"]`), tInvalid),
		bad("code_not_a_string", tpl(`"code":[1]`), tInvalid),
		bad("code_string", tpl(`"code":"Wallet"`), tInvalid),
		bad("code_null", tpl(`"code":null`), tInvalid),
		noIndex(bad("code_with_no_index", tpl(`"code":["Wallet"]`), tInvalid)),

		// Needs.
		good("needs_16", tpl(`"needs":`+quoted(needs17[:16]...)), 1),
		bad("needs_17", tpl(`"needs":`+quoted(needs17...)), nRefused),
		bad("needs_write", tpl(`"needs":["postgres.write"]`), nRefused),
		bad("needs_forbidden_write", tpl(`"needs":["github.write"]`), nRefused),
		bad("needs_forbidden_send", tpl(`"needs":["email.send"]`), nRefused),
		bad("needs_forbidden_fetch", tpl(`"needs":["web.fetch"]`), nRefused),
		bad("needs_not_on_the_list", tpl(`"needs":["oracle.read"]`), nRefused),
		bad("needs_upper_case", tpl(`"needs":["Logs.read"]`), nRefused),
		bad("needs_newline_at_the_end", tpl(`"needs":["logs.read\n"]`), nRefused),
		bad("needs_repeat", tpl(`"needs":["logs.read","logs.read"]`), nRefused),
		bad("needs_not_a_string", tpl(`"needs":[1]`), nRefused),
		bad("needs_string", tpl(`"needs":"logs.read"`), nRefused),
		bad("needs_null", tpl(`"needs":null`), nRefused),

		// The answer. bits.json has the form rules; here is how they end a template.
		good("answer_32_fields", withAnswer(manyFields(32, enum16)), 128),
		bad("answer_33_fields", withAnswer(manyFields(33, `{"type":"bool"}`)), invalid),
		bad("answer_empty", withAnswer(`{}`), invalid),
		bad("answer_null", withAnswer(`null`), invalid),
		bad("answer_list", withAnswer(`[]`), invalid),
		bad("answer_text_field", withAnswer(`{"a":{"type":"text"}}`), unknown),
		bad("answer_bad_name_beats_unknown_type", withAnswer(`{"A":{"type":"text"}}`), invalid),
		bad("answer_33_fields_beat_unknown_type", withAnswer(manyFields(33, `{"type":"text"}`)), invalid),
		bad("answer_name_newline_at_the_end", withAnswer(`{"a\n":{"type":"bool"}}`), invalid),
		bad("answer_enum_value_newline_at_the_end", withAnswer(`{"a":{"type":"enum","values":["x","y\n"]}}`), invalid),
		bad("answer_int_fraction", withAnswer(`{"a":{"type":"int","min":0,"max":1.0}}`), invalid),
		bad("answer_field_with_a_value", withAnswer(`{"a":{"type":"bool","value":true}}`), invalid),
		good("answer_code_fields", withAnswer(`{"a":{"type":"code","kind":"file"},"b":{"type":"code","kind":"symbol","nullable":true},"c":{"type":"code","kind":"location"}}`), 10),
		noIndex(bad("answer_code_with_no_index", withAnswer(`{"a":{"type":"code","kind":"file"}}`), invalid)),

		// The budget.
		good("budget_one_key", tpl(`"budget":{"minutes":1}`), 1),
		good("budget_zeros", tpl(`"budget":{"tokens":0,"cost_micro":0,"tool_calls":0,"sub_agents":0}`), 1),
		good("budget_at_safe_limit", tpl(`"budget":{"tokens":9007199254740991}`), 1),
		bad("budget_over_safe_limit", tpl(`"budget":{"tokens":9007199254740992}`), bRefused),
		bad("budget_5000_digits", tpl(`"budget":{"tokens":`+strings.Repeat("9", 5000)+`}`), bRefused),
		bad("budget_minutes_0", tpl(`"budget":{"minutes":0}`), bRefused),
		bad("budget_negative", tpl(`"budget":{"tokens":-1}`), bRefused),
		bad("budget_fraction", tpl(`"budget":{"minutes":1.0}`), bRefused),
		bad("budget_exponent", tpl(`"budget":{"minutes":1e2}`), bRefused),
		bad("budget_huge_exponent", tpl(`"budget":{"minutes":1e999}`), bRefused),
		bad("budget_string", tpl(`"budget":{"minutes":"5"}`), bRefused),
		bad("budget_true", tpl(`"budget":{"minutes":true}`), bRefused),
		bad("budget_value_null", tpl(`"budget":{"minutes":null}`), bRefused),
		bad("budget_unknown_key", tpl(`"budget":{"cost":1}`), bRefused),
		bad("budget_list", tpl(`"budget":[]`), bRefused),
		bad("budget_null", tpl(`"budget":null`), bRefused),
	}

	// Every set of broken parts, each with the first refusal in the protocol's order. The keys stand
	// in the opposite order, so a check that follows the document gives another answer.
	for set := 1; set < 32; set++ {
		has := func(bit int) bool { return set&(1<<bit) != 0 }
		pick := func(bit int, broken, whole string) string {
			if has(bit) {
				return broken
			}
			return whole
		}
		raw := `{"budget":` + pick(4, `{"minutes":0}`, `{"minutes":1}`) +
			`,"answer":{` + pick(3, `"n":{"type":"int","min":5,"max":1}`, `"n":{"type":"int","min":1,"max":5}`) +
			`,` + pick(2, `"t":{"type":"text"}`, `"t":{"type":"bool"}`) +
			`},"needs":` + pick(1, `["postgres.write"]`, `["postgres.read"]`) +
			`,"code":` + pick(0, `["nowhere.py"]`, `["README.md"]`) + `,"task":"x"}`
		var names []string
		first := ""
		for bit, p := range []struct{ name, code string }{{"code", tInvalid}, {"needs", nRefused}, {"type", unknown},
			{"form", invalid}, {"budget", bRefused}} {
			if has(bit) {
				names = append(names, p.name)
				if first == "" {
					first = p.code
				}
			}
		}
		out = append(out, bad("order_"+strings.Join(names, "_"), raw, first))
	}
	return out
}

// --- connector frames

const taskID = "0123456789abcdef0123456789abcdef"

var forms = map[string]string{
	"bool": oneBool,
	"all": `{"seen":{"type":"bool"},"errors":{"type":"int","min":-5,"max":100},"why":{"type":"enum","values":["timeout","lock","other"]},` +
		`"file":{"type":"code","kind":"file"},"symbol":{"type":"code","kind":"symbol"},"where":{"type":"code","kind":"location"},` +
		`"maybe":{"type":"code","kind":"location","nullable":true}}`,
	"fields_32": manyFields(32, `{"type":"code","kind":"location"}`),
}

const allFields = `{"seen":true,"errors":12,"why":"lock","file":"README.md","symbol":"debit","where":"billing/wallet.py:48","maybe":null}`

// The wire text of used, the counters most cases carry.
const usedText = `"model_calls":5,"tool_calls":4,"sub_agents":0,"input_tokens":9000,"output_tokens":1400,"cost_micro":7700,"currency":"NOK"`
const zeroText = `"model_calls":0,"tool_calls":0,"sub_agents":0,"input_tokens":0,"output_tokens":0,"cost_micro":0,"currency":null`
const maxText = `"model_calls":100000,"tool_calls":100000,"sub_agents":1000,"input_tokens":1000000000,"output_tokens":1000000000,"cost_micro":1000000000000,"currency":"EUR"`

func resultText(state, fields, reason, missing, part, code, counters string) string {
	q := func(s string) string {
		if s == "" {
			return "null"
		}
		return `"` + s + `"`
	}
	if fields == "" {
		fields = "null"
	}
	return `{"type":"result","task_id":"` + taskID + `","state":"` + state + `","fields":` + fields + `,"reason":` + q(reason) +
		`,"missing":` + q(missing) + `,"budget_part":` + q(part) + `,"error_code":` + q(code) + `,` + counters + `}`
}

func progressText(counters string) string {
	return `{"type":"progress","task_id":"` + taskID + `","waiting":null,` + counters + `}`
}

// builtFrames runs the connector's own builders. Each must make exactly the hand-written text.
func builtFrames(def *definition.Definition) ([]frameCase, error) {
	idx, err := codeindex.Parse([]byte(sharedIndex), def)
	if err != nil {
		return nil, err
	}
	used := frames.Counters{ModelCalls: 5, ToolCalls: 4, InputTokens: 9000, OutputTokens: 1400, CostMicro: 7700, Currency: "NOK"}
	most := frames.Counters{ModelCalls: 100000, ToolCalls: 100000, SubAgents: 1000, InputTokens: 1000000000,
		OutputTokens: 1000000000, CostMicro: 1000000000000, Currency: "EUR"}
	var out []frameCase
	var failure error
	add := func(name, form, want string) func([]byte, error) {
		return func(got []byte, err error) {
			if failure == nil && (err != nil || string(got) != want) {
				failure = fmt.Errorf("%s: got %s %v, want %s", name, got, err, want)
			}
			out = append(out, frameCase{Name: name, rawDoc: docOf(want, 0), Form: form, Built: true, Expect: "ok"})
		}
	}
	done := func(name, form, fields, want string) {
		f, err := bits.CheckForm([]byte(forms[form]), def, idx.Counts())
		if err == nil {
			var checked answer.Fields
			if checked, err = answer.ValidateFields([]byte(fields), f, idx); err == nil {
				add(name, form, resultText("done", want, "", "", "", "", usedText))(frames.BuildDone(taskID, checked, used))
				return
			}
		}
		if failure == nil {
			failure = fmt.Errorf("%s: %w", name, err)
		}
	}

	add("built_accepted", "bool", `{"type":"accepted","task_id":"`+taskID+`"}`)(frames.BuildAccepted(taskID))
	add("built_progress", "bool", progressText(usedText))(frames.BuildProgress(taskID, used, frames.Wait{}))
	add("built_progress_zero", "bool", progressText(zeroText))(frames.BuildProgress(taskID, frames.Counters{}, frames.Wait{}))
	add("built_progress_largest", "bool", progressText(maxText))(frames.BuildProgress(taskID, most, frames.Wait{}))
	add("built_progress_waiting", "bool", swapOnce(progressText(usedText), `"waiting":null`, `"waiting":"needs_answer","waits":1,"waited_s":12`))(
		frames.BuildProgress(taskID, used, frames.Wait{Reason: "needs_answer", Waits: 1, Waited: 12}))
	add("built_progress_waited", "bool", swapOnce(progressText(usedText), `"waiting":null`, `"waiting":null,"waits":2,"waited_s":37`))(
		frames.BuildProgress(taskID, used, frames.Wait{Waits: 2, Waited: 37}))
	done("built_done", "bool", oneBoolTrue, oneBoolTrue)
	// Form order and one spelling of each value, whatever the harness wrote.
	done("built_done_every_type", "all", `{ "maybe":null,"where":"billing/wallet.py:48","symbol":"debit","file":"README.md","why":"lock","errors":12,"seen":true}`, allFields)
	done("built_done_minus_zero", "all", strings.Replace(allFields, ":12,", ":-0,", 1), strings.Replace(allFields, ":12,", ":0,", 1))
	done("built_done_32_fields", "fields_32", manyFields(32, `"billing/wallet.py:48"`), manyFields(32, `"billing/wallet.py:48"`))
	for _, r := range []string{"not_found", "does_not_fit", "unclear", "needs_approval", "refused", "no_access"} {
		add("built_cannot_"+r, "bool", resultText("cannot", "", r, "", "", "", usedText))(frames.BuildCannot(taskID, r, "", "", used))
	}
	add("built_cannot_no_access_missing", "bool", resultText("cannot", "", "no_access", "postgres.read", "", "", zeroText))(
		frames.BuildCannot(taskID, "no_access", "postgres.read", "", frames.Counters{}))
	add("built_cannot_no_access_missing_write", "bool", resultText("cannot", "", "no_access", "postgres.write", "", "", zeroText))(
		frames.BuildCannot(taskID, "no_access", "postgres.write", "", frames.Counters{}))
	for _, p := range []string{"tokens", "cost", "minutes", "tool_calls", "sub_agents"} {
		add("built_cannot_budget_"+p, "bool", resultText("cannot", "", "budget", "", p, "", usedText))(frames.BuildCannot(taskID, "budget", "", p, used))
	}
	add("built_failed_no_counters", "bool", resultText("failed", "", "", "", "", "agent_unreachable", zeroText))(
		frames.BuildFailed(taskID, "agent_unreachable"))
	for _, c := range []string{"agent_timeout", "agent_failed", "result_not_json", "result_invalid", "template_refused", "needs_refused", "cancelled"} {
		add("built_failed_"+c, "bool", resultText("failed", "", "", "", "", c, usedText))(frames.BuildFailed(taskID, c, used))
	}
	return out, failure
}

const oneBoolTrue = `{"a":true}`

func connectorCases() []frameCase {
	frame := func(name, form, raw, expect string) frameCase {
		return frameCase{Name: name, rawDoc: docOf(raw, 0), Form: form, Expect: expect}
	}
	good := func(name, raw string) frameCase { return frame(name, "bool", raw, "ok") }
	bad := func(name, raw string) frameCase { return frame(name, "bool", raw, "connector_invalid") }
	accepted := `{"type":"accepted","task_id":"` + taskID + `"}`
	withID := func(id string) string { return `{"type":"accepted","task_id":` + id + `}` }
	progress := progressText(usedText)
	wait := func(reason, waits, waited string) string {
		return swapOnce(progress, `"waiting":null`, `"waiting":`+reason+`,"waits":`+waits+`,"waited_s":`+waited)
	}
	doneOne := resultText("done", oneBoolTrue, "", "", "", "", usedText)
	cannot := func(reason, missing, part string) string {
		return resultText("cannot", "", reason, missing, part, "", usedText)
	}
	failed := func(code string) string { return resultText("failed", "", "", "", "", code, usedText) }
	fields := func(f string) string { return resultText("done", f, "", "", "", "", usedText) }

	out := []frameCase{
		good("white_space_and_key_order", "{ \"task_id\" : \""+taskID+"\",\n\"type\":\"accepted\" }\n"),
		good("letters_as_escapes", `{"type":"\u0061ccepted","task_id":"`+taskID+`"}`),
		{Name: "frame_16384_bytes", rawDoc: docOf(doneOne, 16384), Form: "bool", Expect: "ok"},
		{Name: "frame_16385_bytes", rawDoc: docOf(doneOne, 16385), Form: "bool", Expect: "connector_invalid"},

		// The document.
		bad("empty", ``),
		bad("not_json", `accepted`),
		bad("cut_off", accepted[:len(accepted)-1]),
		bad("list", `[`+accepted+`]`),
		bad("two_frames", accepted+accepted),
		bad("byte_order_mark", "\ufeff"+accepted),
		bad("invalid_utf8", swapOnce(accepted, "accepted", "accepted\xff")),
		bad("key_given_twice", swapOnce(accepted, `{`, `{"type":"accepted",`)),
		bad("nan_counter", swapOnce(progress, `"model_calls":5`, `"model_calls":NaN`)),

		// The type and the task id.
		bad("type_missing", `{"task_id":"`+taskID+`"}`),
		bad("type_unknown", swapOnce(accepted, "accepted", "note")),
		bad("type_task", swapOnce(accepted, "accepted", "task")),
		bad("type_upper_case", swapOnce(accepted, "accepted", "Accepted")),
		bad("type_null", swapOnce(accepted, `"accepted"`, `null`)),
		bad("task_id_missing", `{"type":"accepted"}`),
		bad("task_id_upper_case", withID(`"`+strings.ToUpper(taskID)+`"`)),
		bad("task_id_31", withID(`"`+taskID[1:]+`"`)),
		bad("task_id_33", withID(`"0`+taskID+`"`)),
		bad("task_id_newline_at_the_end", withID(`"`+taskID+`\n"`)),
		bad("task_id_number", withID(`1`)),
		bad("task_id_null", withID(`null`)),
		bad("accepted_extra_key", swapOnce(accepted, `{`, `{"note":"x",`)),
		bad("accepted_with_counters", swapOnce(accepted, `{`, `{`+usedText+`,`)),

		// Progress.
		bad("progress_waiting_without_waits", swapOnce(progress, `"waiting":null`, `"waiting":"needs_approval"`)),
		good("progress_first_wait", wait(`"needs_approval"`, `1`, `0`)),
		good("progress_first_wait_over", wait(`null`, `2`, `37`)),
		good("progress_second_wait", wait(`"needs_login"`, `3`, `37`)),
		good("progress_second_wait_over_most", wait(`null`, `4`, `900`)),
		good("progress_waiting_needs_answer", wait(`"needs_answer"`, `1`, `12`)),
		good("progress_waiting_needs_access", wait(`"needs_access"`, `1`, `0`)),
		bad("progress_waiting_reason_not_on_the_list", wait(`"needs_money"`, `1`, `0`)),
		bad("progress_waiting_reason_is_a_text", wait(`"please say yes"`, `1`, `0`)),
		bad("progress_waiting_null_while_odd", wait(`null`, `1`, `0`)),
		bad("progress_waiting_reason_while_even", wait(`"needs_approval"`, `2`, `0`)),
		bad("progress_waits_zero", wait(`null`, `0`, `0`)),
		bad("progress_waits_over", wait(`"needs_approval"`, `5`, `0`)),
		bad("progress_waits_negative", wait(`"needs_approval"`, `-1`, `0`)),
		bad("progress_waits_fraction", wait(`"needs_approval"`, `1.0`, `0`)),
		bad("progress_waits_true", wait(`"needs_approval"`, `true`, `0`)),
		bad("progress_waits_null", wait(`null`, `null`, `0`)),
		bad("progress_waited_over", wait(`null`, `2`, `901`)),
		bad("progress_waited_negative", wait(`null`, `2`, `-1`)),
		bad("progress_waited_text", wait(`null`, `2`, `"37"`)),
		bad("progress_waits_alone", swapOnce(progress, `"waiting":null`, `"waiting":null,"waits":2`)),
		bad("progress_waited_alone", swapOnce(progress, `"waiting":null`, `"waiting":null,"waited_s":2`)),
		bad("progress_waiting_false", swapOnce(progress, `"waiting":null`, `"waiting":false`)),
		bad("progress_waiting_missing", swapOnce(progress, `"waiting":null,`, ``)),
		bad("progress_extra_key", swapOnce(progress, `{`, `{"note":"x",`)),
		bad("progress_wait_with_a_question", swapOnce(wait(`"needs_answer"`, `1`, `0`), `{`, `{"text":"which one?",`)),
		bad("progress_with_a_state", swapOnce(progress, `{`, `{"state":"running",`)),

		// The currency.
		good("currency_usd_no_cost_yet", progressText(swapOnce(zeroText, `null`, `"USD"`))),
		good("currency_sek", swapOnce(progress, "NOK", "SEK")),
		good("currency_dkk", swapOnce(progress, "NOK", "DKK")),
		bad("currency_not_on_the_list", swapOnce(progress, "NOK", "GBP")),
		bad("currency_lower_case", swapOnce(progress, "NOK", "nok")),
		bad("currency_empty", swapOnce(progress, "NOK", "")),
		bad("currency_number", swapOnce(progress, `"NOK"`, `578`)),
		bad("currency_null_with_a_cost", swapOnce(progress, `"NOK"`, `null`)),
		bad("currency_missing", swapOnce(progress, `,"currency":"NOK"`, ``)),

		// The outcome of a result.
		bad("state_waiting", swapOnce(doneOne, `"done"`, `"waiting_for_person"`)),
		bad("state_running", swapOnce(doneOne, `"done"`, `"running"`)),
		bad("state_null", swapOnce(doneOne, `"done"`, `null`)),
		bad("result_key_missing", swapOnce(doneOne, `"missing":null,`, ``)),
		bad("result_with_a_report_id", swapOnce(doneOne, `{"type"`, `{"report_id":"x","type"`)),
		bad("result_with_waiting", swapOnce(doneOne, `{"type"`, `{"waiting":null,"type"`)),
		bad("result_with_waits", swapOnce(doneOne, `{"type"`, `{"waits":2,"waited_s":37,"type"`)),
		bad("done_no_fields", fields(`null`)),
		bad("done_with_a_reason", resultText("done", oneBoolTrue, "not_found", "", "", "", usedText)),
		bad("done_with_missing", resultText("done", oneBoolTrue, "", "postgres.read", "", "", usedText)),
		bad("done_with_a_budget_part", resultText("done", oneBoolTrue, "", "", "tokens", "", usedText)),
		bad("done_with_an_error_code", resultText("done", oneBoolTrue, "", "", "", "cancelled", usedText)),
		bad("cannot_offline", cannot("offline", "", "")),
		bad("cannot_unknown_reason", cannot("no_time", "", "")),
		bad("cannot_no_reason", cannot("", "", "")),
		bad("cannot_with_fields", resultText("cannot", oneBoolTrue, "not_found", "", "", "", usedText)),
		bad("cannot_with_empty_fields", resultText("cannot", `{}`, "not_found", "", "", "", usedText)),
		bad("cannot_with_an_error_code", resultText("cannot", "", "not_found", "", "", "cancelled", usedText)),
		bad("missing_with_another_reason", cannot("not_found", "postgres.read", "")),
		bad("missing_with_budget", cannot("budget", "postgres.read", "tokens")),
		bad("missing_not_on_the_list", cannot("no_access", "oracle.read", "")),
		bad("missing_forbidden", cannot("no_access", "github.write", "")),
		bad("missing_empty_string", swapOnce(cannot("no_access", "", ""), `"missing":null`, `"missing":""`)),
		bad("budget_no_part", cannot("budget", "", "")),
		bad("budget_unknown_part", cannot("budget", "", "cost_micro")),
		bad("budget_part_with_another_reason", cannot("no_access", "", "tokens")),
		// The table allows every error code, also those the broker gives itself.
		good("failed_agent_lost", failed("agent_lost")),
		good("failed_connector_invalid", failed("connector_invalid")),
		good("failed_deadline", failed("deadline")),
		bad("failed_unknown_code", failed("disk_full")),
		bad("failed_no_code", failed("")),
		bad("failed_with_fields", resultText("failed", oneBoolTrue, "", "", "", "cancelled", usedText)),
		bad("failed_with_a_reason", resultText("failed", "", "refused", "", "", "cancelled", usedText)),
		bad("failed_with_missing", resultText("failed", "", "", "postgres.read", "", "cancelled", usedText)),
		bad("failed_with_a_budget_part", resultText("failed", "", "", "", "tokens", "cancelled", usedText)),

		// The fields of a done result.
		good("bool_false", fields(`{"a":false}`)),
		bad("bool_number", fields(`{"a":1}`)),
		bad("bool_string", fields(`{"a":"true"}`)),
		bad("bool_null_not_nullable", fields(`{"a":null}`)),
		bad("bool_object", fields(`{"a":{}}`)),
		bad("fields_empty", fields(`{}`)),
		bad("fields_extra", fields(`{"a":true,"note":"x"}`)),
		bad("fields_other_name", fields(`{"b":true}`)),
		bad("fields_key_twice", fields(`{"a":true,"a":true}`)),
		bad("fields_list", fields(`[true]`)),
		bad("fields_string", fields(`"a"`)),
	}

	// Each counter: its limit, one over it, and what is not a whole number.
	for _, c := range []struct {
		key, used string
		max       int64
	}{{"model_calls", "5", 100000}, {"tool_calls", "4", 100000}, {"sub_agents", "0", 1000}, {"input_tokens", "9000", 1000000000},
		{"output_tokens", "1400", 1000000000}, {"cost_micro", "7700", 1000000000000}} {
		set := func(v string) string { return swapOnce(progress, `"`+c.key+`":`+c.used, `"`+c.key+`":`+v) }
		out = append(out,
			good(c.key+"_at_the_limit", set(fmt.Sprint(c.max))),
			bad(c.key+"_over_the_limit", set(fmt.Sprint(c.max+1))),
			bad(c.key+"_negative", set("-1")),
			bad(c.key+"_fraction", set("1.0")),
			bad(c.key+"_exponent", set("1e2")),
			bad(c.key+"_string", set(`"1"`)),
			bad(c.key+"_true", set("true")),
			bad(c.key+"_null", set("null")))
	}
	out = append(out, good("counter_minus_zero", swapOnce(progress, `"sub_agents":0`, `"sub_agents":-0`)),
		bad("counter_missing", swapOnce(progress, `"sub_agents":0,`, ``)),
		bad("result_counter_over_the_limit", swapOnce(doneOne, `"sub_agents":0`, `"sub_agents":1001`)))

	// One value at a time in the form with every type.
	for _, c := range []struct{ name, old, new, expect string }{
		{"int_at_min", `12`, `-5`, "ok"},
		{"int_at_max", `12`, `100`, "ok"},
		{"int_below_min", `12`, `-6`, "connector_invalid"},
		{"int_above_max", `12`, `101`, "connector_invalid"},
		{"int_fraction", `12`, `1.0`, "connector_invalid"},
		{"int_exponent", `12`, `1e1`, "connector_invalid"},
		{"int_string", `12`, `"12"`, "connector_invalid"},
		{"int_true", `12`, `true`, "connector_invalid"},
		{"int_null_not_nullable", `12`, `null`, "connector_invalid"},
		{"enum_other_value", `"lock"`, `"deadlock"`, "connector_invalid"},
		{"enum_upper_case", `"lock"`, `"Lock"`, "connector_invalid"},
		{"enum_newline_at_the_end", `"lock"`, `"lock\n"`, "connector_invalid"},
		{"enum_position", `"lock"`, `1`, "connector_invalid"},
		{"enum_list", `"lock"`, `["lock"]`, "connector_invalid"},
		{"enum_letters_as_escapes", `"lock"`, `"\u006cock"`, "ok"},
		{"file_other", `"README.md"`, `"readme.md"`, "connector_invalid"},
		{"file_with_a_line", `"README.md"`, `"README.md:1"`, "connector_invalid"},
		{"file_dot_dot", `"README.md"`, `"billing/../README.md"`, "connector_invalid"},
		{"file_is_a_symbol", `"README.md"`, `"debit"`, "connector_invalid"},
		{"symbol_other", `"debit"`, `"credit"`, "connector_invalid"},
		{"symbol_is_a_file", `"debit"`, `"README.md"`, "connector_invalid"},
		{"location_line_1", `"billing/wallet.py:48"`, `"billing/wallet.py:1"`, "ok"},
		{"location_line_0", `"billing/wallet.py:48"`, `"billing/wallet.py:0"`, "connector_invalid"},
		{"location_line_after_the_last", `"billing/wallet.py:48"`, `"billing/wallet.py:49"`, "connector_invalid"},
		{"location_line_negative", `"billing/wallet.py:48"`, `"billing/wallet.py:-1"`, "connector_invalid"},
		{"location_line_leading_zero", `"billing/wallet.py:48"`, `"billing/wallet.py:048"`, "connector_invalid"},
		{"location_line_plus", `"billing/wallet.py:48"`, `"billing/wallet.py:+48"`, "connector_invalid"},
		{"location_line_space", `"billing/wallet.py:48"`, `"billing/wallet.py: 48"`, "connector_invalid"},
		{"location_line_underscore", `"billing/wallet.py:48"`, `"billing/wallet.py:4_8"`, "connector_invalid"},
		{"location_line_other_digits", `"billing/wallet.py:48"`, `"billing/wallet.py:٤٨"`, "connector_invalid"},
		{"location_line_newline_at_the_end", `"billing/wallet.py:48"`, `"billing/wallet.py:48\n"`, "connector_invalid"},
		{"location_line_2_to_64_plus_1", `"billing/wallet.py:48"`, `"billing/wallet.py:18446744073709551617"`, "connector_invalid"},
		{"location_no_line", `"billing/wallet.py:48"`, `"billing/wallet.py"`, "connector_invalid"},
		{"location_empty_line", `"billing/wallet.py:48"`, `"billing/wallet.py:"`, "connector_invalid"},
		{"location_two_lines", `"billing/wallet.py:48"`, `"billing/wallet.py:1:2"`, "connector_invalid"},
		{"location_unknown_file", `"billing/wallet.py:48"`, `"other.py:1"`, "connector_invalid"},
		{"location_dot_dot", `"billing/wallet.py:48"`, `"billing/../README.md:1"`, "connector_invalid"},
		{"location_empty_file", `"billing/wallet.py:48"`, `"empty.txt:1"`, "connector_invalid"},
		{"nullable_with_a_value", `"maybe":null`, `"maybe":"README.md:12"`, "ok"},
		{"nullable_with_a_bad_value", `"maybe":null`, `"maybe":"README.md:13"`, "connector_invalid"},
		{"nullable_left_out", `,"maybe":null`, ``, "connector_invalid"},
		{"field_text_added", `"maybe":null`, `"maybe":null,"note":"the customer is …"`, "connector_invalid"},
	} {
		out = append(out, frame(c.name, "all", fields(swapOnce(allFields, c.old, c.new)), c.expect))
	}
	out = append(out,
		frame("fields_in_another_order", "all", fields(`{"where":"README.md:1","seen":false,"maybe":null,"errors":0,"file":"empty.txt","symbol":"Wallet","why":"other"}`), "ok"),
		frame("31_of_32_fields", "fields_32", fields(manyFields(31, `"README.md:1"`)), "connector_invalid"),
		frame("33_for_32_fields", "fields_32", fields(manyFields(33, `"README.md:1"`)), "connector_invalid"))
	return out
}

// --- broker frames

func brokerCases() []frameCase {
	good := func(name, raw string) frameCase { return frameCase{Name: name, rawDoc: docOf(raw, 0), Expect: "ok"} }
	bad := func(name, raw string) frameCase {
		return frameCase{Name: name, rawDoc: docOf(raw, 0), Expect: "refused"}
	}
	task := func(id, def, template string) string {
		return `{"type":"task","task_id":` + id + `,"definition":` + def + `,"template":` + template + `}`
	}
	id := `"` + taskID + `"`
	whole := task(id, `"1"`, tpl(`"budget":{"tokens":200000,"cost_micro":5000000,"minutes":10,"tool_calls":40,"sub_agents":2}`))
	cancel := `{"type":"cancel","task_id":` + id + `}`
	nested := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	return []frameCase{
		good("task", whole),
		good("task_other_key_order_and_spaces", `{"template": `+tpl("")+`, "definition": "1", "task_id": `+id+`, "type": "task"}`),
		{Name: "task_131072_bytes", rawDoc: docOf(whole, 131072), Expect: "ok"},
		{Name: "task_131073_bytes", rawDoc: docOf(whole, 131073), Expect: "refused"},
		good("task_template_not_valid", task(id, `"1"`, `{}`)),
		good("task_template_not_an_object", task(id, `"1"`, `null`)),
		good("task_another_definition", task(id, `"2"`, `{}`)),
		good("task_depth_64", task(id, `"1"`, nested(63))),
		bad("task_depth_65", task(id, `"1"`, nested(64))),
		bad("task_key_twice_in_the_template", task(id, `"1"`, `{"task":"x","task":"x"}`)),
		bad("task_key_twice", strings.Replace(whole, `{`, `{"type":"task",`, 1)),
		bad("task_extra_key", strings.Replace(whole, `{`, `{"x":1,`, 1)),
		bad("task_no_template", `{"type":"task","task_id":`+id+`,"definition":"1"}`),
		bad("task_template_key_upper_case", `{"type":"task","task_id":`+id+`,"definition":"1","Template":{}}`),
		bad("task_definition_number", task(id, `1`, `{}`)),
		bad("task_definition_null", task(id, `null`, `{}`)),
		bad("task_id_upper_case", task(strings.ToUpper(id), `"1"`, `{}`)),
		bad("task_id_number", task(`1`, `"1"`, `{}`)),
		bad("task_id_newline_at_the_end", task(`"`+taskID+`\n"`, `"1"`, `{}`)),
		bad("task_byte_order_mark", "\ufeff"+whole),
		bad("task_invalid_utf8", task(id, `"1"`, `"`+"\xff"+`"`)),
		bad("task_nan", task(id, `"1"`, `NaN`)),
		bad("task_two_frames", whole+cancel),
		good("cancel", cancel),
		bad("cancel_extra_key", strings.Replace(cancel, `{`, `{"reason":"x",`, 1)),
		bad("cancel_no_task_id", `{"type":"cancel"}`),
		bad("cancel_task_id_null", `{"type":"cancel","task_id":null}`),
		bad("type_unknown", `{"type":"run","task_id":`+id+`}`),
		bad("type_missing", `{"task_id":`+id+`}`),
		bad("not_an_object", `[]`),
		bad("empty", ``),
	}
}

// unmarshalFrames reads a committed frames.json.
func unmarshalFrames(raw []byte) (*framesFile, error) {
	var f framesFile
	return &f, json.Unmarshal(raw, &f)
}

// swapOnce replaces a text that is there exactly once.
func swapOnce(s, old, new string) string {
	if strings.Count(s, old) != 1 {
		panic("vectorgen: " + old + " is not there once")
	}
	return strings.Replace(s, old, new, 1)
}
