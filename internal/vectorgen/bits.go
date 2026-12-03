// Package vectorgen makes the shared test vectors in testdata/vectors/. Both the connector (Go)
// and the broker (Python) run them.
//
// Every expected answer is written here by hand, worked from PROTOCOL.md. Generation fails if
// the Go implementation disagrees, so the vectors never just repeat what the code does.
//
// Regenerate: UPDATE_VECTORS=1 go test ./internal/vectorgen
package vectorgen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/definition"
)

// CodeIndexCounts is the code_index of a form case.
type CodeIndexCounts struct {
	Files   int64 `json:"files"`
	Symbols int64 `json:"symbols"`
	Lines   int64 `json:"lines"`
}

type formCase struct {
	Name      string           `json:"name"`
	Form      json.RawMessage  `json:"form"`
	CodeIndex *CodeIndexCounts `json:"code_index"`
	Bits      *int             `json:"bits,omitempty"`
	Error     string           `json:"error,omitempty"`
}

type allowanceParts struct {
	NEnd      string `json:"n_end"`
	NCounters string `json:"n_counters"`
	NTime     string `json:"n_time"`
	NQueue    string `json:"n_queue"`
	NWaits    string `json:"n_waits"`
}

type allowanceCase struct {
	Name       string         `json:"name"`
	MaxMinutes int64          `json:"max_minutes"`
	Parts      allowanceParts `json:"parts"`
	Bits       int            `json:"bits"`
}

type helloCase struct {
	Name               string `json:"name"`
	OfferedDefinitions int    `json:"offered_definitions"`
	Bits               int    `json:"bits"`
}

type bitsFile struct {
	Definition       string          `json:"definition"`
	FormBits         []formCase      `json:"form_bits"`
	OutcomeAllowance []allowanceCase `json:"outcome_allowance"`
	HelloChangeBits  []helloCase     `json:"hello_change_bits"`
}

// A form case as written by hand: the expected bits, or the expected error code.
type formSpec struct {
	name  string
	form  string
	idx   *CodeIndexCounts
	bits  int
	error string
}

func ok(name, form string, idx *CodeIndexCounts, b int) formSpec {
	return formSpec{name: name, form: form, idx: idx, bits: b}
}

func refused(name, form string, idx *CodeIndexCounts, code string) formSpec {
	return formSpec{name: name, form: form, idx: idx, error: code}
}

const (
	invalid = "form_invalid"
	unknown = "unknown_field_type"
)

// manyFields is a form of n fields f00, f01, … each the given field JSON.
func manyFields(n int, field string) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"f%02d":%s`, i, field)
	}
	b.WriteString("}")
	return b.String()
}

const enum16 = `{"type":"enum","values":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p"]}`
const enum3 = `{"type":"enum","values":["x","y","z"]}`

func formSpecs() []formSpec {
	small := &CodeIndexCounts{Files: 3, Symbols: 3, Lines: 100}
	empty := &CodeIndexCounts{Files: 0, Symbols: 0, Lines: 0}
	huge := &CodeIndexCounts{Files: 20000, Symbols: 50000, Lines: 10000000}
	return []formSpec{
		// Exact powers of two and the numbers just past them.
		ok("single_bool", `{"refill_seen":{"type":"bool"}}`, nil, 1),
		ok("bool_nullable", `{"a":{"type":"bool","nullable":true}}`, nil, 2),
		ok("nullable_false_is_not_nullable", `{"a":{"type":"bool","nullable":false}}`, nil, 1),
		ok("enum_16", `{"a":`+enum16+`}`, nil, 4),
		ok("enum_16_nullable_17", `{"a":`+strings.TrimSuffix(enum16, "}")+`,"nullable":true}}`, nil, 5),
		ok("enum_2", `{"a":{"type":"enum","values":["no","yes"]}}`, nil, 1),
		ok("int_0_255", `{"a":{"type":"int","min":0,"max":255}}`, nil, 8),
		ok("int_0_256", `{"a":{"type":"int","min":0,"max":256}}`, nil, 9),
		ok("int_single_value", `{"a":{"type":"int","min":5,"max":5}}`, nil, 0),
		ok("int_negative_range", `{"a":{"type":"int","min":-8,"max":7}}`, nil, 4),
		ok("int_max_range_65535", `{"a":{"type":"int","min":0,"max":65535}}`, nil, 16),
		ok("int_at_safe_limits", `{"a":{"type":"int","min":9007199254740991,"max":9007199254740991},"b":{"type":"int","min":-9007199254740991,"max":-9007199254740990}}`, nil, 1),
		ok("product_exactly_16", `{"a":{"type":"bool"},"b":{"type":"bool"},"c":{"type":"enum","values":["w","x","y","z"]}}`, nil, 4),
		ok("product_9_is_2_to_3_plus_1", `{"a":`+enum3+`,"b":`+enum3+`}`, nil, 4),
		// Rounded once at the end, never per field.
		ok("three_enum3_27_not_6", `{"a":`+enum3+`,"b":`+enum3+`,"c":`+enum3+`}`, nil, 5),
		ok("five_enum3_243_not_10", `{"a":`+enum3+`,"b":`+enum3+`,"c":`+enum3+`,"d":`+enum3+`,"e":`+enum3+`}`, nil, 8),
		ok("product_33_just_above_32", `{"a":`+enum3+`,"b":{"type":"int","min":0,"max":10}}`, nil, 6),
		ok("product_31_just_below_32", `{"a":{"type":"int","min":1,"max":31}}`, nil, 5),
		ok("max_32_fields_enum16", manyFields(32, enum16), nil, 128),
		// Code fields.
		ok("code_file", `{"a":{"type":"code","kind":"file"}}`, small, 2),
		ok("code_symbol_nullable", `{"a":{"type":"code","kind":"symbol","nullable":true}}`, small, 2),
		ok("code_location", `{"a":{"type":"code","kind":"location"}}`, small, 7),
		ok("code_nullable_on_empty_index", `{"a":{"type":"code","kind":"file","nullable":true}}`, empty, 0),
		ok("code_location_10m_lines", `{"a":{"type":"code","kind":"location"}}`, huge, 24),
		ok("code_huge_product", `{"a":{"type":"code","kind":"location"},"b":{"type":"code","kind":"location"},"c":{"type":"code","kind":"location"},"d":{"type":"code","kind":"location"},"e":{"type":"code","kind":"symbol"},"f":{"type":"code","kind":"file","nullable":true}}`, huge, 123),
		ok("code_8_locations_10m_lines", manyFields(8, `{"type":"code","kind":"location"}`), huge, 187),
		ok("no_code_field_with_index", `{"a":{"type":"bool"}}`, small, 1),
		refused("code_with_no_index", `{"a":{"type":"code","kind":"file"}}`, nil, invalid),
		refused("code_nullable_with_no_index", `{"a":{"type":"code","kind":"file","nullable":true}}`, nil, invalid),
		refused("code_on_empty_index", `{"a":{"type":"code","kind":"file"}}`, empty, invalid),
		refused("code_bad_kind", `{"a":{"type":"code","kind":"line"}}`, small, invalid),
		// Field types.
		refused("unknown_type", `{"a":{"type":"text"}}`, nil, unknown),
		refused("unknown_type_with_extra_keys", `{"a":{"type":"string","max_chars":10}}`, nil, unknown),
		refused("unknown_type_beats_other_breaks", `{"a":{"type":"int","min":5,"max":1},"b":{"type":"text"}}`, nil, unknown),
		refused("type_not_a_string", `{"a":{"type":1}}`, nil, invalid),
		refused("type_missing", `{"a":{"nullable":true}}`, nil, invalid),
		refused("field_not_an_object", `{"a":"bool"}`, nil, invalid),
		// Form shape comes before field types.
		refused("zero_fields", `{}`, nil, invalid),
		refused("33_fields", manyFields(33, `{"type":"bool"}`), nil, invalid),
		refused("33_fields_one_unknown_type", strings.TrimSuffix(manyFields(32, `{"type":"bool"}`), "}")+`,"f32":{"type":"text"}}`, nil, invalid),
		refused("bad_name_upper", `{"Refill":{"type":"bool"}}`, nil, invalid),
		refused("bad_name_digit_first", `{"1a":{"type":"bool"}}`, nil, invalid),
		refused("bad_name_33_chars", `{"abcdefghijklmnopqrstuvwxyz0123456":{"type":"bool"}}`, nil, invalid),
		refused("bad_name_with_unknown_type", `{"Bad":{"type":"text"}}`, nil, invalid),
		refused("form_not_an_object", `[{"type":"bool"}]`, nil, invalid),
		// Keys of a field.
		refused("extra_key", `{"a":{"type":"bool","label":"x"}}`, nil, invalid),
		refused("bool_with_min", `{"a":{"type":"bool","min":0}}`, nil, invalid),
		refused("int_missing_max", `{"a":{"type":"int","min":0}}`, nil, invalid),
		refused("nullable_not_bool", `{"a":{"type":"bool","nullable":"yes"}}`, nil, invalid),
		refused("nullable_null", `{"a":{"type":"bool","nullable":null}}`, nil, invalid),
		// Int rules.
		refused("int_range_65536", `{"a":{"type":"int","min":0,"max":65536}}`, nil, invalid),
		refused("int_min_over_max", `{"a":{"type":"int","min":5,"max":1}}`, nil, invalid),
		refused("int_over_safe_limit", `{"a":{"type":"int","min":9007199254740991,"max":9007199254740992}}`, nil, invalid),
		refused("int_under_safe_limit", `{"a":{"type":"int","min":-9007199254740992,"max":-9007199254740991}}`, nil, invalid),
		refused("int_written_as_fraction", `{"a":{"type":"int","min":0,"max":1.0}}`, nil, invalid),
		refused("int_written_with_exponent", `{"a":{"type":"int","min":0,"max":1e2}}`, nil, invalid),
		refused("int_as_string", `{"a":{"type":"int","min":0,"max":"10"}}`, nil, invalid),
		refused("int_as_bool", `{"a":{"type":"int","min":0,"max":true}}`, nil, invalid),
		// Enum rules.
		refused("enum_duplicate_values", `{"a":{"type":"enum","values":["x","y","x"]}}`, nil, invalid),
		refused("enum_one_value", `{"a":{"type":"enum","values":["x"]}}`, nil, invalid),
		refused("enum_17_values", `{"a":{"type":"enum","values":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]}}`, nil, invalid),
		refused("enum_bad_value", `{"a":{"type":"enum","values":["x","Y"]}}`, nil, invalid),
		refused("enum_value_not_string", `{"a":{"type":"enum","values":["x",1]}}`, nil, invalid),
		refused("enum_values_not_list", `{"a":{"type":"enum","values":"x,y"}}`, nil, invalid),
	}
}

// allowanceSpec: hand-worked from PROTOCOL.md with definition 1 (A = 32, B = 5, C = 8, E = 11,
// R = 4; views 4 × 4 × 3 × 4 × 48; edges 30, 60, 120, 300, then every 300; grace 30; waits 900).
// N_queue = N_time + 1. N = 56 × 9216 × N_time × N_queue × N_waits.
var allowanceSpecs = []struct {
	name    string
	minutes int64
	parts   allowanceParts
	bits    int
}{
	// deadline 930 s: edges 30 60 120 300 600 900 + deadline = 7; queue 8; W = 4 × 7 × 8 / 2 = 112.
	// N = 365804716032, between 2^38 and 2^39.
	{"max_minutes_0", 0, allowanceParts{NEnd: "56", NCounters: "9216", NTime: "7", NQueue: "8", NWaits: "12657"}, 39},
	// deadline 990 s: the same 7.
	{"max_minutes_1", 1, allowanceParts{NEnd: "56", NCounters: "9216", NTime: "7", NQueue: "8", NWaits: "12657"}, 39},
	// deadline 1170 s: the same 7 (1200 is past it).
	{"max_minutes_4", 4, allowanceParts{NEnd: "56", NCounters: "9216", NTime: "7", NQueue: "8", NWaits: "12657"}, 39},
	// deadline 1530 s: … 900 1200 1500 + deadline = 9; queue 10; W = 180.
	// N = 1513343139840, between 2^40 and 2^41.
	{"max_minutes_10", 10, allowanceParts{NEnd: "56", NCounters: "9216", NTime: "9", NQueue: "10", NWaits: "32581"}, 41},
	// deadline 4530 s: 30 60 120 and 300 … 4500 (15) + deadline = 19; queue 20; W = 760.
	// N = 113426123489280, between 2^46 and 2^47.
	{"max_minutes_60", 60, allowanceParts{NEnd: "56", NCounters: "9216", NTime: "19", NQueue: "20", NWaits: "578361"}, 47},
}

// A + 2 + D + 1 with A = 32.
var helloSpecs = []helloCase{
	{Name: "one_definition_offered", OfferedDefinitions: 1, Bits: 36},
	{Name: "two_definitions_offered", OfferedDefinitions: 2, Bits: 37},
}

// Bits returns the bytes of testdata/vectors/bits.json. It fails if the implementation disagrees
// with any hand-worked answer.
func Bits() ([]byte, error) {
	def, err := definition.V1()
	if err != nil {
		return nil, err
	}
	out := bitsFile{Definition: def.Version}
	for _, s := range formSpecs() {
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(s.form)); err != nil {
			return nil, fmt.Errorf("%s: the form is not JSON: %w", s.name, err)
		}
		var idx *bits.CodeCounts
		if s.idx != nil {
			idx = &bits.CodeCounts{Files: s.idx.Files, Symbols: s.idx.Symbols, Lines: s.idx.Lines}
		}
		form, err := bits.CheckForm(compact.Bytes(), def, idx)
		c := formCase{Name: s.name, Form: json.RawMessage(compact.Bytes()), CodeIndex: s.idx}
		if s.error != "" {
			if err == nil || err.Error() != s.error {
				return nil, fmt.Errorf("%s: got %v, want %s", s.name, err, s.error)
			}
			c.Error = s.error
		} else {
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s.name, err)
			}
			if got := bits.FormBits(form); got != s.bits {
				return nil, fmt.Errorf("%s: got %d bits, want %d", s.name, got, s.bits)
			}
			b := s.bits
			c.Bits = &b
		}
		out.FormBits = append(out.FormBits, c)
	}
	for _, s := range allowanceSpecs {
		a, err := bits.OutcomeAllowance(def, s.minutes)
		if err != nil {
			return nil, err
		}
		got := allowanceParts{NEnd: a.NEnd.String(), NCounters: a.NCounters.String(), NTime: a.NTime.String(),
			NQueue: a.NQueue.String(), NWaits: a.NWaits.String()}
		if got != s.parts || a.Bits != s.bits {
			return nil, fmt.Errorf("%s: got %+v %d bits, want %+v %d", s.name, got, a.Bits, s.parts, s.bits)
		}
		out.OutcomeAllowance = append(out.OutcomeAllowance, allowanceCase{s.name, s.minutes, s.parts, s.bits})
	}
	for _, s := range helloSpecs {
		got, err := bits.HelloChangeBits(def, s.OfferedDefinitions)
		if err != nil || got != s.Bits {
			return nil, fmt.Errorf("%s: got %d %v, want %d", s.Name, got, err, s.Bits)
		}
		out.HelloChangeBits = append(out.HelloChangeBits, s)
	}
	return encode(out)
}

// encode writes v as JSON with a 2-space indent, no HTML escaping, and a trailing newline.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
