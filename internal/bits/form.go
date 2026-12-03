// Package bits checks answer forms and counts bits exactly as PROTOCOL.md § Fields and § Bits
// say: form bits, the outcome allowance and the charge for a changed hello. Every count uses whole
// numbers (math/big), never floats, so the connector and the broker always agree.
package bits

import (
	"errors"
	"math/big"

	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// The two refusal codes of a form. Their Error() is the exact code string.
var (
	ErrUnknownFieldType = errors.New("unknown_field_type")
	ErrFormInvalid      = errors.New("form_invalid")
)

// CodeCounts are the sizes of the code index the connector and the broker share: the number of
// files, the number of symbols, and the total number of lines across all files.
type CodeCounts struct {
	Files   int64
	Symbols int64
	Lines   int64
}

// Field is one checked field of a form.
type Field struct {
	Name     string
	Type     string // bool, int, enum or code
	Min, Max int64  // int
	Values   []string
	Kind     string // code: file, symbol or location
	Nullable bool
	// Possible is the number of values the field can hold, null included when nullable.
	Possible *big.Int
}

// Form is a checked form, its fields in document order.
type Form []Field

var fieldTypes = map[string]bool{"bool": true, "int": true, "enum": true, "code": true}

// CheckForm checks the answer form raw (a JSON object of name → field) against def and the code
// index counts idx (nil when the two sides share no code index, which allows no code field).
//
// The order of checks, so both sides return the same code (PROTOCOL.md § Fields):
//  1. raw must be one JSON object, no key given twice anywhere, with min_fields to max_fields
//     keys, each a valid field name. Else form_invalid.
//  2. If any field is an object whose "type" is a string that is not a field type:
//     unknown_field_type.
//  3. Any other broken rule: form_invalid.
func CheckForm(raw []byte, def *definition.Definition, idx *CodeCounts) (Form, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, ErrFormInvalid
	}
	return CheckFormTree(tree, def, idx)
}

// CheckFormTree is CheckForm for a value strictjson.Parse has already read.
func CheckFormTree(tree any, def *definition.Definition, idx *CodeCounts) (Form, error) {
	obj, ok := tree.(*strictjson.Object)
	if !ok {
		return nil, ErrFormInvalid
	}
	n := len(obj.Keys)
	if n < def.Template.Answer.MinFields || n > def.Template.Answer.MaxFields {
		return nil, ErrFormInvalid
	}
	for _, name := range obj.Keys {
		if !def.FieldNameOK(name) {
			return nil, ErrFormInvalid
		}
	}
	for _, name := range obj.Keys {
		if f, ok := obj.Values[name].(*strictjson.Object); ok {
			if t, ok := f.Values["type"].(string); ok && !fieldTypes[t] {
				return nil, ErrUnknownFieldType
			}
		}
	}
	form := make(Form, 0, n)
	for _, name := range obj.Keys {
		f, err := CheckField(name, obj.Values[name], def, idx)
		if err != nil {
			return nil, err
		}
		form = append(form, f)
	}
	return form, nil
}

// CheckField checks one field object of a strictjson tree. Every refusal is ErrFormInvalid.
func CheckField(name string, v any, def *definition.Definition, idx *CodeCounts) (Field, error) {
	f := Field{Name: name}
	obj, ok := v.(*strictjson.Object)
	if !ok {
		return f, ErrFormInvalid
	}
	t, ok := obj.Values["type"].(string)
	if !ok || !fieldTypes[t] {
		return f, ErrFormInvalid
	}
	f.Type = t
	own := map[string][]string{"bool": nil, "int": {"min", "max"}, "enum": {"values"}, "code": {"kind"}}[t]
	keys := append([]string{"type"}, own...)
	if nv, has := obj.Values["nullable"]; has {
		b, ok := nv.(bool)
		if !ok {
			return f, ErrFormInvalid
		}
		f.Nullable = b
		keys = append(keys, "nullable")
	}
	if !obj.HasExactKeys(keys...) {
		return f, ErrFormInvalid
	}

	rules := def.Fields.Types
	switch t {
	case "bool":
	case "int":
		lo, ok1 := strictjson.Int64In(obj.Values["min"], rules.Int.MinValue, rules.Int.MaxValue)
		hi, ok2 := strictjson.Int64In(obj.Values["max"], rules.Int.MinValue, rules.Int.MaxValue)
		if !ok1 || !ok2 || lo > hi || hi-lo > rules.Int.MaxRange {
			return f, ErrFormInvalid
		}
		f.Min, f.Max = lo, hi
	case "enum":
		arr, ok := obj.Values["values"].([]any)
		if !ok || len(arr) < rules.Enum.MinItems || len(arr) > rules.Enum.MaxItems {
			return f, ErrFormInvalid
		}
		seen := map[string]bool{}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok || !def.EnumValueOK(s) || seen[s] {
				return f, ErrFormInvalid
			}
			seen[s] = true
			f.Values = append(f.Values, s)
		}
	case "code":
		kind, ok := obj.Values["kind"].(string)
		if !ok || (kind != "file" && kind != "symbol" && kind != "location") {
			return f, ErrFormInvalid
		}
		if idx == nil || idx.Files < 0 || idx.Symbols < 0 || idx.Lines < 0 {
			return f, ErrFormInvalid
		}
		f.Kind = kind
	}
	f.Possible = PossibleValues(f, idx)
	if f.Possible.Sign() == 0 {
		return f, ErrFormInvalid
	}
	return f, nil
}

// PossibleValues is the number of values a checked field can hold, null included when nullable
// (PROTOCOL.md § Fields). idx may be nil for a form with no code field.
func PossibleValues(f Field, idx *CodeCounts) *big.Int {
	n := new(big.Int)
	switch f.Type {
	case "bool":
		n.SetInt64(2)
	case "int":
		n.SetInt64(f.Max)
		n.Sub(n, big.NewInt(f.Min))
		n.Add(n, big.NewInt(1))
	case "enum":
		n.SetInt64(int64(len(f.Values)))
	case "code":
		if idx != nil {
			switch f.Kind {
			case "file":
				n.SetInt64(idx.Files)
			case "symbol":
				n.SetInt64(idx.Symbols)
			case "location":
				n.SetInt64(idx.Lines)
			}
		}
	}
	if f.Nullable {
		n.Add(n, big.NewInt(1))
	}
	return n
}

// CeilLog2 is ceil(log2(p)) for a whole number p >= 1, computed as the bit length of p - 1.
// It panics on p < 1.
func CeilLog2(p *big.Int) int {
	if p.Sign() <= 0 {
		panic("bits: CeilLog2 of a number below 1")
	}
	return new(big.Int).Sub(p, big.NewInt(1)).BitLen()
}

// Product is the product of the fields' possible values.
func (form Form) Product() *big.Int {
	p := big.NewInt(1)
	for _, f := range form {
		p.Mul(p, f.Possible)
	}
	return p
}

// FormBits is ceil(log2(product of each field's possible values)): the sum of the fields' log2
// values, rounded up once at the end, never per field.
func FormBits(form Form) int {
	return CeilLog2(form.Product())
}
