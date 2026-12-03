// Package answer checks the values of a filled form (PROTOCOL.md § Fields): the harness's answer
// before it may leave the machine, and the inputs of a task template.
package answer

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// ErrInvalid is every refusal of a filled form. It never quotes a value.
var ErrInvalid = errors.New("the answer does not fit the form")

// Fields is a filled form that passed the check, in form order. Only this package can fill one,
// so a frame built from it cannot carry text.
type Fields struct {
	names  []string
	values []any // bool, int64, string from a closed list, or nil
}

// Empty reports whether f holds no field: a checked form always has at least one.
func (f Fields) Empty() bool { return len(f.names) == 0 }

// MarshalJSON writes one object with the fields in form order.
func (f Fields) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b) // it ends each value with a newline
	enc.SetEscapeHTML(false)
	b.WriteByte('{')
	for i, name := range f.names {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		if err := enc.Encode(f.values[i]); err != nil {
			return nil, err
		}
		b.Truncate(b.Len() - 1)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// ValidateFields checks raw, one strict JSON object, against form: exactly the form's fields, each
// with a value the field allows. idx may be nil for a form with no code field.
func ValidateFields(raw []byte, form bits.Form, idx *codeindex.Index) (Fields, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return Fields{}, ErrInvalid
	}
	return ValidateTree(tree, form, idx)
}

// ValidateTree is ValidateFields for a value strictjson.Parse has already read.
func ValidateTree(tree any, form bits.Form, idx *codeindex.Index) (Fields, error) {
	o, ok := tree.(*strictjson.Object)
	if !ok || len(form) == 0 || len(o.Keys) != len(form) {
		return Fields{}, ErrInvalid
	}
	var out Fields
	for _, f := range form {
		raw, has := o.Values[f.Name]
		if !has {
			return Fields{}, ErrInvalid
		}
		v, ok := Value(raw, f, idx)
		if !ok {
			return Fields{}, ErrInvalid
		}
		out.names = append(out.names, f.Name)
		out.values = append(out.values, v)
	}
	return out, nil
}

// Value checks one value of a strictjson tree against a checked field and returns it as a bool,
// an int64, a string, or nil for null.
func Value(v any, f bits.Field, idx *codeindex.Index) (any, bool) {
	if v == nil {
		return nil, f.Nullable
	}
	switch f.Type {
	case "bool":
		b, ok := v.(bool)
		return b, ok
	case "int":
		n, ok := strictjson.Int64In(v, f.Min, f.Max)
		return n, ok
	case "enum":
		s, ok := v.(string)
		return s, ok && slices.Contains(f.Values, s)
	case "code":
		s, ok := v.(string)
		return s, ok && idx.ValueOK(f.Kind, s)
	}
	return nil, false
}
