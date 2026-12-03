// Package strictjson reads JSON the way both sides of the protocol must: valid UTF-8, one value,
// no key given twice in any object, and numbers kept as their exact text.
//
// encoding/json alone accepts duplicate keys, turns null into a zero value, replaces invalid
// UTF-8 and matches struct keys without regard to case. Every reader in this module parses into
// the tree below first and checks key sets against it, so none of that can happen.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"regexp"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting of objects and arrays the reader accepts.
const MaxDepth = 64

// Errors. Callers map them to their own refusal codes.
var (
	ErrInvalid   = errors.New("not valid JSON")
	ErrDuplicate = errors.New("a key is given twice")
	ErrTooDeep   = errors.New("nested too deep")
)

// Object is a JSON object with its keys in document order.
type Object struct {
	Keys   []string
	Values map[string]any
}

// Value kinds in a parsed tree: *Object, []any, string, json.Number, bool, nil.

// Parse reads exactly one JSON value from raw.
func Parse(raw []byte) (any, error) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := readValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return v, nil
}

func readValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	return fromToken(dec, tok, depth)
}

func fromToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		if depth >= MaxDepth {
			return nil, ErrTooDeep
		}
		switch t {
		case '{':
			obj := &Object{Values: map[string]any{}}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, ErrInvalid
				}
				key, ok := kt.(string)
				if !ok {
					return nil, ErrInvalid
				}
				if _, dup := obj.Values[key]; dup {
					return nil, ErrDuplicate
				}
				v, err := readValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj.Keys = append(obj.Keys, key)
				obj.Values[key] = v
			}
			if end, err := dec.Token(); err != nil || end != json.Delim('}') {
				return nil, ErrInvalid
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := readValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if end, err := dec.Token(); err != nil || end != json.Delim(']') {
				return nil, ErrInvalid
			}
			return arr, nil
		}
		return nil, ErrInvalid
	case string, json.Number, bool, nil:
		return t, nil
	}
	return nil, ErrInvalid
}

// HasExactKeys reports whether the object has exactly the given keys.
func (o *Object) HasExactKeys(keys ...string) bool {
	if len(o.Keys) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := o.Values[k]; !ok {
			return false
		}
	}
	return true
}

var wholeNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// Int returns v as a whole number. A number written with a fraction or an exponent ("1.0",
// "1e2") is not a whole number here, whatever its value: the protocol writes whole numbers one
// way only.
func Int(v any) (*big.Int, bool) {
	n, ok := v.(json.Number)
	if !ok || !wholeNumber.MatchString(string(n)) {
		return nil, false
	}
	z, ok := new(big.Int).SetString(string(n), 10)
	return z, ok
}

// MaxSafeInt is the largest whole number every JSON reader agrees on (2^53 - 1).
const MaxSafeInt = 9007199254740991

// Int64In returns v as a whole number in [lo, hi].
func Int64In(v any, lo, hi int64) (int64, bool) {
	z, ok := Int(v)
	if !ok || !z.IsInt64() {
		return 0, false
	}
	n := z.Int64()
	if n < lo || n > hi {
		return 0, false
	}
	return n, true
}
