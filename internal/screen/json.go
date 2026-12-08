package screen

import (
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// A small JSON reader for the launcher's frames. encoding/json would hide what the cell rule
// needs to see: it turns invalid UTF-8 and lone surrogates into U+FFFD, takes null for numbers
// and booleans, and takes a key given twice. This reader keeps each string's raw bytes and each
// number's exact text, refuses a key given twice and nests at most maxDepth deep. It never
// returns input bytes in an error: it only says no. An object holds at most maxKeys keys.

const (
	maxDepth = 8
	maxKeys  = 64 // keys in one object; the check for a key given twice is quadratic
)

type kind uint8

const (
	kNull kind = iota
	kBool
	kNumber
	kString
	kArray
	kObject
)

// value is one JSON value. raw is a number's text, or a string's bytes between the quotes, as
// written (escapes not undone).
type value struct {
	kind kind
	b    bool
	raw  []byte
	arr  []value
	keys []string
	vals []value
}

// get returns the value of key in an object.
func (v *value) get(key string) (*value, bool) {
	for i, k := range v.keys {
		if k == key {
			return &v.vals[i], true
		}
	}
	return nil, false
}

type reader struct {
	in  []byte
	pos int
}

// parseJSON reads exactly one value from in.
func parseJSON(in []byte) (value, bool) {
	r := reader{in: in}
	v, ok := r.value(0)
	if !ok {
		return value{}, false
	}
	r.space()
	return v, r.pos == len(r.in)
}

func (r *reader) space() {
	for r.pos < len(r.in) {
		switch r.in[r.pos] {
		case ' ', '\t', '\n', '\r':
			r.pos++
		default:
			return
		}
	}
}

func (r *reader) value(depth int) (value, bool) {
	r.space()
	if r.pos >= len(r.in) {
		return value{}, false
	}
	switch c := r.in[r.pos]; {
	case c == '{':
		return r.object(depth)
	case c == '[':
		return r.array(depth)
	case c == '"':
		raw, ok := r.str()
		return value{kind: kString, raw: raw}, ok
	case c == 't':
		return value{kind: kBool, b: true}, r.word("true")
	case c == 'f':
		return value{kind: kBool}, r.word("false")
	case c == 'n':
		return value{kind: kNull}, r.word("null")
	case c == '-' || c >= '0' && c <= '9':
		return r.number()
	}
	return value{}, false
}

func (r *reader) word(w string) bool {
	if len(r.in)-r.pos < len(w) || string(r.in[r.pos:r.pos+len(w)]) != w {
		return false
	}
	r.pos += len(w)
	return true
}

func (r *reader) object(depth int) (value, bool) {
	if depth >= maxDepth {
		return value{}, false
	}
	r.pos++ // {
	v := value{kind: kObject}
	r.space()
	if r.pos < len(r.in) && r.in[r.pos] == '}' {
		r.pos++
		return v, true
	}
	for {
		r.space()
		if r.pos >= len(r.in) || r.in[r.pos] != '"' {
			return value{}, false
		}
		raw, ok := r.str()
		if !ok {
			return value{}, false
		}
		key, valid := decodeString(raw)
		if !valid {
			return value{}, false
		}
		if _, dup := v.get(key); dup || len(v.keys) >= maxKeys {
			return value{}, false
		}
		r.space()
		if r.pos >= len(r.in) || r.in[r.pos] != ':' {
			return value{}, false
		}
		r.pos++
		item, ok := r.value(depth + 1)
		if !ok {
			return value{}, false
		}
		v.keys, v.vals = append(v.keys, key), append(v.vals, item)
		r.space()
		if r.pos >= len(r.in) {
			return value{}, false
		}
		switch r.in[r.pos] {
		case ',':
			r.pos++
		case '}':
			r.pos++
			return v, true
		default:
			return value{}, false
		}
	}
}

func (r *reader) array(depth int) (value, bool) {
	if depth >= maxDepth {
		return value{}, false
	}
	r.pos++ // [
	v := value{kind: kArray}
	r.space()
	if r.pos < len(r.in) && r.in[r.pos] == ']' {
		r.pos++
		return v, true
	}
	for {
		item, ok := r.value(depth + 1)
		if !ok {
			return value{}, false
		}
		v.arr = append(v.arr, item)
		r.space()
		if r.pos >= len(r.in) {
			return value{}, false
		}
		switch r.in[r.pos] {
		case ',':
			r.pos++
		case ']':
			r.pos++
			return v, true
		default:
			return value{}, false
		}
	}
}

// str reads a string and returns its bytes between the quotes. It checks the escapes and refuses
// a raw control character; it does not check UTF-8, which decodeString does.
func (r *reader) str() ([]byte, bool) {
	r.pos++ // "
	start := r.pos
	for r.pos < len(r.in) {
		c := r.in[r.pos]
		switch {
		case c == '"':
			raw := r.in[start:r.pos]
			r.pos++
			return raw, true
		case c < 0x20:
			return nil, false
		case c == '\\':
			if r.pos+1 >= len(r.in) {
				return nil, false
			}
			switch r.in[r.pos+1] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				r.pos += 2
			case 'u':
				if r.pos+6 > len(r.in) || !isHex4(r.in[r.pos+2:r.pos+6]) {
					return nil, false
				}
				r.pos += 6
			default:
				return nil, false
			}
		default:
			r.pos++
		}
	}
	return nil, false
}

func (r *reader) number() (value, bool) {
	start := r.pos
	if r.in[r.pos] == '-' {
		r.pos++
	}
	digits := func() int {
		n := 0
		for r.pos < len(r.in) && r.in[r.pos] >= '0' && r.in[r.pos] <= '9' {
			r.pos++
			n++
		}
		return n
	}
	first := r.pos
	if digits() == 0 || r.in[first] == '0' && r.pos-first > 1 {
		return value{}, false
	}
	if r.pos < len(r.in) && r.in[r.pos] == '.' {
		r.pos++
		if digits() == 0 {
			return value{}, false
		}
	}
	if r.pos < len(r.in) && (r.in[r.pos] == 'e' || r.in[r.pos] == 'E') {
		r.pos++
		if r.pos < len(r.in) && (r.in[r.pos] == '+' || r.in[r.pos] == '-') {
			r.pos++
		}
		if digits() == 0 {
			return value{}, false
		}
	}
	return value{kind: kNumber, raw: r.in[start:r.pos]}, true
}

func isHex4(b []byte) bool {
	for _, c := range b {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func hexVal(b []byte) rune {
	n, _ := strconv.ParseUint(string(b), 16, 16)
	return rune(n)
}

// decodeString undoes the escapes of a string read by str. valid is false when the bytes are not
// UTF-8 or an escape names half of a surrogate pair alone; the text then holds U+FFFD there.
func decodeString(raw []byte) (s string, valid bool) {
	valid = true
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		c := raw[i]
		if c != '\\' {
			r, n := utf8.DecodeRune(raw[i:])
			if r == utf8.RuneError && n <= 1 {
				valid = false
			}
			out = utf8.AppendRune(out, r)
			i += max(n, 1)
			continue
		}
		e := raw[i+1]
		i += 2
		switch e {
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r := hexVal(raw[i : i+4])
			i += 4
			if utf16.IsSurrogate(r) {
				if r < 0xdc00 && i+6 <= len(raw) && raw[i] == '\\' && raw[i+1] == 'u' {
					if lo := hexVal(raw[i+2 : i+6]); lo >= 0xdc00 && lo <= 0xdfff {
						out = utf8.AppendRune(out, utf16.DecodeRune(r, lo))
						i += 6
						continue
					}
				}
				valid = false
				r = utf8.RuneError
			}
			out = utf8.AppendRune(out, r)
		default: // " \ /
			out = append(out, e)
		}
	}
	return string(out), valid
}

// asInt returns a whole number written as digits, with no fraction or exponent, in [lo, hi].
// Anything longer than 18 digits is out of range.
func asInt(v *value, lo, hi int64) (int64, bool) {
	if v.kind != kNumber || len(v.raw) == 0 || len(v.raw) > 19 {
		return 0, false
	}
	for i, c := range v.raw {
		if !(c >= '0' && c <= '9' || c == '-' && i == 0) {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(string(v.raw), 10, 64)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

// asText returns a string value that is valid UTF-8.
func asText(v *value) (string, bool) {
	if v.kind != kString {
		return "", false
	}
	return decodeString(v.raw)
}
