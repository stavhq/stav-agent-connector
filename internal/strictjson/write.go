package strictjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// Set gives key a value. A new key goes last.
func (o *Object) Set(key string, v any) {
	if _, has := o.Values[key]; !has {
		o.Keys = append(o.Keys, key)
	}
	o.Values[key] = v
}

// SetFirst gives key a value and makes it the first key.
func (o *Object) SetFirst(key string, v any) {
	o.Delete(key)
	o.Keys = slices.Insert(o.Keys, 0, key)
	o.Values[key] = v
}

// Delete removes key.
func (o *Object) Delete(key string) {
	if i := slices.Index(o.Keys, key); i >= 0 {
		o.Keys = slices.Delete(o.Keys, i, i+1)
		delete(o.Values, key)
	}
}

// Write writes a tree as Parse makes it: keys in their order, numbers as their exact text.
func Write(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := write(&b, enc, v)
	return b.Bytes(), err
}

func write(b *bytes.Buffer, enc *json.Encoder, v any) error {
	switch v := v.(type) {
	case *Object:
		b.WriteByte('{')
		for i, k := range v.Keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, enc, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := write(b, enc, v.Values[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, enc, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case json.Number:
		b.WriteString(string(v))
	case string, bool, nil:
		if err := enc.Encode(v); err != nil {
			return err
		}
		b.Truncate(b.Len() - 1) // the encoder's line end
	default:
		return fmt.Errorf("strictjson: %T is not in a parsed tree", v)
	}
	return nil
}
