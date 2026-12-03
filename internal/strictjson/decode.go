package strictjson

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// Decode fills the struct out points to from a parsed tree. Every object must have exactly the
// keys named by the struct's json tags (compared byte for byte), every value must have the
// kind the field needs, and null is never accepted. Whole numbers must be written as whole
// numbers. Supported field kinds: struct, slice, string, bool, int, int64.
func Decode(tree any, out any) error {
	rv := reflect.ValueOf(out)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("strictjson: Decode needs a non-nil pointer")
	}
	return decodeInto(tree, rv.Elem(), "$")
}

func decodeInto(v any, dst reflect.Value, path string) error {
	switch dst.Kind() {
	case reflect.Struct:
		obj, ok := v.(*Object)
		if !ok {
			return fmt.Errorf("%s: must be an object", path)
		}
		t := dst.Type()
		want := map[string]int{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				continue
			}
			want[name] = i
		}
		if len(obj.Keys) != len(want) {
			return fmt.Errorf("%s: must have exactly the keys %v", path, keysOf(want))
		}
		for _, k := range obj.Keys {
			i, ok := want[k]
			if !ok {
				return fmt.Errorf("%s: unknown key %q", path, k)
			}
			if err := decodeInto(obj.Values[k], dst.Field(i), path+"."+k); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice:
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: must be a list", path)
		}
		s := reflect.MakeSlice(dst.Type(), len(arr), len(arr))
		for i, item := range arr {
			if err := decodeInto(item, s.Index(i), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		dst.Set(s)
		return nil
	case reflect.String:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s: must be a string", path)
		}
		dst.SetString(s)
		return nil
	case reflect.Bool:
		b, ok := v.(bool)
		if !ok {
			return fmt.Errorf("%s: must be true or false", path)
		}
		dst.SetBool(b)
		return nil
	case reflect.Int, reflect.Int64:
		n, ok := Int64In(v, -MaxSafeInt, MaxSafeInt)
		if !ok {
			return fmt.Errorf("%s: must be a whole number", path)
		}
		dst.SetInt(n)
		return nil
	}
	return fmt.Errorf("%s: unsupported field kind %s", path, dst.Kind())
}

func keysOf(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
