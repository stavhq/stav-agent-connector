package strictjson

import "testing"

func TestWriteKeepsTheText(t *testing.T) {
	for _, raw := range []string{
		`{"z":1.0,"a":[12345678901234567890.10,1E+2,-0],"m":{"b":null,"a":true}}`,
		`["<b> & c","\"\\\n",{},[],"æ😀"]`,
		`"x"`,
	} {
		v, err := Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Write(v); err != nil || string(got) != raw {
			t.Errorf("%s: %s %v", raw, got, err)
		}
	}
	if _, err := Write(map[string]any{}); err == nil {
		t.Error("wrote a value that is not in a tree")
	}
}

func TestSet(t *testing.T) {
	v, _ := Parse([]byte(`{"a":1,"b":2}`))
	o := v.(*Object)
	o.Set("a", "x")
	o.Set("c", false)
	o.SetFirst("b", nil)
	o.Delete("a")
	o.Delete("none")
	if got, _ := Write(o); string(got) != `{"b":null,"c":false}` {
		t.Fatal(string(got))
	}
}
