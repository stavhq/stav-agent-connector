package bits

import (
	"errors"
	"math/big"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/definition"
)

func v1(t *testing.T) *definition.Definition {
	t.Helper()
	d, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCeilLog2(t *testing.T) {
	for p, want := range map[int64]int{1: 0, 2: 1, 3: 2, 4: 2, 5: 3, 16: 4, 17: 5, 27: 5, 33: 6, 256: 8, 257: 9} {
		if got := CeilLog2(big.NewInt(p)); got != want {
			t.Errorf("CeilLog2(%d) = %d, want %d", p, got, want)
		}
	}
}

// Forms whose bytes cannot be written as a JSON object in the shared vectors file.
func TestFormRawBytes(t *testing.T) {
	d := v1(t)
	cases := map[string]string{
		"duplicate field name":     `{"a": {"type": "bool"}, "a": {"type": "bool"}}`,
		"duplicate key in a field": `{"a": {"type": "bool", "type": "bool"}}`,
		"duplicate unknown type":   `{"a": {"type": "text", "type": "text"}}`,
		"not JSON":                 `{"a": {"type": "bool"}`,
		"trailing data":            `{"a": {"type": "bool"}} {}`,
		"invalid utf-8":            "{\"a\": {\"type\": \"enum\", \"values\": [\"x\xff\", \"y\"]}}",
		"NaN":                      `{"a": {"type": "int", "min": NaN, "max": 1}}`,
	}
	for name, raw := range cases {
		if _, err := CheckForm([]byte(raw), d, nil); !errors.Is(err, ErrFormInvalid) {
			t.Errorf("%s: got %v, want form_invalid", name, err)
		}
	}
}

func TestFormBitsHand(t *testing.T) {
	d := v1(t)
	cases := []struct {
		form string
		idx  *CodeCounts
		want int
	}{
		{`{"a":{"type":"bool"}}`, nil, 1},
		{`{"a":{"type":"enum","values":["x","y","z"]},"b":{"type":"enum","values":["x","y","z"]},"c":{"type":"enum","values":["x","y","z"]}}`, nil, 5},
		{`{"a":{"type":"int","min":0,"max":255}}`, nil, 8},
		{`{"a":{"type":"code","kind":"location","nullable":true}}`, &CodeCounts{}, 0},
	}
	for _, c := range cases {
		f, err := CheckForm([]byte(c.form), d, c.idx)
		if err != nil {
			t.Fatalf("%s: %v", c.form, err)
		}
		if got := FormBits(f); got != c.want {
			t.Errorf("%s: %d bits, want %d", c.form, got, c.want)
		}
	}
}

func TestOutcomeAllowanceHand(t *testing.T) {
	d := v1(t)
	// Worked by hand from PROTOCOL.md: A = 32, B = 5, C = 8, E = 11, so N_end = 56;
	// N_counters = 4 × 4 × 3 × 4 × 48 = 9216; N_queue = N_time + 1.
	cases := []struct {
		minutes int64
		nTime   int64
		nWaits  int64
		bits    int
	}{
		{0, 7, 12657, 39},
		{1, 7, 12657, 39},
		{4, 7, 12657, 39},
		{10, 9, 32581, 41},
		{60, 19, 578361, 47},
	}
	for _, c := range cases {
		a, err := OutcomeAllowance(d, c.minutes)
		if err != nil {
			t.Fatal(err)
		}
		if a.NEnd.Int64() != 56 || a.NCounters.Int64() != 9216 || a.NTime.Int64() != c.nTime ||
			a.NQueue.Int64() != c.nTime+1 || a.NWaits.Int64() != c.nWaits || a.Bits != c.bits {
			t.Errorf("max_minutes %d: got end %v counters %v time %v queue %v waits %v bits %d", c.minutes,
				a.NEnd, a.NCounters, a.NTime, a.NQueue, a.NWaits, a.Bits)
		}
	}
	if _, err := OutcomeAllowance(d, -1); err == nil {
		t.Error("negative minutes accepted")
	}
}

func TestHelloChangeBitsHand(t *testing.T) {
	d := v1(t)
	for D, want := range map[int]int{1: 36, 2: 37} {
		got, err := HelloChangeBits(d, D)
		if err != nil || got != want {
			t.Errorf("D=%d: got %d %v, want %d", D, got, err, want)
		}
	}
}
