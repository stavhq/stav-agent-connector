package meter

import (
	"bytes"
	"encoding/json"
	"math/big"
	"net/http"
	"strconv"
)

// maxAnswer is the longest answer, or the longest event of a streamed one, the proxy reads the
// usage of. A longer one is passed on, and stops the task for want of a cost.
const maxAnswer = 32 << 20

// usage is what one answered call used.
type usage struct {
	tokens   bool // the answer said how many tokens
	knowIn   bool
	knowOut  bool
	in, out  int64
	cost     *big.Rat
	currency string
}

// wireUsage is a `usage` object. A stream may send several; each names only some of the keys.
type wireUsage struct {
	Prompt        *int64      `json:"prompt_tokens"`
	Completion    *int64      `json:"completion_tokens"`
	Input         *int64      `json:"input_tokens"`
	Output        *int64      `json:"output_tokens"`
	CacheRead     *int64      `json:"cache_read_input_tokens"`
	CacheCreation *int64      `json:"cache_creation_input_tokens"`
	Cost          json.Number `json:"cost"`
	CostCurrency  string      `json:"cost_currency"`
}

// carrier is every place an answer, or an event of a streamed one, holds its usage.
type carrier struct {
	Usage    *wireUsage                 `json:"usage"`    // chat, Messages, Responses
	Message  struct{ Usage *wireUsage } `json:"message"`  // Messages: message_start
	Response struct{ Usage *wireUsage } `json:"response"` // Responses: response.completed
}

// usageReader reads the usage out of an answer as it goes by.
type usageReader struct {
	sse    bool
	buf    []byte // the answer so far, or the event so far
	line   []byte
	tooBig bool
	got    wireUsage
}

func (r *usageReader) feed(b []byte) {
	if !r.sse {
		r.buf = r.grow(r.buf, b)
		return
	}
	for {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			r.line = r.grow(r.line, b)
			return
		}
		r.line = r.grow(r.line, b[:i])
		r.endLine()
		b = b[i+1:]
	}
}

func (r *usageReader) grow(dst, b []byte) []byte {
	if r.tooBig || len(dst)+len(b) > maxAnswer {
		r.tooBig = true
		return nil
	}
	return append(dst, b...)
}

func (r *usageReader) endLine() {
	line := bytes.TrimSuffix(r.line, []byte("\r"))
	r.line = r.line[:0]
	if len(line) == 0 {
		r.read(r.buf)
		r.buf = r.buf[:0]
		return
	}
	if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
		r.buf = r.grow(r.buf, append(data, '\n'))
	}
}

func (r *usageReader) read(raw []byte) {
	if !bytes.Contains(raw, []byte(`"usage"`)) {
		return
	}
	var c carrier
	if json.Unmarshal(raw, &c) != nil {
		return
	}
	for _, u := range []*wireUsage{c.Message.Usage, c.Response.Usage, c.Usage} {
		if u != nil {
			r.got.merge(u)
		}
	}
}

// merge keeps the largest count of each kind: a stream repeats and raises them.
func (w *wireUsage) merge(u *wireUsage) {
	keep := func(dst **int64, v *int64) {
		if v != nil && *v >= 0 && (*dst == nil || *v > **dst) {
			*dst = v
		}
	}
	keep(&w.Prompt, u.Prompt)
	keep(&w.Completion, u.Completion)
	keep(&w.Input, u.Input)
	keep(&w.Output, u.Output)
	keep(&w.CacheRead, u.CacheRead)
	keep(&w.CacheCreation, u.CacheCreation)
	if u.Cost != "" {
		w.Cost = u.Cost
	}
	if u.CostCurrency != "" {
		w.CostCurrency = u.CostCurrency
	}
}

// usage is what the call used, once the whole answer has gone by.
func (r *usageReader) usage(surface string, h http.Header) usage {
	if r.sse {
		r.endLine() // a last event with no empty line after it
		r.endLine()
	} else {
		r.read(r.buf)
	}
	w := r.got
	var u usage
	sum := func(dst *int64, parts ...*int64) bool {
		seen := false
		for _, p := range parts {
			if p != nil {
				*dst += min(*p, maxOneCall)
				seen = true
			}
		}
		return seen
	}
	if surface == surfaceMessages {
		// Cached tokens are not part of input_tokens on this surface.
		u.knowIn, u.knowOut = sum(&u.in, w.Input, w.CacheRead, w.CacheCreation), sum(&u.out, w.Output)
	} else if surface == surfaceResponses {
		u.knowIn, u.knowOut = sum(&u.in, w.Input), sum(&u.out, w.Output)
	} else {
		u.knowIn, u.knowOut = sum(&u.in, w.Prompt), sum(&u.out, w.Completion)
	}
	u.tokens = u.knowIn && u.knowOut
	// The header is the exact amount; the body's is the same one as a JSON number.
	u.cost = parseCost(h.Get("X-Stav-Cost"))
	if u.cost == nil {
		u.cost = parseCost(w.Cost.String())
	}
	u.currency = h.Get("X-Stav-Cost-Currency")
	if u.currency == "" {
		u.currency = w.CostCurrency
	}
	return u
}

// maxOneCall keeps a sum of counts far from overflow.
const maxOneCall = 1 << 40

func parseCost(s string) *big.Rat {
	if s == "" || len(s) > 64 {
		return nil
	}
	// The float is only a range check, so an exponent cannot make the exact number huge.
	if f, err := strconv.ParseFloat(s, 64); err != nil || !(f >= 0 && f <= 1e9) || f != 0 && f < 1e-30 {
		return nil
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok || r.Sign() < 0 {
		return nil
	}
	return r
}
