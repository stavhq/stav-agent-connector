//go:build unix

package launcher

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
)

// The socket's frames. Each is a 4-byte big-endian length, then that many bytes of JSON:
//
//	{"t":"hello","p":1,"run":"<STAV_RUN_ID>"}          first, once per connection
//	{"t":"snap","cols":C,"rows":R,"runs":[…],"cur":…}  a full screen: start from blank cells
//	{"t":"upd","runs":[…],"cur":…}                      changed cells since the last frame
//
// A snapshot that does not fit one frame goes on in "upd" frames written straight after it, paced by
// the limits (sender.go), with no other frame between. A run
// is cells of one row, side by side, with one style and one width:
//
//	{"y":row,"x":col,"w":1|2,"fg":0..255,"bg":0..255,"b":true,"u":true,"r":true,"t":["a","b"]}
//
// fg and bg are left out for the default colour, b, u and r when false. A snapshot leaves out the
// blank cells (a space, w 1, no style). "cur" is {"x":col,"y":row,"v":visible} and is in the last
// frame of a snapshot or of an update. The connector writes nothing on the socket.
const (
	protocol   = 1
	maxFrame   = 48 << 10 // with its 4-byte length
	maxBody    = maxFrame - 4
	maxRunLen  = 64   // cells in one run
	frameSlack = 1024 // room for the frame's own keys
)

type run struct {
	Y  int      `json:"y"`
	X  int      `json:"x"`
	W  uint8    `json:"w"`
	Fg *int16   `json:"fg,omitempty"`
	Bg *int16   `json:"bg,omitempty"`
	B  bool     `json:"b,omitempty"`
	U  bool     `json:"u,omitempty"`
	R  bool     `json:"r,omitempty"`
	T  []string `json:"t"`
}

type frameBody struct {
	T    string            `json:"t"`
	Cols int               `json:"cols,omitempty"`
	Rows int               `json:"rows,omitempty"`
	Runs []json.RawMessage `json:"runs"`
	Cur  *cursor           `json:"cur,omitempty"`
}

// encode is JSON without HTML escapes and without the newline.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// withLength puts the 4-byte length in front of body.
func withLength(body []byte) []byte {
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out, uint32(len(body)))
	copy(out[4:], body)
	return out
}

func helloFrame(runID string) []byte {
	body, _ := encode(struct {
		T   string `json:"t"`
		P   int    `json:"p"`
		Run string `json:"run"`
	}{"hello", protocol, runID})
	return withLength(body)
}

// runs returns the runs of grid that differ from prev. With prev nil, it is a snapshot: every
// cell that is not blank.
func runs(grid, prev []cell, cols, rows int) []run {
	var out []run
	for y := 0; y < rows; y++ {
		open := -1     // index in out of the run that may go on
		var style cell // its style
		next := -1     // the column it would go on at
		for x := 0; x < cols; {
			i := y*cols + x
			c := grid[i]
			if c.w == 0 {
				x++
				continue
			}
			changed := prev == nil && c != blank || prev != nil && c != prev[i]
			if !changed {
				open = -1
				x += int(c.w)
				continue
			}
			if open < 0 || next != x || !style.sameStyle(c) || len(out[open].T) >= maxRunLen {
				r := run{Y: y, X: x, W: c.w, B: c.b, U: c.u, R: c.r}
				if c.fg >= 0 {
					fg := c.fg
					r.Fg = &fg
				}
				if c.bg >= 0 {
					bg := c.bg
					r.Bg = &bg
				}
				out = append(out, r)
				open, style = len(out)-1, c
			}
			out[open].T = append(out[open].T, c.t)
			x += int(c.w)
			next = x
		}
	}
	return out
}

// batch packs runs into frames of at most maxFrame bytes each. The first is "snap" when snap is
// true. The cursor goes in the last. Nil when there is nothing to send.
func batch(rs []run, cur cursor, snap bool, cols, rows int) [][]byte {
	var frames [][]byte
	var pending []json.RawMessage
	size := 0
	flush := func(last bool) bool {
		f := frameBody{T: "upd", Runs: pending}
		if f.Runs == nil {
			f.Runs = []json.RawMessage{}
		}
		if snap && len(frames) == 0 {
			f.T, f.Cols, f.Rows = "snap", cols, rows
		}
		if last {
			c := cur
			f.Cur = &c
		}
		body, err := encode(f)
		if err != nil || len(body) > maxBody {
			return false
		}
		frames = append(frames, withLength(body))
		pending, size = nil, 0
		return true
	}
	for _, r := range rs {
		raw, err := encode(r)
		if err != nil || len(raw) > maxBody-frameSlack {
			return nil
		}
		if size+len(raw)+1 > maxBody-frameSlack {
			if !flush(false) {
				return nil
			}
		}
		pending = append(pending, raw)
		size += len(raw) + 1
	}
	if !flush(true) {
		return nil
	}
	return frames
}
