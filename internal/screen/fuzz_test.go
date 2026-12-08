package screen

import (
	"bytes"
	"testing"
)

// FuzzScreenParser: frames separated by a NUL byte (which JSON never holds), the first read as the
// hello. Nothing panics, and a published screen always has Cols*Rows cells that pass every rule,
// and a cursor on the grid.
func FuzzScreenParser(f *testing.F) {
	seeds := []string{
		`{"t":"hello","p":1,"run":"r"}` + "\x00" +
			snapBody(20, 5, `{"y":0,"x":0,"w":1,"fg":1,"b":true,"t":["a","b"]},{"y":1,"x":3,"w":2,"t":["日","本"]}`, okCur) + "\x00" +
			updBody(`{"y":0,"x":1,"w":2,"t":["中"]}`, `{"x":3,"y":2,"v":false}`),
		`{"t":"hello","p":1,"run":"r"}` + "\x00" + snapBody(20, 5, `{"y":4,"x":19,"w":2,"t":["‮"]}`, "") + "\x00" + updBody(``, okCur),
		`{"t":"hello","p":1,"run":"r"}` + "\x00" + snapBody(20, 5, `{"y":0,"x":0,"w":1,"t":["👨‍👩","\ud800","a‍b"]}`, okCur),
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		parts := bytes.Split(data, []byte{0})
		if _, _, code := parseHello(parts[0]); code != "" {
			return
		}
		var p parser
		for _, body := range parts[1:] {
			if len(body) > maxBody {
				return
			}
			pub, code := p.frame(body)
			if code != "" {
				return
			}
			if !pub {
				continue
			}
			s := p.snapshot(1)
			if s.Cols < minCols || s.Cols > maxCols || s.Rows < minRows || s.Rows > maxRows || len(s.Cells) != s.Cols*s.Rows {
				t.Fatalf("snapshot %dx%d with %d cells", s.Cols, s.Rows, len(s.Cells))
			}
			if s.Cur.X < 0 || s.Cur.X >= s.Cols || s.Cur.Y < 0 || s.Cur.Y >= s.Rows {
				t.Fatalf("cursor %+v", s.Cur)
			}
			for y := 0; y < s.Rows; y++ {
				row := s.Cells[y*s.Cols : (y+1)*s.Cols]
				for x := range row {
					if !cellOK(row, x) {
						t.Fatalf("cell (%d,%d) %+v", x, y, row[x])
					}
				}
			}
		}
	})
}
