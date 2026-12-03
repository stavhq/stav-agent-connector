// Package codeindex reads the code index the connector and the broker share (PROTOCOL.md § The
// code index): the names of files and symbols a task template and an answer may hold.
package codeindex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/bits"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// ErrInvalid is every refusal of a code index file. It never quotes the file.
var ErrInvalid = errors.New("the code index file is not valid")

// Index is a checked code index. A nil *Index means the two sides share none: it has no counts
// and holds no value.
type Index struct {
	sha256  string
	files   map[string]int64 // path -> line count
	symbols map[string]bool
	counts  bits.CodeCounts
}

// Parse reads a code index. raw must be the exact file bytes: the index's id is their SHA-256.
func Parse(raw []byte, def *definition.Definition) (*Index, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, ErrInvalid
	}
	o, ok := tree.(*strictjson.Object)
	if !ok || !o.HasExactKeys("repo", "files", "symbols") {
		return nil, ErrInvalid
	}
	_, ok1 := o.Values["repo"].(string)
	files, ok2 := o.Values["files"].(*strictjson.Object)
	symbols, ok3 := o.Values["symbols"].([]any)
	if !ok1 || !ok2 || !ok3 || len(files.Keys) > def.CodeIndex.MaxFiles || len(symbols) > def.CodeIndex.MaxSymbols {
		return nil, ErrInvalid
	}

	x := &Index{files: make(map[string]int64, len(files.Keys)), symbols: make(map[string]bool, len(symbols))}
	var total int64
	for _, path := range files.Keys {
		n, ok := strictjson.Int64In(files.Values[path], 0, strictjson.MaxSafeInt)
		if !ok || !def.CodeFileOK(path) {
			return nil, ErrInvalid
		}
		// Bounded at every step, so the sum cannot overflow.
		if total += n; total > strictjson.MaxSafeInt {
			return nil, ErrInvalid
		}
		x.files[path] = n
	}
	prev := ""
	for _, v := range symbols {
		s, ok := v.(string)
		if !ok || !def.CodeSymbolOK(s) || s <= prev {
			return nil, ErrInvalid
		}
		x.symbols[s] = true
		prev = s
	}
	x.counts = bits.CodeCounts{Files: int64(len(x.files)), Symbols: int64(len(x.symbols)), Lines: total}
	sum := sha256.Sum256(raw)
	x.sha256 = hex.EncodeToString(sum[:])
	return x, nil
}

// SHA256 is the index's id in a hello: the SHA-256 of its exact bytes, lowercase hex. It is ""
// for a nil index.
func (x *Index) SHA256() string {
	if x == nil {
		return ""
	}
	return x.sha256
}

// Counts are the sizes the bit count uses; nil for a nil index.
func (x *Index) Counts() *bits.CodeCounts {
	if x == nil {
		return nil
	}
	c := x.counts
	return &c
}

// ValueOK reports whether value is a value of a code field of this kind (file, symbol or
// location).
func (x *Index) ValueOK(kind, value string) bool {
	if x == nil {
		return false
	}
	switch kind {
	case "file":
		_, ok := x.files[value]
		return ok
	case "symbol":
		return x.symbols[value]
	case "location":
		path, line, ok := strings.Cut(value, ":") // a path never holds a colon
		if !ok {
			return false
		}
		max, ok := x.files[path]
		if !ok {
			return false
		}
		n, ok := lineNumber(line)
		return ok && n <= max
	}
	return false
}

// lineNumber reads a line number written one way only: digits 0-9, no sign, no leading zero, 1 or
// more. Two spellings of one line would be a channel the bit count does not know.
func lineNumber(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 16 || s[0] == '0' {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n, true
}
