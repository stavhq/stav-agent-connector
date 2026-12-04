package meter

import (
	"crypto/sha256"
	"fmt"
	"io"
	"sync"
)

// item is one thing a request says.
type item struct {
	kind, id, text string
	failed         bool
	instructions   bool // a request has them again also after a previous response
}

// said remembers what a task's requests have said. A harness sends its whole history with each
// call, and sub-agents each have their own, so it is a set and not a place in a list.
type said struct {
	mu    sync.Mutex
	calls int64
	// Two halves: when now is full, before is forgotten. Each call sees its whole history again, so
	// what is still in use stays.
	now, before map[mark]struct{}
}

// maxSaid is how many items each half holds.
const maxSaid = 1 << 15

func newSaid() *said {
	return &said{now: map[mark]struct{}{}}
}

func (s *said) next() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.calls
}

// fresh returns the items no request had before. The same words twice in one request are two items.
// After a previous response the request holds only what is new, so the same words again are new.
func (s *said) fresh(items []item, after string) []item {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []item
	times := map[mark]int{}
	for _, it := range items {
		m := it.mark()
		times[m]++
		isNew := s.add(m.nth(times[m], ""))
		if after != "" && !it.instructions {
			isNew = s.add(m.nth(times[m], after))
		}
		if isNew {
			out = append(out, it)
		}
	}
	return out
}

// mark stands for an item: the words themselves are not kept here.
type mark [sha256.Size]byte

func (it item) mark() (m mark) {
	h := sha256.New()
	fmt.Fprintf(h, "%s %d %t %t %s", it.kind, len(it.id), it.failed, it.instructions, it.id)
	io.WriteString(h, it.text)
	h.Sum(m[:0])
	return m
}

// nth is the mark of an item that a request has for the nth time.
func (m mark) nth(n int, after string) mark {
	return sha256.Sum256(fmt.Appendf(m[:], "%d %s", n, after))
}

// add remembers m and reports whether it was not there.
func (s *said) add(m mark) bool {
	if _, has := s.now[m]; has {
		return false
	}
	_, has := s.before[m]
	if len(s.now) >= maxSaid {
		s.before, s.now = s.now, map[mark]struct{}{}
	}
	s.now[m] = struct{}{}
	return !has
}
