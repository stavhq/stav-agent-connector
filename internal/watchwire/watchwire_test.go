package watchwire

import (
	"bytes"
	"errors"
	"testing"
)

func shake(t *testing.T, a, b Side) (*Session, *Session, error) {
	t.Helper()
	from, err := a.Start()
	if err != nil {
		t.Fatal(err)
	}
	to, err := b.Start()
	if err != nil {
		t.Fatal(err)
	}
	va, vb := from, to
	for va.Session() == nil || vb.Session() == nil {
		m, err := from.Write()
		if err != nil {
			return nil, nil, err
		}
		if err := to.Read(m); err != nil {
			return nil, nil, err
		}
		from, to = to, from
	}
	return va.Session(), vb.Session(), nil
}

func names(kind string) Names {
	return Names{Kind: kind, AgentID: "a", TeamID: "t", UserID: "u", DeviceID: "d"}
}

func TestPairNeedsTheCode(t *testing.T) {
	a := Side{Initiator: true, Names: names(KindPair), Static: NewKey(), PSK: PSK(NewCode())}
	b := Side{Names: names(KindPair), Static: NewKey(), PSK: PSK(NewCode())}
	if _, _, err := shake(t, a, b); !errors.Is(err, ErrHandshake) {
		t.Fatalf("a wrong code: %v", err)
	}
	b.PSK = a.PSK
	va, vb, err := shake(t, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(va.PeerStatic, b.Static.Public) || !bytes.Equal(vb.PeerStatic, a.Static.Public) || !bytes.Equal(va.Hash, vb.Hash) {
		t.Fatal("the two sides do not know each other")
	}
}

func TestWatchNeedsBothKeysAndTheSameNames(t *testing.T) {
	v, c := NewKey(), NewKey()
	good := func() (Side, Side) {
		return Side{Initiator: true, Names: names(KindWatch), Static: v, Peer: c.Public},
			Side{Names: names(KindWatch), Static: c, Peer: v.Public}
	}
	a, b := good()
	if _, _, err := shake(t, a, b); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(a, b *Side){
		"other viewer key":    func(a, b *Side) { a.Static = NewKey() },
		"other connector key": func(a, b *Side) { b.Static = NewKey() },
		"agent":               func(a, b *Side) { b.Names.AgentID = "x" },
		"workspace":           func(a, b *Side) { b.Names.TeamID = "x" },
		"person":              func(a, b *Side) { b.Names.UserID = "x" },
		"computer":            func(a, b *Side) { b.Names.DeviceID = "x" },
		"shifted text":        func(a, b *Side) { b.Names.AgentID, b.Names.TeamID = "at", "" },
	} {
		a, b := good()
		change(&a, &b)
		if _, _, err := shake(t, a, b); !errors.Is(err, ErrHandshake) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A recording and both static keys must not open a view: the ephemeral keys are gone.
func TestMessages(t *testing.T) {
	v, c := NewKey(), NewKey()
	a, b, err := shake(t, Side{Initiator: true, Names: names(KindWatch), Static: v, Peer: c.Public}, Side{Names: names(KindWatch), Static: c, Peer: v.Public})
	if err != nil {
		t.Fatal(err)
	}
	m, err := b.Seal([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.Open(m); err != nil || string(got) != "hello" {
		t.Fatal(got, err)
	}
	if _, err := a.Open(m); !errors.Is(err, ErrHandshake) {
		t.Fatal("the same message was taken twice")
	}
	if _, err := b.Seal(make([]byte, MaxInner+1)); err == nil {
		t.Fatal("too large")
	}
}

func TestHead(t *testing.T) {
	k, ch, p, ok := Unpack(Pack(HeadData, 7, []byte("x")))
	if !ok || k != HeadData || ch != 7 || string(p) != "x" {
		t.Fatal(k, ch, p, ok)
	}
	for _, bad := range [][]byte{nil, {1, 0, 0, 0}, {1, 0, 0, 0, 0}, make([]byte, HeadSize+MaxFrame+1)} {
		if _, _, _, ok := Unpack(bad); ok {
			t.Errorf("%d bytes were taken", len(bad))
		}
	}
}

func TestCodeIsReadBack(t *testing.T) {
	for range 50 {
		c := NewCode()
		if got, ok := ReadCode(GroupCode(c)); !ok || got != c {
			t.Fatal(c, got)
		}
	}
}
