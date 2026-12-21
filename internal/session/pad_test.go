// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"io"
	"testing"
	"time"
)

// A handshake is seen beginning as a stream carries it, and in the
// relay's frame, as a connection through a Novra server goes; other
// writes are not taken for one.
func TestHelloSeen(t *testing.T) {
	clientHello := append([]byte{0x16, 3, 1, 0x05, 0xc6, 1}, make([]byte, 1474)...)
	serverHello := []byte{0x16, 3, 3, 0, 0x7a, 2, 0, 0, 0x76, 3, 3}
	framed := func(p []byte) []byte { return append([]byte{byte(len(p) >> 8), byte(len(p))}, p...) }
	for name, c := range map[string]struct {
		p    []byte
		want bool
	}{
		"a ClientHello":                         {clientHello, true},
		"a ServerHello":                         {serverHello, true},
		"a ClientHello in the relay's frame":    {framed(clientHello), true},
		"a ServerHello in the relay's frame":    {framed(serverHello), true},
		"the start of one in the relay's frame": {framed(clientHello)[:40], true},
		"application data":                      {[]byte{0x17, 3, 3, 0, 40, 1, 2, 3}, false},
		"a Finished":                            {[]byte{0x16, 3, 3, 0, 40, 20, 0, 0}, false},
		"the relay's request":                   {[]byte{1, 1, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e'}, false},
		"too short":                             {[]byte{0x16, 3}, false},
	} {
		if got := tlsHello(c.p); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A way over DNS is not padded, at either end; another way's first writes
// are. Both take pad frames.
func TestNoPadsOverDNS(t *testing.T) {
	carried := func(last bool) int64 {
		a, b := newDurable(quick(), nil), newDurable(quick(), nil)
		defer a.Close()
		defer b.Close()
		g := newGate()
		if _, err := a.attachWay(g.a, 0, wayOptions{last: last, pads: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.attachWay(g.b, 0, wayOptions{last: last, pads: true}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			if _, err := a.Write([]byte("a few bytes")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 11)
			if _, err := io.ReadFull(b, got); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Write([]byte("an answer!!")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(a, got); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(100 * time.Millisecond)
		return g.carried.Load()
	}
	if n := carried(true); n > 1500 {
		t.Errorf("a way over DNS carried %d bytes for 88 written: padded", n)
	}
	if n := carried(false); n < 8*padSmall {
		t.Errorf("another way carried %d bytes for 88 written: its first writes not padded", n)
	}
}
