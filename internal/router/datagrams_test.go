// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/quicinitial"
	"github.com/iprodev/novracore/internal/quicinitial/initialtest"
)

var testDCID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

// browser returns a ClientHello for name as a browser sends it: in pieces cut anywhere, in
// any order, over as many datagrams as it takes, none of which has it whole.
func browser(version uint32, hello []byte, cuts []int, order []int, perDatagram int) [][]byte {
	c := &initialtest.Client{Version: version, DCID: testDCID}
	cuts = append(append([]int{0}, cuts...), len(hello))
	var frames [][]byte
	for _, i := range order {
		frames = append(frames, initialtest.Crypto(cuts[i], hello[cuts[i]:cuts[i+1]]), []byte{1}, []byte{0, 0, 0})
	}
	var out [][]byte
	for part := range slices.Chunk(frames, 3*perDatagram) {
		out = append(out, c.Initial(1250, part...))
	}
	return out
}

// The name is found in the datagrams a client sends first: whole in one, over two and three,
// mixed, cut in the middle of the name, with a 0-RTT packet beside it or a datagram of them
// between, in versions 1 and 2; and as soon as it is there.
func TestQUICName(t *testing.T) {
	const name = "www.example.com"
	small, large := initialtest.Hello(name, false), initialtest.Hello(name, true)
	if len(small) > 1000 || len(large) < 1300 {
		t.Fatalf("ClientHellos of %d and %d bytes", len(small), len(large))
	}
	at := bytes.Index(large, []byte(name)) + 5 // in the middle of it
	for _, version := range []uint32{quicinitial.Version1, quicinitial.Version2} {
		c := func() *initialtest.Client { return &initialtest.Client{Version: version, DCID: testDCID} }
		early := c()
		for what, tc := range map[string]struct {
			sent [][]byte
			// after is how many of them it takes.
			after int
		}{
			"in one":                 {[][]byte{c().Initial(1200, initialtest.Crypto(0, small))}, 1},
			"in one, with 0-RTT":     {[][]byte{append(early.Initial(0, initialtest.Crypto(0, small)), early.ZeroRTT(950)...)}, 1},
			"in two":                 {browser(version, large, []int{700}, []int{0, 1}, 1), 0},
			"in two, the last first": {browser(version, large, []int{700}, []int{1, 0}, 1), 2},
			"cut in the name":        {browser(version, large, []int{at}, []int{1, 0}, 1), 2},
			"mixed":                  {browser(version, large, []int{at - 2, at, at + 1, 300, 500, 900, 1300}, []int{5, 2, 6, 0, 7, 3, 1, 4}, 4), 2},
			"in three":               {browser(version, large, []int{at, 1000}, []int{2, 1, 0}, 1), 3},
			"0-RTT between":          {slices.Insert(browser(version, large, []int{at}, []int{0, 1}, 1), 1, c().ZeroRTT(1200)), 3},
			"one twice":              {slices.Insert(browser(version, large, []int{at}, []int{0, 1}, 1), 1, browser(version, large, []int{at}, []int{0, 1}, 1)[0]), 3},
		} {
			for i, d := range tc.sent {
				if len(d) < 1200 {
					t.Fatalf("%s: a datagram of %d bytes", what, len(d))
				}
				if i == 0 && DatagramProtocol(d) != "quic" {
					t.Errorf("version %x, %s: the first is not told to be QUIC", version, what)
				}
			}
			var q QUICName
			got, more, n := "", true, 0
			for more && n < len(tc.sent) {
				got, more = q.Add(tc.sent[n])
				n++
			}
			if got != name || more || tc.after != 0 && n != tc.after {
				t.Errorf("version %x, %s: %q after %d of %d datagrams, more %v", version, what, got, n, len(tc.sent), more)
			}
		}
	}
}

// Any cuts, in any order, over any number of datagrams that is read.
func TestQUICNameInAnyPieces(t *testing.T) {
	const name = "a-rather-long-name.of-a-site.example.org"
	hello := initialtest.Hello(name, true)
	r := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		cuts := make([]int, 1+r.IntN(20))
		for i := range cuts {
			cuts[i] = 1 + r.IntN(len(hello)-2)
		}
		slices.Sort(cuts)
		cuts = slices.Compact(cuts)
		order := r.Perm(len(cuts) + 1)
		var q QUICName
		got, more := "", true
		sent := browser(quicinitial.Version1, hello, cuts, order, 1)
		for i := 0; more && i < len(sent); i++ {
			got, more = q.Add(sent[i])
		}
		if got != name {
			t.Fatalf("cut at %v, in the order %v: %q", cuts, order, got)
		}
	}
}

// No name is waited for where none can come: what is damaged or of another version, a
// ClientHello that has none, another message, or one with no end.
func TestQUICNameThatIsNotThere(t *testing.T) {
	c := func() *initialtest.Client {
		return &initialtest.Client{Version: quicinitial.Version1, DCID: testDCID}
	}
	hello := initialtest.Hello("www.example.com", false)
	bad := c().Initial(1200, initialtest.Crypto(0, hello))
	bad[600] ^= 1
	unknown := c().Initial(1200, initialtest.Crypto(0, hello))
	unknown[4] = 0x1d
	long := append([]byte{1, 0, 0xff, 0xff}, make([]byte, 1000)...)
	for what, tc := range map[string]struct {
		d    []byte
		more bool
	}{
		"damaged":               {bad, false},
		"another version":       {unknown, false},
		"an address":            {c().Initial(1200, initialtest.Crypto(0, initialtest.Hello("192.0.2.1", false))), false},
		"a ServerHello":         {c().Initial(1200, initialtest.Crypto(0, []byte{2, 0, 0, 1, 0})), false},
		"nothing but PADDING":   {c().Initial(1200), true},
		"none of the beginning": {c().Initial(1200, initialtest.Crypto(100, hello[100:])), true},
		"far away":              {c().Initial(1200, initialtest.Crypto(1<<28, hello)), true},
		"one with no end":       {c().Initial(1200, initialtest.Crypto(0, long)), true},
	} {
		var q QUICName
		if name, more := q.Add(tc.d); name != "" || more != tc.more {
			t.Errorf("%s: %q, more %v; want none, more %v", what, name, more, tc.more)
		}
	}
	// One with no end is not read for ever, nor kept past the limit.
	var q QUICName
	cl := c()
	more := true
	n := 0
	for ; more && n < 100; n++ {
		_, more = q.Add(cl.Initial(1200, initialtest.Crypto(n*1000, long[:1000])))
	}
	if more || n > SniffLimit/1000+2 || len(q.hello) > SniffLimit {
		t.Errorf("after %d datagrams: more %v, %d bytes kept", n, more, len(q.hello))
	}
}

// flow hands out datagrams, each after a time, and then says what it says.
type flow struct {
	sent   [][]byte
	every  time.Duration
	end    error
	untils []time.Time
}

func (f *flow) read(until time.Time) ([]byte, error) {
	f.untils = append(f.untils, until)
	wait := f.every
	if len(f.sent) == 0 {
		if f.end != nil {
			return nil, f.end
		}
		wait = time.Hour
	}
	if !until.IsZero() && time.Until(until) < wait {
		time.Sleep(time.Until(until))
		return nil, os.ErrDeadlineExceeded
	}
	time.Sleep(wait)
	d := f.sent[0]
	f.sent = f.sent[1:]
	return d, nil
}

// All that was read comes back in its order; what is not QUIC is not waited for, nor is
// anything where no name is asked for; and a name that does not come is waited for no
// longer than said.
func TestReadFirstDatagrams(t *testing.T) {
	const name = "www.example.com"
	hello := initialtest.Hello(name, true)
	two := browser(quicinitial.Version1, hello, []int{700}, []int{1, 0}, 1)
	game := []byte("a game's datagram")
	noEnd := func(n int) (all [][]byte) {
		c := &initialtest.Client{Version: quicinitial.Version1, DCID: testDCID}
		for i := range n {
			all = append(all, c.Initial(1200, []byte{1}, []byte(fmt.Sprintf("\x00%d", i))[:1]))
		}
		return all
	}
	const wait = 200 * time.Millisecond
	for what, tc := range map[string]struct {
		names          bool
		f              flow
		read           int
		name, protocol string
		takes          time.Duration
		err            error
	}{
		"a game":               {true, flow{sent: [][]byte{game, game}}, 1, "", "", 0, nil},
		"QUIC, no names asked": {false, flow{sent: two}, 1, "", "quic", 0, nil},
		"QUIC":                 {true, flow{sent: append(slices.Clone(two), game)}, 2, name, "quic", 0, nil},
		"QUIC, slowly":         {true, flow{sent: two, every: 40 * time.Millisecond}, 2, name, "quic", 80 * time.Millisecond, nil},
		"half of it":           {true, flow{sent: two[:1]}, 1, "", "quic", wait, nil},
		"many without one":     {true, flow{sent: noEnd(20)}, MostFirst, "", "quic", 0, nil},
		"it ends":              {true, flow{sent: two[:1], end: io.EOF}, 1, "", "quic", 0, io.EOF},
		"nothing":              {true, flow{end: io.EOF}, 0, "", "", 0, io.EOF},
	} {
		sent := slices.Clone(tc.f.sent)
		began := time.Now()
		first, name, protocol, err := ReadFirstDatagrams(tc.names, wait, tc.f.read)
		took := time.Since(began)
		if len(first) != tc.read || name != tc.name || protocol != tc.protocol || !errors.Is(err, tc.err) {
			t.Errorf("%s: %d read, %q, %q, %v", what, len(first), name, protocol, err)
		}
		for i, d := range first {
			if !bytes.Equal(d, sent[i]) {
				t.Errorf("%s: the %dth is not as it was sent", what, i)
			}
		}
		if took < tc.takes || took > tc.takes+80*time.Millisecond {
			t.Errorf("%s: it took %v, want %v", what, took, tc.takes)
		}
		if !tc.f.untils[0].IsZero() {
			t.Errorf("%s: the first datagram is waited for until %v", what, tc.f.untils[0])
		}
	}
}

// Whatever comes, nothing breaks, what is kept has its bound, and what is found is a name.
func FuzzQUICName(f *testing.F) {
	hello := initialtest.Hello("www.example.com", false)
	f.Add(initialtest.Crypto(0, hello), []byte{1})
	f.Add(initialtest.Crypto(100, hello[100:]), initialtest.Crypto(0, hello[:100]))
	f.Add(initialtest.Crypto(8190, []byte("past the end")), []byte{6, 0, 0})
	f.Fuzz(func(t *testing.T, one, two []byte) {
		if len(one) > 1100 || len(two) > 1100 {
			return
		}
		c := &initialtest.Client{Version: quicinitial.Version1, DCID: testDCID}
		var q QUICName
		for _, frames := range [][]byte{one, two, one} {
			name, _ := q.Add(c.Initial(1200, frames))
			if name != "" && (strings.ContainsAny(name, " \x00:/") || len(name) > 253) {
				t.Fatalf("%q", name)
			}
			if len(q.hello) > SniffLimit || q.whole() > len(q.hello) {
				t.Fatalf("%d kept, %d whole", len(q.hello), q.whole())
			}
		}
	})
}
