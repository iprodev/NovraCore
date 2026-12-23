// SPDX-License-Identifier: AGPL-3.0-or-later

package scramble

import (
	"bytes"
	"errors"
	"io"
	"math/bits"
	mrand "math/rand/v2"
	"net"
	"testing"
	"time"
)

// recorder is a connection that keeps each write apart.
type recorder struct {
	net.Conn
	writes [][]byte
}

func (r *recorder) Write(p []byte) (int, error) {
	r.writes = append(r.writes, bytes.Clone(p))
	return len(p), nil
}

const password = "a password for a test"

// The client's end in each form.
var forms = map[string]func(net.Conn, string) *Conn{"the first form": Client, "the second form": Uneven}

// What is written on one end is read on the other, both ways, whatever the
// sizes, over TCP; the server is not told which form it comes in.
func TestCarriesBothWays(t *testing.T) {
	for form, client := range forms {
		t.Run(form, func(t *testing.T) { carriesBothWays(t, client) })
	}
}

func carriesBothWays(t *testing.T, client func(net.Conn, string) *Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rng := mrand.New(mrand.NewPCG(1, 2))
	data := make([]byte, 3<<20)
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	both := func(c *Conn, seed uint64) error {
		sent := make(chan error, 1)
		go func() {
			rng := mrand.New(mrand.NewPCG(seed, 2))
			for rest := data; len(rest) > 0; {
				n := min(len(rest), 1+rng.IntN([]int{40, 900, 200_000}[rng.IntN(3)]))
				if m, err := c.Write(rest[:n]); err != nil || m != n {
					sent <- errors.Join(err, io.ErrShortWrite)
					return
				}
				rest = rest[n:]
			}
			sent <- nil
		}()
		got := make([]byte, 0, len(data))
		buf := make([]byte, 70_000)
		for len(got) < len(data) {
			n, err := c.Read(buf[:1+mrand.IntN(len(buf))])
			got = append(got, buf[:n]...)
			if err != nil {
				return err
			}
		}
		if !bytes.Equal(got, data) {
			return errors.New("something else was read")
		}
		return <-sent
	}
	errs := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err == nil {
			raw.SetDeadline(time.Now().Add(20 * time.Second))
			err = both(Server(raw, password, func([]byte, time.Time) bool { return true }), 7)
		}
		errs <- err
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(20 * time.Second))
	if err := errors.Join(both(client(raw, password), 5), <-errs); err != nil {
		t.Fatal(err)
	}
}

// From the first byte to the last, and in every place, each byte is as
// likely as the next: no header, whatever is sent; and as many bits are set
// as are not.
func TestAllOfItIsRandom(t *testing.T) {
	const n, look = 20_000, 110
	var at [look][256]int
	var set, all int
	for range n {
		r := &recorder{}
		Client(r, password).Write(make([]byte, 180))
		p := r.writes[0]
		for i := range at {
			at[i][p[i]]++
		}
		for _, b := range p {
			set += bits.OnesCount8(b)
			all += 8
		}
	}
	const expect = float64(n) / 256
	for i := range at {
		// 255 degrees of freedom: over 380 comes once in some millions.
		chi := 0.0
		for _, k := range at[i] {
			chi += (float64(k) - expect) * (float64(k) - expect) / expect
		}
		if chi > 380 {
			t.Errorf("byte %d is not as likely to be one as another: %.0f", i, chi)
		}
	}
	if share := float64(set) / float64(all); share < 0.499 || share > 0.501 {
		t.Errorf("%.4f of the bits are set", share)
	}
}

// The first packets of a connection are of other sizes each time, whether
// what is sent is short or long; what comes after them is what is sent, and
// nothing more.
func TestTheFirstPacketsHaveRandomSizes(t *testing.T) {
	for form, client := range forms {
		t.Run(form, func(t *testing.T) { firstPacketsHaveRandomSizes(t, client) })
	}
}

func firstPacketsHaveRandomSizes(t *testing.T, client func(net.Conn, string) *Conn) {
	for _, length := range []int{60, 180, 700, 5000} {
		var sizes [4]map[int]int
		for i := range sizes {
			sizes[i] = map[int]int{}
		}
		const n = 2000
		for range n {
			r := &recorder{}
			c := client(r, password)
			for len(r.writes) < len(sizes) {
				c.Write(make([]byte, length))
			}
			for i := range sizes {
				sizes[i][len(r.writes[i])]++
			}
		}
		for i, by := range sizes {
			least, most := 1<<20, 0
			for size, k := range by {
				least, most = min(least, size), max(most, size)
				if k > n/20 {
					t.Errorf("%d bytes sent: packet %d is %d bytes long in %d of %d", length, i+1, size, k, n)
				}
			}
			if most > pieceMost || most-least < 400 {
				t.Errorf("%d bytes sent: packet %d is from %d to %d bytes long", length, i+1, least, most)
			}
		}
	}
	r := &recorder{}
	c := client(r, password)
	for range sized {
		c.Write([]byte{1})
	}
	r.writes = nil
	c.Write(make([]byte, 1000))
	if len(r.writes) != 1 || len(r.writes[0]) != 1000 {
		t.Errorf("later, 1000 bytes went as %d packets, the first of %d", len(r.writes), len(r.writes[0]))
	}
}

// given is a connection that reads what it is given.
type given struct {
	net.Conn
	bytes.Reader
}

func (g *given) Read(p []byte) (int, error) { return g.Reader.Read(p) }

// The server knows by the first packet alone who sent it, and when: not from
// a holder of the password, changed, or not to be taken by its nonce or its
// clock, nothing of it is read.
func TestTheFirstPacketIsLookedAt(t *testing.T) {
	r := &recorder{}
	Client(r, password).Write(make([]byte, 50))
	first := r.writes[0]
	read := func(p []byte, password string, fresh func([]byte, time.Time) bool) (int, error) {
		g := &given{}
		g.Reader.Reset(p)
		return Server(g, password, fresh).Read(make([]byte, 100))
	}
	var asked int
	take := func(nonce []byte, clock time.Time) bool {
		asked++
		if off := time.Since(clock); !bytes.Equal(nonce, first[:nonceSize]) || off < -time.Second || off > 5*time.Second {
			t.Errorf("asked of %x, %v ago", nonce, off)
		}
		return true
	}
	if n, err := read(first, password, take); n != 50 || err != nil || asked != 1 {
		t.Fatalf("%d bytes, %v, asked %d times", n, err, asked)
	}
	if n, err := read(first, password, func([]byte, time.Time) bool { return false }); n != 0 || !errors.Is(err, ErrNotOurs) {
		t.Errorf("not to be taken: %d bytes, %v", n, err)
	}
	never := func([]byte, time.Time) bool { t.Error("asked"); return true }
	if n, err := read(first, "another password", never); n != 0 || !errors.Is(err, ErrNotOurs) {
		t.Errorf("another password: %d bytes, %v", n, err)
	}
	for i := range nonceSize + clockSize + proofSize {
		changed := bytes.Clone(first)
		changed[i] ^= 1
		if n, err := read(changed, password, never); n != 0 || !errors.Is(err, ErrNotOurs) {
			t.Errorf("byte %d changed: %d bytes, %v", i, n, err)
		}
	}
}

func BenchmarkCarries(b *testing.B) {
	near, far := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(io.Discard, Server(far, password, func([]byte, time.Time) bool { return true }))
	}()
	c := Client(near, password)
	buf := make([]byte, 64<<10)
	b.SetBytes(int64(len(buf)))
	for b.Loop() {
		c.Write(buf)
	}
	near.Close()
	<-done
}
