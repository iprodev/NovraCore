// SPDX-License-Identifier: AGPL-3.0-or-later

package scramble

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	mrand "math/rand/v2"
	"net"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/noise"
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

// A server takes no client of before, when all of a connection was XORed: neither it nor the
// client would read more of the other than the first pieces.
func TestOneOfBeforeIsAStranger(t *testing.T) {
	r := &recorder{}
	c := Client(r, password)
	c.key = sha256.Sum256([]byte("novra/scramble " + password))
	c.Write(make([]byte, 50))
	g := &given{}
	g.Reader.Reset(r.writes[0])
	never := func([]byte, time.Time) bool { t.Error("asked"); return true }
	if n, err := Server(g, password, never).Read(make([]byte, 100)); n != 0 || !errors.Is(err, ErrNotOurs) {
		t.Errorf("%d bytes, %v", n, err)
	}
}

// session is what a session of size bytes has a side write: messages, each two bytes that say
// how long it is and as many that look random.
func session(rng *mrand.Rand, size int) []byte {
	b := make([]byte, 0, size+5000)
	for len(b) < size {
		n := 17 + rng.IntN([]int{60, 4097}[rng.IntN(2)])
		b = binary.BigEndian.AppendUint16(b, uint16(n))
		for range n {
			b = append(b, byte(rng.Uint32()))
		}
	}
	return b
}

// unlikely is how far bytes are from each being as likely as another: 255, more or less, for
// what is random, and over 400 not once in millions.
func unlikely(by *[256]int) (chi float64) {
	all := 0
	for _, k := range by {
		all += k
	}
	expect := float64(all) / 256
	for _, k := range by {
		chi += (float64(k) - expect) * (float64(k) - expect) / expect
	}
	return chi
}

// After the first pieces the messages go as they are, sealed and so random, and of each the
// two bytes that say how long it is are XORed: nothing on the wire says where one begins.
// However it is written, the wire has the same, and what was given to Write is left alone.
func TestAfterTheFirstPiecesTheLengthsAreHidden(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(3, 4))
	said := session(rng, 6<<20)
	for _, own := range []bool{false, true} {
		r := &recorder{}
		c := Client(r, password)
		var ends [sized]int // where each piece's own ends, in said
		for at := 0; at < len(said); {
			n := min(len(said)-at, 1+rng.IntN(70_000))
			if c.wrote < sized {
				n = min(n, cutLeast) // which is never cut
			}
			p, before := said[at:at+n], bytes.Clone(said[at:at+n])
			if own {
				p = bytes.Clone(p)
			}
			was := c.wrote
			if own {
				c.WriteOwn(p)
			} else if c.Write(p); !bytes.Equal(p, before) {
				t.Fatal("Write changed what it was given")
			}
			if at += n; was < sized {
				ends[was] = at
			}
		}
		wire, first := bytes.Join(r.writes[sized:], nil), ends[sized-1]
		if len(wire) != len(said)-first {
			t.Fatalf("%d bytes went after the first pieces, of %d", len(wire), len(said)-first)
		}
		var lengths, all [256]int
		same, set := 0, 0
		for at := 0; at < len(said); {
			n := 2 + int(binary.BigEndian.Uint16(said[at:]))
			for i := at; i < at+n; i++ {
				if i < first {
					continue
				}
				w := wire[i-first]
				all[w]++
				set += bits.OnesCount8(w)
				if i < at+2 {
					lengths[w]++
					if w == said[i] {
						same++
					}
				} else if w != said[i] {
					t.Fatalf("byte %d, of what is sealed, is another", i)
				}
			}
			at += n
		}
		count := 0
		for _, k := range lengths {
			count += k
		}
		if share := float64(same) / float64(count); count < 5000 || share > 0.01 {
			t.Errorf("%d of %d bytes of lengths go as they are", same, count)
		}
		if chi := unlikely(&lengths); chi > 400 {
			t.Errorf("the lengths' bytes are not as likely to be one as another: %.0f", chi)
		}
		if chi := unlikely(&all); chi > 400 {
			t.Errorf("the bytes are not as likely to be one as another: %.0f", chi)
		}
		if each := float64(set) / float64(len(wire)); each < 3.995 || each > 4.005 {
			t.Errorf("%.4f bits are set in a byte", each)
		}
	}
}

// A session's own messages, sealed with either cipher, are random on the wire from the first
// byte to the last, on both sides, what goes be it all the same.
func TestASessionIsRandomOnTheWire(t *testing.T) {
	serverPriv, serverPub, _ := noise.GenerateKey()
	userPriv, _, _ := noise.GenerateKey()
	for name, offer := range map[string]noise.Features{"ChaCha20": noise.Ways, "AES": noise.Ways | noise.AES} {
		t.Run(name, func(t *testing.T) {
			near, far := net.Pipe()
			defer near.Close()
			defer far.Close()
			up, down := &tap{Conn: near}, &tap{Conn: far}
			done := make(chan *noise.Conn, 1)
			go func() {
				srv, _, _, err := noise.AcceptOffering(Server(down, password, func([]byte, time.Time) bool { return true }), serverPriv, func(_, _ []byte) (noise.Refusal, bool) { return noise.Admitted, true }, offer)
				if err != nil {
					t.Error(err)
				}
				done <- srv
			}()
			cli, agreed, err := noise.ClientFrom(Client(up, password), serverPub, userPriv, offer, make([]byte, noise.DeviceSize))
			if err != nil || agreed != offer {
				t.Fatal(agreed, err)
			}
			srv := <-done
			const each = 4 << 20
			carry := func(from, to *noise.Conn, rng *mrand.Rand) error {
				sent := make(chan error, 1)
				go func() {
					for left := each; left > 0; {
						n := min(left, 1+rng.IntN([]int{40, 1200, 9000}[rng.IntN(3)]))
						if _, err := from.Write(make([]byte, n)); err != nil {
							sent <- err
							return
						}
						left -= n
					}
					sent <- nil
				}()
				n, err := io.Copy(io.Discard, io.LimitReader(to, each))
				if err == nil && n != each {
					err = io.ErrUnexpectedEOF
				}
				return errors.Join(err, <-sent)
			}
			both := make(chan error, 1)
			go func() { both <- carry(cli, srv, mrand.New(mrand.NewPCG(5, 6))) }()
			if err := errors.Join(carry(srv, cli, mrand.New(mrand.NewPCG(7, 8))), <-both); err != nil {
				t.Fatal(err)
			}
			for side, tap := range map[string]*tap{"client": up, "server": down} {
				if chi := unlikely(&tap.by); chi > 400 {
					t.Errorf("the %s's bytes are not as likely to be one as another: %.0f", side, chi)
				}
				all, set := 0, 0
				for b, k := range tap.by {
					all, set = all+k, set+k*bits.OnesCount8(byte(b))
				}
				if each := float64(set) / float64(all); each < 3.995 || each > 4.005 {
					t.Errorf("%.4f bits are set in a byte of the %s's", each, side)
				}
				// Nor is what one packet has in a place what the next has there.
				for i := range tap.at {
					if chi := unlikely(&tap.at[i]); chi > 400 {
						t.Errorf("byte %d of the %s's packets: %.0f", i, side, chi)
					}
				}
			}
		})
	}
}

// tap counts the bytes that are written through it: of all, and of each of the first places of
// what is written at once.
type tap struct {
	net.Conn
	by [256]int
	at [24][256]int
}

func (t *tap) Write(p []byte) (int, error) {
	for i, b := range p {
		t.by[b]++
		if i < len(t.at) {
			t.at[i][b]++
		}
	}
	return t.Conn.Write(p)
}

func BenchmarkCarries(b *testing.B) {
	near, far := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(io.Discard, Server(far, password, func([]byte, time.Time) bool { return true }))
	}()
	c := Client(near, password)
	var buf []byte
	for range 16 {
		buf = append(binary.BigEndian.AppendUint16(buf, 4096+16), make([]byte, 4096+16)...)
	}
	b.SetBytes(int64(len(buf)))
	said := bytes.Clone(buf)
	for b.Loop() {
		copy(said, buf)
		c.WriteOwn(said)
	}
	near.Close()
	<-done
}
