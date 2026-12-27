// SPDX-License-Identifier: AGPL-3.0-or-later

package quicinitial_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/iprodev/novracore/internal/quicinitial"
	"github.com/iprodev/novracore/internal/quicinitial/initialtest"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// The keys of the samples in RFC 9001 (A.1) and RFC 9369 (A.1).
func TestClientKeys(t *testing.T) {
	dcid := unhex("8394c8f03e515708")
	for version, want := range map[uint32][3]string{
		quicinitial.Version1: {"1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		quicinitial.Version2: {"8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"},
	} {
		key, iv, hp, err := quicinitial.ClientKeys(version, dcid)
		if err != nil {
			t.Fatal(err)
		}
		if got := [3]string{hex.EncodeToString(key), hex.EncodeToString(iv), hex.EncodeToString(hp)}; got != want {
			t.Errorf("version %x: %v, want %v", version, got, want)
		}
	}
	if _, _, _, err := quicinitial.ClientKeys(0xff00001d, dcid); err != quicinitial.ErrVersion {
		t.Errorf("a draft: %v", err)
	}
}

type piece struct {
	offset uint64
	data   string
}

func open(o *quicinitial.Opener, d []byte) (pieces []piece, opened bool) {
	was := bytes.Clone(d)
	opened = o.Open(d, func(offset uint64, p []byte) { pieces = append(pieces, piece{offset, string(p)}) })
	if !bytes.Equal(was, d) {
		panic("the datagram was changed")
	}
	return pieces, opened
}

// What a client's packets carry is read, of both versions, with and without a token, several
// in a datagram and after one another; what is not one, or is damaged, is not.
func TestOpen(t *testing.T) {
	for _, version := range []uint32{quicinitial.Version1, quicinitial.Version2} {
		for _, dcid := range []string{"8394c8f03e515708", "", "00112233445566778899aabbccddeeff00112233"} {
			for _, token := range [][]byte{nil, bytes.Repeat([]byte{7}, 90)} {
				c := &initialtest.Client{Version: version, DCID: unhex(dcid), Token: token}
				one := initialtest.Crypto(0, []byte("the first piece"))
				two := initialtest.Crypto(300, []byte("a later piece"))
				ping, ack := []byte{1}, []byte{2, 5, 0, 1, 0, 0, 0}
				var o quicinitial.Opener
				d := append(c.Initial(400, ping, two, ack, one), c.ZeroRTT(300)...)
				d = append(d, c.Initial(500, initialtest.Crypto(15, []byte("the second")))...)
				got, ok := open(&o, d)
				want := []piece{{300, "a later piece"}, {0, "the first piece"}, {15, "the second"}}
				if !ok || len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
					t.Fatalf("version %x, %s: %v, %v", version, dcid, ok, got)
				}
				got, ok = open(&o, c.Initial(1200, initialtest.Crypto(25, []byte("in the next"))))
				if !ok || len(got) != 1 || got[0] != (piece{25, "in the next"}) {
					t.Errorf("the next datagram: %v, %v", ok, got)
				}
				if _, ok := open(&o, c.ZeroRTT(1200)); ok {
					t.Error("a 0-RTT packet was opened")
				}
				bad := c.Initial(1200, one)
				bad[700] ^= 1
				if got, ok := open(&o, bad); ok || got != nil {
					t.Errorf("a damaged packet was opened: %v", got)
				}
				whole := c.Initial(1200, one)
				for _, cut := range []int{0, 1, 5, 6, 7, 20, 30, 60, 1199} {
					if _, ok := open(new(quicinitial.Opener), whole[:cut]); ok {
						t.Errorf("a packet cut after %d bytes was opened", cut)
					}
				}
			}
		}
	}
}

// Whatever comes, nothing breaks, and what is said of a piece is so.
func FuzzOpen(f *testing.F) {
	for _, version := range []uint32{quicinitial.Version1, quicinitial.Version2} {
		c := &initialtest.Client{Version: version, DCID: unhex("8394c8f03e515708")}
		f.Add(c.Initial(1200, initialtest.Crypto(0, []byte("hello"))))
		f.Add(append(c.Initial(300, []byte{1}), c.ZeroRTT(200)...))
	}
	f.Fuzz(func(t *testing.T, d []byte) {
		var o quicinitial.Opener
		open(&o, d)
		open(&o, d)
	})
}

// The same of what is inside a packet, which nothing made at random gets to.
func FuzzFrames(f *testing.F) {
	f.Add(append(initialtest.Crypto(0, []byte("hello")), 2, 5, 0, 1, 0, 0, 0, 1, 0, 0, 6, 9))
	f.Add([]byte{3, 0x40, 1, 0, 0, 0, 1, 2, 3, 6, 0xc0, 0, 0, 0, 0, 0, 0, 1, 1, 'x'})
	f.Fuzz(func(t *testing.T, frames []byte) {
		if len(frames) > 1100 {
			return
		}
		c := &initialtest.Client{Version: quicinitial.Version1, DCID: unhex("8394c8f03e515708")}
		sum := 0
		var o quicinitial.Opener
		pieces, ok := open(&o, c.Initial(1200, frames))
		if !ok {
			t.Fatal("not opened")
		}
		for _, p := range pieces {
			sum += len(p.data)
		}
		if sum > 1200 { // a frame may take the padding after it for its own
			t.Fatalf("%d bytes in a packet of 1200", sum)
		}
	})
}
