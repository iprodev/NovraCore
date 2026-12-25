// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/iprodev/novracore/internal/tlsfrag"
)

// aHello is a ClientHello for name, as one record, with before bytes ahead of the
// extensions and after behind the name's.
func aHello(name string, before, after int) []byte {
	ext := binary.BigEndian.AppendUint16([]byte{0, 0}, uint16(len(name)+5)) // server_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(name)+3))
	ext = append(binary.BigEndian.AppendUint16(append(ext, 0), uint16(len(name))), name...)
	pad := func(n int) []byte { // an extension of n bytes that means nothing
		return append(binary.BigEndian.AppendUint16([]byte{0xfa, 0xfa}, uint16(n)), make([]byte, n)...)
	}
	exts := append(append(pad(before), ext...), pad(after)...)
	body := append([]byte{3, 3}, bytes.Repeat([]byte{7}, 32)...)
	body = append(append(body, 32), bytes.Repeat([]byte{8}, 32)...) // the session's name
	body = append(body, 0, 2, 0x13, 1, 1, 0)                        // a suite, and no compression
	body = append(binary.BigEndian.AppendUint16(body, uint16(len(exts))), exts...)
	msg := append([]byte{clientHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append(binary.BigEndian.AppendUint16([]byte{recordHandshake, 3, 1}, uint16(len(msg))), msg...)
}

// On every system the forms in two pieces give the far end the message whole, what
// comes after it too, and leave the connection as it was; and they are cut where
// they are to be. (That a filter sees no name in them, and the second piece of a
// disorder first, takes a network: TestAClientHelloInTwoPieces.)
func TestTheTwoPiecesOfAClientHello(t *testing.T) {
	const name = "hidden.example.test"
	hello := aHello(name, 1300, 200)
	ext, at, end := tlsfrag.NameAt(hello[recordHeader:])
	if whole := bytes.Index(hello[recordHeader:], []byte(name)); ext <= 1300 || ext >= whole || at <= whole || at >= end || end != whole+len(name) {
		t.Fatalf("the name is at %d to %d, and cut at %d", ext, end, at)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, tc := range []struct {
		what    string
		with    func(c *net.TCPConn) *Conn
		records []int // as they come, what each has
		does    bool
	}{
		{"split", func(c *net.TCPConn) *Conn { return Split(c, 2) }, []int{len(hello) - 5}, true},
		{"split, at no place", func(c *net.TCPConn) *Conn { return Split(c, 0) }, []int{len(hello) - 5}, true},
		{"records", func(c *net.TCPConn) *Conn { return Records(c, 5) }, []int{5, len(hello) - 10}, true},
		{"records, the first as large as may be", func(c *net.TCPConn) *Conn { return Records(c, 64) }, []int{64, len(hello) - 69}, true},
		{"records, cut in the name", func(c *net.TCPConn) *Conn { return Records(c, at) }, []int{ext, len(hello) - 5 - ext}, true},
		{"disorder", Disorder, []int{len(hello) - 5}, Disorders()},
	} {
		got := make(chan []byte, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, _ := io.ReadAll(c)
			got <- b
		}()
		raw, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		before, err := ipv4.NewConn(raw).TTL()
		if err != nil {
			t.Fatal(err)
		}
		c := tc.with(raw.(*net.TCPConn))
		if n, err := c.Write(hello); n != len(hello) || err != nil {
			t.Errorf("%s: wrote %d, %v", tc.what, n, err)
		}
		if err := c.AsItIs(); (err == nil) != tc.does {
			t.Errorf("%s: went as it is: %v", tc.what, err)
		}
		if after, err := ipv4.NewConn(raw).TTL(); err != nil || after != before {
			t.Errorf("%s: the TTL is %d, and was %d, %v", tc.what, after, before, err)
		}
		c.Write([]byte("what comes after"))
		c.Close()
		b := <-got
		var msg []byte
		var records []int
		for len(b) > recordHeader && b[0] == recordHandshake {
			n := int(binary.BigEndian.Uint16(b[3:]))
			if len(b) < recordHeader+n {
				break
			}
			msg, records, b = append(msg, b[recordHeader:recordHeader+n]...), append(records, n), b[recordHeader+n:]
		}
		if !bytes.Equal(msg, hello[recordHeader:]) || string(b) != "what comes after" {
			t.Errorf("%s: a message of %d bytes came, and then %.40q", tc.what, len(msg), b)
		}
		if len(records) != len(tc.records) || records[0] != tc.records[0] || records[len(records)-1] != tc.records[len(tc.records)-1] {
			t.Errorf("%s: it came in records of %d, not of %d", tc.what, records, tc.records)
		}
	}

	// With no name in it there is none to cut: it goes as it is.
	raw, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	none := aHello("", 10, 10)
	none[bytes.Index(none, []byte{0, 0, 0, 5, 0, 3})] = 0xfa // not a name at all
	if c := Disorder(raw.(*net.TCPConn)); Disorders() {
		if _, err := c.Write(none); err != nil || c.AsItIs() == nil {
			t.Errorf("with no name: %v, as it is %v", err, c.AsItIs())
		}
	}
}
