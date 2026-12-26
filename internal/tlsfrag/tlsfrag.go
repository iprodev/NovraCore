// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tlsfrag cuts the first message of a TLS handshake, the
// ClientHello, into pieces on its way out: into several TLS records, and
// each record into its own write a moment apart, so that it leaves in
// several TCP segments. The server name a ClientHello carries in the clear
// is what censors that filter TLS by name read, and many read it from one
// record in one segment. A server puts the pieces together again: TLS
// allows a handshake message to span records (RFC 8446, 5.1).
//
// This is what clients used in Iran call "fragment". Where it gets past a
// censor is a matter of the censor; it was not tried from inside Iran.
package tlsfrag

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Fragment says how a ClientHello is cut.
type Fragment struct {
	// MinSize and MaxSize bound the bytes of handshake each record
	// carries; the first record ends inside the server name when there
	// is one and a record could hold it all (MaxSize over 8 bytes).
	MinSize, MaxSize int
	// MinDelay and MaxDelay bound the pause between two writes.
	MinDelay, MaxDelay time.Duration
	// NameOnly cuts only the server name's extension, from its first byte
	// to the end of the name (the first NameOnlyBytes bytes of a
	// ClientHello with no name), and sends what is before it in one record
	// and what is after it in another: for pieces so small that a whole
	// ClientHello in them would take seconds. A browser's extensions come
	// in a different order each time, so the name may be near the end.
	NameOnly bool
}

// NameOnlyBytes is how much of a ClientHello with no server name is cut
// when only the name is to be.
const NameOnlyBytes = 128

// Default cuts records of 8 to 64 bytes and writes them 5 to 20 ms apart:
// a ClientHello of 500 bytes takes about a tenth of a second longer.
var Default = Fragment{MinSize: 8, MaxSize: 64, MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}

// Tiny cuts records of 1 to 4 bytes, over the name alone, and writes them 5 to
// 15 ms apart: for a censor that puts larger pieces together again. All of a
// ClientHello in such pieces would take over ten seconds.
var Tiny = Fragment{MinSize: 1, MaxSize: 4, MinDelay: 5 * time.Millisecond, MaxDelay: 15 * time.Millisecond, NameOnly: true}

// Limits of a Fragment.
const (
	MaxSize  = 1024
	MaxDelay = 200 * time.Millisecond
)

// Validate says what is wrong with f, if anything.
func (f Fragment) Validate() error {
	switch {
	case f.MinSize < 1 || f.MaxSize > MaxSize || f.MinSize > f.MaxSize:
		return fmt.Errorf("size: want from 1 to %d bytes, the least first", MaxSize)
	case f.MinDelay < 0 || f.MaxDelay > MaxDelay || f.MinDelay > f.MaxDelay:
		return fmt.Errorf("delay: want from 0 to %v, the least first", MaxDelay)
	}
	return nil
}

// Client wraps a connection on which a TLS client is about to start: its
// first write, if it holds a ClientHello, goes out in pieces; everything
// after goes out as it is.
func Client(conn net.Conn, f Fragment) net.Conn {
	return &fragConn{Conn: conn, f: f}
}

type fragConn struct {
	net.Conn
	f    Fragment
	mu   sync.Mutex
	done bool
}

const (
	recordHandshake = 0x16
	clientHello     = 1
	recordHeader    = 5
)

func (c *fragConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	first := !c.done
	c.done = true
	c.mu.Unlock()
	if !first || len(b) < recordHeader+4 || b[0] != recordHandshake || b[recordHeader] != clientHello {
		return c.Conn.Write(b)
	}
	pieces, err := c.f.split(b)
	if err != nil {
		// Not a record this understands: as it is.
		return c.Conn.Write(b)
	}
	for i, p := range pieces {
		if i > 0 {
			time.Sleep(time.Duration(between(int(c.f.MinDelay), int(c.f.MaxDelay))))
		}
		if _, err := c.Conn.Write(p); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// split cuts the records in b into records of the sizes f says, each one
// piece to be written on its own. The first record of the ClientHello ends
// inside the server name, where there is one.
func (f Fragment) split(b []byte) ([][]byte, error) {
	var pieces [][]byte
	for len(b) > 0 {
		if len(b) < recordHeader {
			return nil, errors.New("tlsfrag: a record cut short")
		}
		typ, version := b[0], b[1:3]
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < recordHeader+n {
			return nil, errors.New("tlsfrag: a record cut short")
		}
		payload := b[recordHeader : recordHeader+n]
		b = b[recordHeader+n:]
		if typ != recordHandshake {
			pieces = append(pieces, append(header(typ, version, len(payload)), payload...))
			continue
		}
		ext, cut, end := NameAt(payload)
		if f.MaxSize <= 8 {
			cut = 0 // no record holds a name whole anyway
		}
		from, upto := 0, len(payload)
		if f.NameOnly {
			cut = 0
			from, upto = 0, min(upto, NameOnlyBytes)
			if end > 0 {
				from, upto = ext, end
			}
		}
		if from > 0 {
			// What is before the name's extension, whole.
			pieces = append(pieces, append(header(typ, version, from), payload[:from]...))
		}
		for sent := from; sent < len(payload); {
			size := between(f.MinSize, f.MaxSize)
			if cut > 0 {
				size, cut = cut, 0
			}
			if sent >= upto {
				size = len(payload) - sent // the rest, whole
			}
			size = min(size, len(payload)-sent)
			pieces = append(pieces, append(header(typ, version, size), payload[sent:sent+size]...))
			sent += size
		}
	}
	return pieces, nil
}

func header(typ byte, version []byte, n int) []byte {
	h := []byte{typ, version[0], version[1], 0, 0}
	binary.BigEndian.PutUint16(h[3:], uint16(n))
	return h
}

// NameAt returns where in a ClientHello message the server name's
// extension begins, where the first piece ends so that the name is cut in
// two, in the middle of its domain, and where the name ends; 0, 0 and 0 if it
// has none that can be found.
func NameAt(m []byte) (ext, cut, end int) {
	// handshake type(1) length(3) version(2) random(32)
	p := 4 + 2 + 32
	if len(m) < p+1 {
		return 0, 0, 0
	}
	p += 1 + int(m[p]) // session id
	if len(m) < p+2 {
		return 0, 0, 0
	}
	p += 2 + int(binary.BigEndian.Uint16(m[p:])) // cipher suites
	if len(m) < p+1 {
		return 0, 0, 0
	}
	p += 1 + int(m[p]) // compression methods
	if len(m) < p+2 {
		return 0, 0, 0
	}
	exts := p + 2 + int(binary.BigEndian.Uint16(m[p:]))
	p += 2
	for p+4 <= exts && p+4 <= len(m) {
		typ, n := binary.BigEndian.Uint16(m[p:]), int(binary.BigEndian.Uint16(m[p+2:]))
		if typ == 0 { // server_name: list length(2) type(1) name length(2) name
			name := p + 4 + 5
			nameLen := 0
			if name <= len(m) {
				nameLen = int(binary.BigEndian.Uint16(m[name-2:]))
			}
			if nameLen < 2 || name+nameLen > len(m) {
				return 0, 0, 0
			}
			return p, name + middle(string(m[name:name+nameLen])), name + nameLen
		}
		p += 4 + n
	}
	return 0, 0, 0
}

// middle is where in name it is cut so that its domain is in neither piece: in the
// middle of the label that was registered, which in a.b.example.com is example. A
// filter may look for the domain alone, and the middle of the whole name leaves it
// in one piece where what is ahead of it is longer. A site that names of others are
// under, as workers.dev, is a domain too: what is stopped may be all of it. Two of its
// letters are ahead of the cut at the least: one alone may stand there again, as the
// last byte of the header of the record that follows.
func middle(name string) int {
	suffix, managed := publicsuffix.PublicSuffix(strings.ToLower(name))
	for !managed {
		_, after, more := strings.Cut(suffix, ".")
		if !more {
			break
		}
		suffix, managed = publicsuffix.PublicSuffix(after)
	}
	before := len(name) - len(suffix) - 1
	if before <= 0 {
		return len(name) / 2 // no domain's
	}
	label := strings.LastIndexByte(name[:before], '.') + 1
	return label + max((before-label)/2, 2)
}

// between returns a random number from lo to hi, both included.
func between(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [8]byte
	rand.Read(b[:])
	return lo + int(binary.LittleEndian.Uint64(b[:])%uint64(hi-lo+1))
}

// Dialer dials TCP through dial and fragments the ClientHello of what is
// started on the connection.
func Dialer(dial func(ctx context.Context) (net.Conn, error), f Fragment) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.SetNoDelay(true) // each write its own segment
		}
		return Client(conn, f), nil
	}
}

// Parse reads how options say a ClientHello is cut: false for not at all
// (nil), true for Default, {"size": [least, most], "delay_ms": [least,
// most], "name_only": true} for Default with those, and nothing (empty or
// null) for def.
func Parse(raw json.RawMessage, def *Fragment) (*Fragment, error) {
	raw = bytes.TrimSpace(raw)
	switch string(raw) {
	case "", "null":
		if def == nil {
			return nil, nil
		}
		f := *def
		return &f, nil
	case "false":
		return nil, nil
	case "true":
		f := Default
		return &f, nil
	}
	var o struct {
		Size     []int `json:"size"`
		DelayMS  []int `json:"delay_ms"`
		NameOnly bool  `json:"name_only"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return nil, errors.New(`want false, true, or {"size": [least, most], "delay_ms": [least, most], "name_only": true or false}`)
	}
	f := Default
	f.NameOnly = o.NameOnly
	if o.Size != nil {
		if len(o.Size) != 2 {
			return nil, errors.New("size: want the least and the most, in bytes")
		}
		f.MinSize, f.MaxSize = o.Size[0], o.Size[1]
	}
	if o.DelayMS != nil {
		if len(o.DelayMS) != 2 {
			return nil, errors.New("delay_ms: want the least and the most")
		}
		f.MinDelay, f.MaxDelay = time.Duration(o.DelayMS[0])*time.Millisecond, time.Duration(o.DelayMS[1])*time.Millisecond
	}
	return &f, f.Validate()
}
