// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// tagged is the peer's end of the form that WARP's own client gives WireGuard's
// messages since its version 2026.9, as it is known from outside
// (docs/protocols/warp.md). It is written apart from the client's end, so that
// each shows what the other has wrong, around a WireGuard that knows nothing of
// it. What comes in WireGuard's own form is answered in that.
type tagged struct {
	mu sync.Mutex
	// check is of what comes: MAC1, and cookies. mark puts MAC1 on what goes.
	check device.CookieChecker
	mark  device.CookieGenerator
	// clients are the tags given, by the number that the client gave its
	// session; and mine, the peer's own sessions, by the number that they go
	// under on the wire: the library's number, and the tag.
	clients map[uint32][4]byte
	mine    map[uint32]mine
	last    [4]byte

	// cookies: a handshake without a cookie is answered with one. deaf: what
	// comes in this form is not known, as to an endpoint of before.
	cookies, deaf atomic.Bool
	seen          TaggedSeen
}

type mine struct {
	number uint32
	tag    [4]byte
}

// TaggedSeen is what came to a peer in the newer form.
type TaggedSeen struct {
	// Handshakes came in order, First of them with no tag; Cookies were
	// answered with one.
	Handshakes, First, Cookies int
	// Data came with the tag of its connection.
	Data int
	// WrongMAC, WrongTag and Unknown were dropped without a word.
	WrongMAC, WrongTag, Unknown int
}

// Tagged returns what came in the newer form so far.
func (p *WireGuard) Tagged() TaggedSeen {
	t := &p.bind.tagged
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seen
}

// AskCookies has the peer answer handshakes in the newer form with a cookie where
// they come without one, as an endpoint under load does, or ends that.
func (p *WireGuard) AskCookies(on bool) { p.bind.tagged.cookies.Store(on) }

// OnlyPlain has the peer know WireGuard's own form alone, or ends that.
func (p *WireGuard) OnlyPlain(on bool) { p.bind.tagged.deaf.Store(on) }

// ForgetTags has the peer forget every connection it gave a tag, as an endpoint
// does that was started anew.
func (p *WireGuard) ForgetTags() {
	t := &p.bind.tagged
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clients, t.mine = map[uint32][4]byte{}, map[uint32]mine{}
}

func (t *tagged) start(own device.NoisePublicKey) {
	t.check.Init(own)
	t.clients, t.mine = map[uint32][4]byte{}, map[uint32]mine{}
}

// mostAfter is the most that was seen to follow an answer to a handshake.
const mostAfter = 1255

// taggedKind is which message b is in the newer form, 0 for none.
func taggedKind(b []byte) byte {
	if len(b) >= 32 && b[0] >= 0xC1 && b[0] <= 0xC4 {
		return b[0] - 0xC0
	}
	return 0
}

// take has the message b, which came from from, as the library is to have it, and
// returns how long it is; 0 drops it. answer sends at once.
func (t *tagged) take(b []byte, from conn.Endpoint, answer func([]byte)) int {
	if t.deaf.Load() {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	kind, tag := b[0]-0xC0, [4]byte(b[1:5])
	number := uint32(b[7]) | uint32(b[5])<<8 | uint32(b[6])<<16
	plain := func(size int) []byte {
		b[0], b[1], b[2], b[3] = kind, 0, 0, 0
		binary.LittleEndian.PutUint32(b[4:], number)
		return b[:size]
	}
	none := [4]byte{}
	switch kind {
	case 1:
		if len(b) < device.MessageInitiationSize {
			t.seen.Unknown++
			return 0
		}
		msg := plain(device.MessageInitiationSize)
		if !t.check.CheckMAC1(msg) {
			t.seen.WrongMAC++
			return 0
		}
		if tag != none && !t.knows(tag) {
			t.seen.WrongTag++
			return 0
		}
		if t.cookies.Load() && !t.check.CheckMAC2(msg, from.DstToBytes()) {
			reply, err := t.check.CreateReply(msg, number, from.DstToBytes())
			if err != nil {
				return 0
			}
			out := binary.LittleEndian.AppendUint32(nil, reply.Type)
			out = binary.LittleEndian.AppendUint32(out, reply.Receiver)
			out = append(append(out, reply.Nonce[:]...), reply.Cookie[:]...)
			t.seen.Cookies++
			answer(put(out, tag, true))
			return 0
		}
		t.seen.Handshakes++
		if tag == none {
			t.seen.First++
			for tag == none {
				rand.Read(tag[:])
			}
		}
		t.clients[number], t.last = tag, tag
		return len(msg)
	case 2: // to a handshake of the peer's own
		if len(b) < device.MessageResponseSize || !t.mineOf(b[8:], tag) {
			return 0
		}
		msg := plain(device.MessageResponseSize)
		t.check.CheckMAC1(msg)
		t.clients[number] = tag
		return len(msg)
	case 4:
		m, ok := t.mine[number]
		switch {
		case !ok:
			t.seen.Unknown++
			return 0
		case m.tag != tag:
			t.seen.WrongTag++
			return 0
		}
		t.seen.Data++
		number = m.number
		plain(len(b))
		return len(b)
	}
	return 0
}

// knows reports whether a connection was given tag. Under t.mu.
func (t *tagged) knows(tag [4]byte) bool {
	for _, c := range t.clients {
		if c == tag {
			return true
		}
	}
	return false
}

// mineOf puts the library's number in the place of the one at b. Under t.mu.
func (t *tagged) mineOf(b []byte, tag [4]byte) bool {
	m, ok := t.mine[binary.LittleEndian.Uint32(b)]
	if !ok || m.tag != tag {
		return false
	}
	binary.LittleEndian.PutUint32(b, m.number)
	return true
}

// put writes msg in the newer form, with random bytes after it if it is of a
// handshake.
func put(msg []byte, tag [4]byte, handshake bool) []byte {
	first := msg[4]
	msg[0] |= 0xC0
	copy(msg[1:5], tag[:])
	msg[7] = first
	if !handshake {
		return msg
	}
	after := make([]byte, mrand.IntN(mostAfter+1))
	rand.Read(after)
	return append(append([]byte(nil), msg...), after...)
}

// give returns msg, which the library sends, as it goes: false for one to a client
// that is not of this form.
func (t *tagged) give(msg []byte) ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	number := binary.LittleEndian.Uint32(msg[4:])
	switch msg[0] {
	case 1: // its own, which goes where the last came from
		if t.last == [4]byte{} {
			return nil, false
		}
		return put(t.under(msg, number, t.last), t.last, true), true
	case 2:
		tag, ok := t.clients[binary.LittleEndian.Uint32(msg[8:])]
		if !ok {
			return nil, false
		}
		return put(t.under(msg, number, tag), tag, true), true
	case 4:
		tag, ok := t.clients[number]
		if !ok {
			return nil, false
		}
		return put(msg, tag, false), true
	}
	return nil, false
}

// under has msg, a handshake message of the peer's, bear a number of three bytes in
// the place of the library's, and MAC1 over it so. Under t.mu.
func (t *tagged) under(msg []byte, number uint32, tag [4]byte) []byte {
	short := mrand.Uint32N(1 << 24)
	for t.mine[short].number != 0 {
		short = mrand.Uint32N(1 << 24)
	}
	t.mine[short] = mine{number: number, tag: tag}
	binary.LittleEndian.PutUint32(msg[4:], short)
	t.mark.AddMacs(msg)
	return msg
}
