// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// How WireGuard's messages go to an endpoint of WARP's.
const (
	// FormPlain is WireGuard's own form: the first byte says which message it
	// is, 1 to 4, and the first two are always as long. The first packet of a
	// flow is enough for a filter to tell it by.
	FormPlain = ""
	// FormTagged is the form that WARP's own client gives them since its
	// version 2026.9, and that the endpoints take beside the other:
	//
	//	byte 0       which message it is, and 0xC0
	//	bytes 1 to 4 a tag: zero in a connection's first handshake; the endpoint
	//	             gives one with its answer, and all that follows bears it
	//	bytes 5 to 7 the second, the third and the first byte of the session's
	//	             number, whose fourth is zero
	//
	// The rest is as WireGuard has it, MAC1 over the message as it was before.
	// Where there is no cookie to make a MAC2 with, random bytes stand in its
	// place, and random bytes follow each handshake message. The reserved
	// bytes that tell a device have no place in it. docs/protocols/warp.md has
	// where this is known from.
	FormTagged = "tagged"
)

// ValidForm reports whether form is one of them.
func ValidForm(form string) bool { return form == FormPlain || form == FormTagged }

// FormName is form in words, for a log.
func FormName(form string) string {
	if form == FormTagged {
		return "newer"
	}
	return "WireGuard's own"
}

const (
	taggedType = 0xC0
	// tailLeast and tailMost bound the random bytes after a handshake message.
	tailLeast, tailMost = 22, 142
	// numberMost is the largest number a session has in the tagged form.
	numberMost = 1<<24 - 1
	// cookieLasts is how long WireGuard uses a cookie.
	cookieLasts = 2 * time.Minute
	wgData      = 4
	wgDataLeast = 32
)

// Tag is what an endpoint knows a connection by, in the tagged form.
type Tag [4]byte

// Put writes msg, a message as WireGuard has it, in the tagged form. The number
// in its bytes 4 to 7 is no larger than numberMost.
func (t Tag) Put(msg []byte) {
	msg[0] |= taggedType
	msg[7] = msg[4]
	copy(msg[1:5], t[:])
}

// TakeTag writes b, which came in the tagged form, as WireGuard has it, and
// returns it without what follows it, and its tag; nil for what is no message.
func TakeTag(b []byte) ([]byte, Tag) {
	if len(b) == 0 || b[0]&taggedType != taggedType {
		return nil, Tag{}
	}
	kind, size := b[0]&^taggedType, 0
	switch kind {
	case wgInitiation:
		size = wgInitiationSize
	case wgResponse:
		size = wgResponseSize
	case wgCookieReply:
		size = wgCookieSize
	case wgData:
		size = max(len(b), wgDataLeast)
	default:
		return nil, Tag{}
	}
	if len(b) < size {
		return nil, Tag{}
	}
	t := Tag(b[1:5])
	b[0], b[1], b[2], b[3] = kind, 0, 0, 0
	b[4], b[7] = b[7], 0
	return b[:size], t
}

// wgKeys are what the handshake messages to one end are marked with, and its
// cookies sealed: anyone can make them who has that end's public key.
type wgKeys struct{ mac1, cookie [blake2s.Size]byte }

func wgKeysOf(public []byte) wgKeys {
	return wgKeys{
		mac1:   blake2s.Sum256(append([]byte(wgLabelMAC), public...)),
		cookie: blake2s.Sum256(append([]byte(wgLabelCookie), public...)),
	}
}

func wgMAC(key, msg []byte) [wgMACSize]byte {
	h, err := blake2s.New128(key)
	if err != nil {
		panic(err) // the sizes of the keys are fixed
	}
	h.Write(msg)
	return [wgMACSize]byte(h.Sum(nil))
}

// mark puts MAC1 into msg, a handshake message, and marked checks it.
func (k *wgKeys) mark(msg []byte) {
	at := len(msg) - 2*wgMACSize
	sum := wgMAC(k.mac1[:], msg[:at])
	copy(msg[at:], sum[:])
}

func (k *wgKeys) marked(msg []byte) bool {
	at := len(msg) - 2*wgMACSize
	sum := wgMAC(k.mac1[:], msg[:at])
	return hmac.Equal(sum[:], msg[at:at+wgMACSize])
}

// open returns the cookie in reply, sealed for the handshake message to, which
// had MAC1; false where it is not for that.
func (k *wgKeys) open(reply, to []byte) (cookie [wgMACSize]byte, ok bool) {
	aead, err := chacha20poly1305.NewX(k.cookie[:])
	if err != nil {
		panic(err)
	}
	at := len(to) - 2*wgMACSize
	out, err := aead.Open(cookie[:0], reply[8:8+wgCookieNonce], reply[8+wgCookieNonce:wgCookieSize], to[at:at+wgMACSize])
	return cookie, err == nil && len(out) == wgMACSize
}

// withCookie puts MAC2, by cookie, into msg, which has its MAC1.
func withCookie(msg []byte, cookie [wgMACSize]byte) {
	at := len(msg) - wgMACSize
	sum := wgMAC(cookie[:], msg[:at])
	copy(msg[at:], sum[:])
}

// dress returns msg, a handshake message with its MACs, as it goes in the tagged
// form with tag t.
func (t Tag) dress(msg []byte) []byte {
	out := make([]byte, len(msg)+between(tailLeast, tailMost))
	copy(out, msg)
	rand.Read(out[len(msg):])
	if mac2 := out[len(msg)-wgMACSize : len(msg)]; [wgMACSize]byte(mac2) == [wgMACSize]byte{} {
		rand.Read(mac2)
	}
	t.Put(out[:len(msg)])
	return out
}

// numbersKept is how many of a device's sessions are known by their numbers: many
// more than it can have at a time.
const numbersKept = 64

// Tagged has the messages of one tunnel, which a WireGuard library makes and
// reads, go and come in the tagged form. The library numbers its sessions with
// all of 32 bits, so they go under numbers of this one's, and as MAC1 is over the
// number too, that is made here, and what hangs on it: the library is told of no
// cookie, and gets each message as if it had come as WireGuard has it.
type Tagged struct {
	// theirs is of the endpoint, and ours of this device.
	theirs, ours wgKeys
	// tag is the one that data bears now.
	tag atomic.Uint32

	mu sync.Mutex
	// greets is what the next handshake bears: the tag, or, where one was not
	// answered, none.
	greets Tag
	// numbers are the library's by those they go under, the last of which
	// were given last.
	numbers map[uint32]uint32
	given   []uint32
	// asked is the last handshake begun, as WireGuard has it, until it is
	// answered, and baked whether it went again with a cookie.
	asked  []byte
	baked  bool
	cookie [wgMACSize]byte
	until  time.Time // the cookie holds till then
}

// NewTagged returns the messages between the device whose key is public and the
// endpoint whose key is peer.
func NewTagged(public, peer []byte) *Tagged {
	return &Tagged{theirs: wgKeysOf(peer), ours: wgKeysOf(public), numbers: map[uint32]uint32{}}
}

// Send returns msg, which the library sends, as it goes, data in place; nil for
// what is no message of WireGuard's.
func (t *Tagged) Send(msg []byte) []byte {
	if len(msg) < wgDataLeast {
		return nil
	}
	switch kind := msg[0]; {
	case kind == wgData, kind == wgCookieReply && len(msg) == wgCookieSize:
		// It bears the endpoint's number, which came in this form.
		var tag Tag
		binary.LittleEndian.PutUint32(tag[:], t.tag.Load())
		tag.Put(msg)
		return msg
	case kind == wgInitiation && len(msg) == wgInitiationSize, kind == wgResponse && len(msg) == wgResponseSize:
		t.mu.Lock()
		defer t.mu.Unlock()
		binary.LittleEndian.PutUint32(msg[4:], t.underLocked(binary.LittleEndian.Uint32(msg[4:])))
		t.theirs.mark(msg)
		if time.Now().Before(t.until) {
			withCookie(msg, t.cookie)
		}
		if kind == wgInitiation {
			if t.asked != nil {
				// The last was not answered: the endpoint may know the tag no more.
				t.greets = Tag{}
			}
			t.asked, t.baked = append(t.asked[:0], msg...), false
		}
		return t.greets.dress(msg)
	}
	return nil
}

// underLocked is the number that the library's goes under. Under t.mu.
func (t *Tagged) underLocked(number uint32) uint32 {
	for under := number & numberMost; ; under = uint32(between(0, numberMost)) {
		if _, taken := t.numbers[under]; taken {
			continue
		}
		t.numbers[under] = number
		if t.given = append(t.given, under); len(t.given) > numbersKept {
			delete(t.numbers, t.given[0])
			t.given = t.given[1:]
		}
		return under
	}
}

// ofLocked puts the library's number in the place of the one at b. Under t.mu.
func (t *Tagged) ofLocked(b []byte) bool {
	number, ok := t.numbers[binary.LittleEndian.Uint32(b)]
	if ok {
		binary.LittleEndian.PutUint32(b, number)
	}
	return ok
}

// Receive returns b, which came, as the library is to have it, in place, or nil
// for what is not for it; and what is to go to the endpoint at once, if anything
// is: the handshake again, with the cookie that it asked for. The library would
// have waited for five seconds with that.
func (t *Tagged) Receive(b []byte) (msg, again []byte) {
	msg, tag := TakeTag(b)
	if msg == nil {
		return nil, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch msg[0] {
	case wgData:
		if !t.ofLocked(msg[4:]) {
			return nil, nil
		}
	case wgResponse:
		if !t.ours.marked(msg) || !t.ofLocked(msg[8:]) {
			return nil, nil
		}
		t.ours.mark(msg) // over the library's number
		t.greets, t.asked = tag, nil
		t.tag.Store(binary.LittleEndian.Uint32(tag[:]))
	case wgCookieReply:
		if t.asked == nil || t.baked || [4]byte(msg[4:]) != [4]byte(t.asked[4:]) {
			return nil, nil
		}
		cookie, ok := t.theirs.open(msg, t.asked)
		if !ok {
			return nil, nil
		}
		t.cookie, t.until, t.baked = cookie, time.Now().Add(cookieLasts), true
		withCookie(t.asked, cookie)
		return nil, t.greets.dress(t.asked)
	}
	return msg, nil
}

// Again returns the last handshake begun, while no answer has come to it, to go
// once more, as a connection's first: over another path, where the endpoint does
// not answer to the tag. nil where there is none.
func (t *Tagged) Again() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.greets = Tag{}
	if t.asked == nil {
		return nil
	}
	return t.greets.dress(t.asked)
}
