// SPDX-License-Identifier: AGPL-3.0-or-later

// Package noise secures a byte stream with the Noise protocol. The client
// knows the server's static public key in advance, so only a client holding
// that key can complete a handshake, and the server is authenticated.
//
// Two handshakes are spoken. A user's client proves its own key too:
// Noise_IK_25519_ChaChaPoly_BLAKE2s with the prologue "novra/2", the
// client's static key sent, encrypted, in the first message, so that the
// server knows which user it is before it answers. Links made before users
// existed carry no user key and speak Noise_NK_25519_ChaChaPoly_BLAKE2s
// with the prologue "novra/1". The server tells the two apart by the length
// of the first message.
//
// A user's client may offer the server features in its first message (one
// byte of flags); the server answers with those it takes, after the
// refusal byte of its own message. A server that knows of none ignores the
// offer, and a client that offered none is answered as before. After the
// flags the client may name the device it runs on (DeviceSize bytes), so
// that a server can count a user's devices; a server that does not count
// them reads past it. And after that there may be more, for a server that
// said that it reads it (Early).
//
// Every Noise message travels with a two-byte big-endian length prefix.
//
// The handshake is always sealed with ChaCha20-Poly1305. What comes after it is sealed with
// AES-256-GCM where both ends said in it that their processors do that themselves (AES), as
// Noise has it for that cipher, with the keys that the handshake made.
package noise

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// KeySize is the size of private and public keys.
const KeySize = 32

// Prologues bind a handshake to a protocol; both ends must use the same one.
const (
	// PrologueNovra is the handshake without a user key (NK).
	PrologueNovra = "novra/1"
	// PrologueUsers is the handshake with the user's key (IK).
	PrologueUsers = "novra/2"
)

// The lengths of a first message. NK's is an ephemeral key and the tag of
// an empty payload; IK's adds the client's static key and its tag. A first
// message carries at most the features offered (one byte); up to
// maxFirstPayload bytes are let in for what may come.
const (
	firstNK         = 32 + 16
	firstIK         = 32 + 48 + 16
	maxFirstPayload = 160
)

// Features are what the two ends of a user's handshake agree to speak
// beyond the session itself: flags, one bit each. The first eight are a byte
// of their own in the messages; the others are in a second one, which is the
// last of the first message, and behind the first one in the answer to it. One
// that knows of none of them reads past it.
type Features uint16

// Features.
const (
	// Times: with Ways, an acknowledgement says when what it tells of came, by the clock
	// of the end that says it (see the session package). (The flag was that of the first
	// version of sessions that outlive their way, in core v0.32.0 alone.)
	Times Features = 1 << 0
	// Ways: the session outlives the connection that carries it, is taken
	// up again over another, and can be carried by several at once (see
	// the session package).
	Ways Features = 1 << 1
	// Leave: with Ways, either end may let one of a session's ways go
	// without losing what it carries: it says so on the way, the far end
	// answers, and the one that asked closes it (see the session
	// package). A client renews its ways so, now and then.
	Leave Features = 1 << 2
	// Pad: with Ways, either end may put pad frames on its ways, which
	// the far end reads and throws away: what the session's first
	// writes, and the handshakes of the connections it carries, would
	// show of their sizes is blurred (see the session package).
	Pad Features = 1 << 3
	// Fill: with Ways, the client may ask the server to fill a way, to see
	// that it carries more than the first bytes a network lets through; and
	// may say of a way it adds that it comes in place of the one that
	// carried the session (see the session package).
	Fill Features = 1 << 4
	// FillMore: with Fill, the server fills a way with more than 64 KiB where
	// so much is asked for, up to four times that.
	FillMore Features = 1 << 5
	// Short: with Ways, a connection may be one of many short ones that a session's
	// way is made of, each with a share of what it carries (see package short).
	Short Features = 1 << 6
	// Early: with Short, the first message of a short connection may come with what opens
	// what it is made in, a WebSocket's request, and with it what the connection is
	// (see the session package).
	Early Features = 1 << 7
	// AES: what comes after the handshake is sealed with AES-256-GCM. To be offered where
	// the processor does that itself alone (FastAES).
	AES Features = 1 << 8
	// SmallFirst: the server takes first packets of QUIC's of less than 1200 bytes, over this way
	// (see the session package). The client may begin so the next time.
	SmallFirst Features = 1 << 9
)

// MoreSize is how long what goes with a first message behind the device's name is, if
// anything does (Begin).
const MoreSize = 27

// Refusal is what a server answers a user it knows but does not let in, in
// the first byte of its handshake message's payload. Admitted (0) lets the
// user in.
type Refusal byte

// Refusals.
const (
	Admitted       Refusal = 0
	Expired        Refusal = 1 // the user's time has run out
	UsedUp         Refusal = 2 // the traffic the user was given is used up
	Disabled       Refusal = 3 // the user has been turned off
	TooManyDevices Refusal = 4 // as many of the user's devices are connected as may be
	DeviceBlocked  Refusal = 5 // this device of the user's has been turned away
)

// DeviceSize is the size of a device's name in a first message.
const DeviceSize = 16

func (r Refusal) String() string {
	switch r {
	case Admitted:
		return "admitted"
	case Expired:
		return "this user's time has run out"
	case UsedUp:
		return "the traffic this user was given is used up"
	case Disabled:
		return "this user has been turned off"
	case TooManyDevices:
		return "as many of this user's devices are connected as may be"
	case DeviceBlocked:
		return "this device has been blocked for this user"
	}
	return fmt.Sprintf("refused for a reason this version does not know (%d)", byte(r))
}

// RefusedError is returned to a client that the server knew and turned
// away.
type RefusedError struct{ Reason Refusal }

func (e *RefusedError) Error() string { return "noise: the server refused: " + e.Reason.String() }

// ErrNotHandshake is returned by Accept when what arrived is not a
// handshake the server takes: something else entirely, a handshake made
// for another key, or one from a user it does not know. Nothing has been
// sent back.
var ErrNotHandshake = errors.New("noise: not a handshake for this server")

// maxPlaintext is the largest plaintext per Noise message. Messages are
// limited to 65535 bytes.
const maxPlaintext = 4096

var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// ErrBadKey is returned for keys that are not 32 bytes of hex.
var ErrBadKey = errors.New("noise: key must be 64 hexadecimal characters")

// GenerateKey returns a new private key and its public key.
func GenerateKey() (private, public []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// PublicKey returns the public key for a private key.
func PublicKey(private []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, ErrBadKey
	}
	return k.PublicKey().Bytes(), nil
}

// ParseKey decodes a key written by FormatKey.
func ParseKey(s string) ([]byte, error) {
	k, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != KeySize {
		return nil, ErrBadKey
	}
	return k, nil
}

// FormatKey encodes a key as lowercase hex.
func FormatKey(k []byte) string { return hex.EncodeToString(k) }

// Conn is an established Noise channel over a byte stream.
type Conn struct {
	took time.Duration // how soon the server answered the client's handshake
	rw   io.ReadWriteCloser
	send *box
	recv *box

	rmu     sync.Mutex
	in      messages
	pending []byte // decrypted bytes not yet returned by Read

	wmu sync.Mutex
	// While corked, what is written is held, to go in one piece: when
	// the cork ends, or when corkMax bytes are held. werr is a failure
	// of a write made when the cork ended, said by the next Write.
	corked bool
	corkN  uint64 // which cork is on: a later one outlasts an earlier one's end
	held   []byte
	werr   error
}

func newConn(rw io.ReadWriteCloser, send, recv *noise.CipherState, agreed Features) *Conn {
	c := &Conn{rw: rw, send: newBox(send, agreed&AES != 0), recv: newBox(recv, agreed&AES != 0)}
	c.in.r = rw
	return c
}

// corkMax is the most a cork holds before it lets what it holds go.
const corkMax = 16 << 10

// Took is how soon the server answered the client's handshake: a round trip; 0 at the
// server's end.
func (c *Conn) Took() time.Duration { return c.took }

// Cork holds what is written next until one more write comes, or for d,
// so that the two go in one piece: the first things said on the channel,
// written one after another (a hello and the frames after it), go as a web
// page's request does, and not as small messages one after another. The
// second write is not held: what it says (a ping, say) goes at once.
func (c *Conn) Cork(d time.Duration) {
	if d <= 0 {
		return
	}
	c.wmu.Lock()
	c.corked = true
	c.corkN++
	n := c.corkN
	c.wmu.Unlock()
	time.AfterFunc(d, func() {
		c.wmu.Lock()
		defer c.wmu.Unlock()
		if c.corkN == n {
			c.uncorkLocked()
		}
	})
}

// Uncork ends the cork there is: what is held goes now, and what comes after as it does.
func (c *Conn) Uncork() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.uncorkLocked()
}

// uncorkLocked ends the cork, sending what it held. Under c.wmu.
func (c *Conn) uncorkLocked() {
	if !c.corked {
		return
	}
	c.corked = false
	if len(c.held) > 0 && c.werr == nil {
		c.werr = c.sealLocked(c.held)
	}
	c.held = nil
}

// Client runs the initiator side of the handshake without a user key (NK)
// over rw: the handshake of links made before users existed.
func Client(rw io.ReadWriteCloser, serverPublic []byte) (*Conn, error) {
	if len(serverPublic) != KeySize {
		return nil, ErrBadKey
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cipherSuite,
		Pattern:     noise.HandshakeNK,
		Initiator:   true,
		Prologue:    []byte(PrologueNovra),
		PeerStatic:  serverPublic,
	})
	if err != nil {
		return nil, err
	}
	msg, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(rw, msg); err != nil {
		return nil, err
	}
	msg, err = readFrame(rw)
	if err != nil {
		return nil, err
	}
	payload, toServer, toClient, err := hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, fmt.Errorf("noise: handshake: %w", err)
	}
	if len(payload) != 0 {
		return nil, errors.New("noise: unexpected handshake payload")
	}
	return newConn(rw, toServer, toClient, 0), nil
}

// ClientUser runs the initiator side of the handshake with the user's key
// (IK) over rw. A server that knows the user but does not let them in
// answers with a *RefusedError.
func ClientUser(rw io.ReadWriteCloser, serverPublic, userPrivate []byte) (*Conn, error) {
	conn, _, err := ClientOffering(rw, serverPublic, userPrivate, 0)
	return conn, err
}

// ClientOffering is ClientUser offering the server features, and returns
// those the server agreed to: none from a server that knows of none.
func ClientOffering(rw io.ReadWriteCloser, serverPublic, userPrivate []byte, offer Features) (*Conn, Features, error) {
	return ClientFrom(rw, serverPublic, userPrivate, offer, nil)
}

// ClientFrom is ClientOffering from the device named device (DeviceSize
// bytes; nil names none).
func ClientFrom(rw io.ReadWriteCloser, serverPublic, userPrivate []byte, offer Features, device []byte) (*Conn, Features, error) {
	b, err := Begin(serverPublic, userPrivate, offer, device, nil)
	if err != nil {
		return nil, 0, err
	}
	if _, err := rw.Write(b.First); err != nil {
		return nil, 0, err
	}
	return b.Finish(rw, time.Now())
}

// Begun is a client's handshake of which the first message is there, First, as it goes on
// the stream, to be sent by its caller: with something of its own, it may be.
type Begun struct {
	First []byte
	hs    *noise.HandshakeState
	offer Features
}

// Begin begins ClientFrom's handshake. more, if given, is MoreSize bytes that go with the
// first message, behind the device's name, for the server to read (AcceptMore): sealed for
// it, but with nothing that says that it is not one sent before.
func Begin(serverPublic, userPrivate []byte, offer Features, device, more []byte) (*Begun, error) {
	if device != nil && len(device) != DeviceSize || device == nil && more != nil {
		return nil, fmt.Errorf("noise: a device is named in %d bytes", DeviceSize)
	}
	if more != nil && len(more) != MoreSize {
		return nil, fmt.Errorf("noise: no more than %d bytes go with the first message", MoreSize)
	}
	if device == nil {
		offer &= 0xff // there is no room for the others
	}
	if len(serverPublic) != KeySize {
		return nil, ErrBadKey
	}
	userPublic, err := PublicKey(userPrivate)
	if err != nil {
		return nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		Prologue:      []byte(PrologueUsers),
		StaticKeypair: noise.DHKey{Private: userPrivate, Public: userPublic},
		PeerStatic:    serverPublic,
	})
	if err != nil {
		return nil, err
	}
	var first []byte
	if offer != 0 || device != nil {
		first = append(append([]byte{byte(offer)}, device...), more...)
		if offer > 0xff {
			first = append(first, byte(offer>>8))
		}
	}
	msg, _, _, err := hs.WriteMessage(nil, first)
	if err != nil {
		return nil, err
	}
	b := &Begun{hs: hs, offer: offer}
	b.First, err = framed(msg)
	return b, err
}

// Finish ends the handshake with the server's answer, read from rw, which the channel goes
// over from then on; asked is when the first message went.
func (b *Begun) Finish(rw io.ReadWriteCloser, asked time.Time) (*Conn, Features, error) {
	msg, err := readFrame(rw)
	if err != nil {
		return nil, 0, err
	}
	took := time.Since(asked)
	payload, toServer, toClient, err := b.hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, 0, fmt.Errorf("noise: handshake: %w", err)
	}
	if len(payload) == 0 {
		return nil, 0, errors.New("noise: the server's answer says nothing")
	}
	if r := Refusal(payload[0]); r != Admitted {
		return nil, 0, &RefusedError{Reason: r}
	}
	var agreed Features
	if len(payload) > 1 {
		agreed = Features(payload[1])
	}
	if len(payload) > 2 {
		agreed |= Features(payload[2]) << 8
	}
	agreed &= b.offer
	c := newConn(rw, toServer, toClient, agreed)
	c.took = took
	return c, agreed, nil
}

// Admit decides whether a client may open a session. user is the client's
// static public key, or nil for a client that has none (the handshake of
// links made before users existed); device is the device it names, nil if
// none. known false means the server answers nothing; known true with a
// refusal sends the refusal back.
type Admit func(user, device []byte) (reason Refusal, known bool)

// Accept runs the responder side of either handshake over rw and returns
// the client's static public key, nil for a client without one. Before it
// reads a whole first message it checks its length, so that a stream
// carrying something else is turned away at once (with ErrNotHandshake)
// rather than waited on.
func Accept(rw io.ReadWriteCloser, private []byte, admit Admit) (*Conn, []byte, error) {
	conn, user, _, err := AcceptOffering(rw, private, admit, 0)
	return conn, user, err
}

// AcceptOffering is Accept for a server that takes the features in offer,
// and returns those agreed with the client: the ones both offered.
func AcceptOffering(rw io.ReadWriteCloser, private []byte, admit Admit, offer Features) (*Conn, []byte, Features, error) {
	conn, user, agreed, _, err := AcceptMore(rw, private, admit, offer)
	return conn, user, agreed, err
}

// AcceptMore is AcceptOffering, and returns what came with the client's first message behind
// its device's name too (Begin): it may have been sent before, by whoever saw it go.
func AcceptMore(rw io.ReadWriteCloser, private []byte, admit Admit, offer Features) (conn *Conn, user []byte, agreed Features, more []byte, err error) {
	public, err := PublicKey(private)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return nil, nil, 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	pattern, prologue := noise.HandshakeIK, PrologueUsers
	switch {
	case n == firstNK:
		pattern, prologue = noise.HandshakeNK, PrologueNovra
	case n >= firstIK && n <= firstIK+maxFirstPayload:
	default:
		return nil, nil, 0, nil, ErrNotHandshake
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(rw, msg); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, nil, 0, nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       pattern,
		Initiator:     false,
		Prologue:      []byte(prologue),
		StaticKeypair: noise.DHKey{Private: private, Public: public},
	})
	if err != nil {
		return nil, nil, 0, nil, err
	}
	first, _, _, err := hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, nil, 0, nil, ErrNotHandshake
	}
	var device []byte
	var offered Features
	second := false
	if pattern.Name == noise.HandshakeIK.Name {
		user = hs.PeerStatic()
		if len(first) > 0 {
			offered = Features(first[0])
		}
		if len(first) >= 1+DeviceSize {
			device, more = first[1:1+DeviceSize], first[1+DeviceSize:]
		}
		if n := len(more); n == 1 || n == MoreSize+1 {
			offered |= Features(more[n-1]) << 8
			more, second = more[:n-1], true
		}
	}
	reason, known := admit(user, device)
	if !known || (user == nil && reason != Admitted) {
		// A client without a key learns nothing either way: the old
		// handshake has no room for a reason.
		return nil, user, 0, nil, ErrNotHandshake
	}
	var payload []byte
	if user != nil {
		payload = []byte{byte(reason)}
		if len(first) > 0 {
			// The client offered: it is told what is taken, if only
			// that nothing is.
			agreed = offered & offer
			payload = append(payload, byte(agreed))
			if second {
				payload = append(payload, byte(agreed>>8))
			}
		}
	}
	msg, toServer, toClient, err := hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, user, 0, nil, err
	}
	if err := writeFrame(rw, msg); err != nil {
		return nil, user, 0, nil, err
	}
	if reason != Admitted {
		return nil, user, 0, nil, &RefusedError{Reason: reason}
	}
	return newConn(rw, toClient, toServer, agreed), user, agreed, more, nil
}

// Read returns decrypted bytes.
func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.pending) == 0 {
		msg, err := c.in.next()
		if err != nil {
			return 0, err
		}
		nonce, err := c.recv.next()
		if err == nil {
			c.pending, err = c.recv.Open(msg[:0], nonce, msg, nil)
		}
		if err != nil {
			return 0, fmt.Errorf("noise: %w", err)
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// Write encrypts p in messages of at most maxPlaintext bytes, all of them
// written to the stream at once: a TLS stream below sends them in records
// of its own size, not one small record for each.
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.werr != nil {
		return 0, c.werr
	}
	if c.corked {
		if len(c.held) == 0 && len(p) < corkMax {
			c.held = append(c.held, p...)
			return len(p), nil
		}
		held := c.held
		c.corked, c.held = false, nil
		if c.werr = c.sealLocked(held, p); c.werr != nil {
			return 0, c.werr
		}
		return len(p), nil
	}
	if err := c.sealLocked(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// owner is a stream that may be given what it is to write for its own, to be changed on its
// way: it copies nothing then.
type owner interface{ WriteOwn(p []byte) (int, error) }

// sealLocked encrypts each of parts by itself, and writes them in one piece: the first can
// be read before all of the next is there, which a network may stop on its way. Under c.wmu.
func (c *Conn) sealLocked(parts ...[]byte) error {
	size := 0
	for _, p := range parts {
		size += len(p) + (len(p)/maxPlaintext+1)*(2+16)
	}
	pool := &largeWrites
	if size <= smallWrite {
		pool = &smallWrites
	}
	b := pool.Get().(*[]byte)
	defer pool.Put(b)
	out := (*b)[:0]
	for _, rest := range parts {
		for len(rest) > 0 {
			n := min(len(rest), maxPlaintext)
			nonce, err := c.send.next()
			if err != nil {
				return err
			}
			out = binary.BigEndian.AppendUint16(out, uint16(n+c.send.Overhead()))
			out = c.send.Seal(out, nonce, rest[:n], nil)
			rest = rest[n:]
		}
	}
	var err error
	if o, ok := c.rw.(owner); ok {
		_, err = o.WriteOwn(out)
	} else {
		_, err = c.rw.Write(out)
	}
	return err
}

// Close closes the underlying stream.
func (c *Conn) Close() error { return c.rw.Close() }

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return msg, nil
}

func writeFrame(w io.Writer, msg []byte) error {
	frame, err := framed(msg)
	if err == nil {
		_, err = w.Write(frame)
	}
	return err
}

// framed is msg as it goes on the stream, with its length ahead.
func framed(msg []byte) ([]byte, error) {
	if len(msg) > 0xffff {
		return nil, errors.New("noise: message too long")
	}
	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame, uint16(len(msg)))
	copy(frame[2:], msg)
	return frame, nil
}
