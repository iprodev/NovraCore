// SPDX-License-Identifier: AGPL-3.0-or-later

package noise

import (
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type result struct {
	c    *Conn
	user []byte
	err  error
}

// handshake runs dial as the client and Accept as the server over a pipe.
func handshake(t *testing.T, serverPriv []byte, admit Admit, dial func(net.Conn) (*Conn, error)) (*Conn, result, error) {
	t.Helper()
	a, b := net.Pipe()
	srv := make(chan result, 1)
	go func() {
		c, user, err := Accept(b, serverPriv, admit)
		if err != nil {
			b.Close()
		}
		srv <- result{c, user, err}
	}()
	cli, cerr := dial(a)
	if cerr != nil {
		a.Close()
	}
	return cli, <-srv, cerr
}

func everyone(user, _ []byte) (Refusal, bool) { return Admitted, true }

func traffic(t *testing.T, cli, srv *Conn) {
	t.Helper()
	big := bytes.Repeat([]byte("0123456789"), 2000) // several Noise messages
	go func() {
		cli.Write(big)
		cli.Write([]byte("end"))
	}()
	got := make([]byte, len(big)+3)
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:len(big)], big) || string(got[len(big):]) != "end" {
		t.Fatal("server received different bytes")
	}
	go srv.Write([]byte("reply"))
	reply := make([]byte, 5)
	if _, err := io.ReadFull(cli, reply); err != nil || string(reply) != "reply" {
		t.Fatalf("client got %q, %v", reply, err)
	}
}

func TestWithoutAUserKey(t *testing.T) {
	priv, pub, _ := GenerateKey()
	var asked [][]byte
	admit := func(user, _ []byte) (Refusal, bool) { asked = append(asked, user); return Admitted, true }
	cli, srv, cerr := handshake(t, priv, admit, func(c net.Conn) (*Conn, error) { return Client(c, pub) })
	if cerr != nil || srv.err != nil {
		t.Fatalf("handshake: client %v, server %v", cerr, srv.err)
	}
	defer cli.Close()
	if srv.user != nil || len(asked) != 1 || asked[0] != nil {
		t.Fatalf("a client without a key was taken for %x (asked about %x)", srv.user, asked)
	}
	traffic(t, cli, srv.c)
}

func TestWithAUserKey(t *testing.T) {
	priv, pub, _ := GenerateKey()
	userPriv, userPub, _ := GenerateKey()
	cli, srv, cerr := handshake(t, priv, everyone, func(c net.Conn) (*Conn, error) { return ClientUser(c, pub, userPriv) })
	if cerr != nil || srv.err != nil {
		t.Fatalf("handshake: client %v, server %v", cerr, srv.err)
	}
	defer cli.Close()
	if !bytes.Equal(srv.user, userPub) {
		t.Fatalf("the server saw the user as %x, want %x", srv.user, userPub)
	}
	traffic(t, cli, srv.c)
}

func TestWhoIsTurnedAway(t *testing.T) {
	priv, pub, _ := GenerateKey()
	userPriv, userPub, _ := GenerateKey()
	_, otherPub, _ := GenerateKey()
	only := func(want []byte, reason Refusal) Admit {
		return func(user, _ []byte) (Refusal, bool) {
			if user == nil || !bytes.Equal(user, want) {
				return Admitted, false
			}
			return reason, true
		}
	}
	asUser := func(server []byte) func(net.Conn) (*Conn, error) {
		return func(c net.Conn) (*Conn, error) { return ClientUser(c, server, userPriv) }
	}

	// A user the server knows but does not let in is told why.
	for _, r := range []Refusal{Expired, UsedUp, Disabled} {
		_, srv, cerr := handshake(t, priv, only(userPub, r), asUser(pub))
		var refused *RefusedError
		if !errors.As(cerr, &refused) || refused.Reason != r {
			t.Errorf("%v: client got %v", r, cerr)
		}
		if !errors.As(srv.err, &refused) || refused.Reason != r || !bytes.Equal(srv.user, userPub) {
			t.Errorf("%v: server got %v for %x", r, srv.err, srv.user)
		}
	}

	// A user it does not know, a client without a key where none is let
	// in, and a client with another server's key hear nothing.
	cases := []struct {
		name  string
		admit Admit
		dial  func(net.Conn) (*Conn, error)
	}{
		{"unknown user", only(otherPub, Admitted), asUser(pub)},
		{"no key", only(userPub, Admitted), func(c net.Conn) (*Conn, error) { return Client(c, pub) }},
		{"no key, refused", func(_, _ []byte) (Refusal, bool) { return Disabled, true }, func(c net.Conn) (*Conn, error) { return Client(c, pub) }},
		{"another server's key", everyone, asUser(otherPub)},
		{"another server's key, no user", everyone, func(c net.Conn) (*Conn, error) { return Client(c, otherPub) }},
	}
	for _, c := range cases {
		_, srv, cerr := handshake(t, priv, c.admit, c.dial)
		if cerr == nil || !errors.Is(srv.err, ErrNotHandshake) {
			t.Errorf("%s: client %v, server %v", c.name, cerr, srv.err)
		}
		var refused *RefusedError
		if errors.As(cerr, &refused) {
			t.Errorf("%s: the client was told %v", c.name, refused)
		}
	}
}

// countingReader counts what is read through it.
type countingReader struct {
	io.ReadWriteCloser
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	c.n += n
	return n, err
}

func TestSomethingElseIsTurnedAwayAtOnce(t *testing.T) {
	priv, _, _ := GenerateKey()
	for _, first := range []string{"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "\x00\x10short"} {
		a, b := net.Pipe()
		go func() { a.Write([]byte(first)) }()
		r := &countingReader{ReadWriteCloser: b}
		_, _, err := Accept(r, priv, everyone)
		if !errors.Is(err, ErrNotHandshake) || r.n != 2 {
			t.Errorf("%q: %v after reading %d bytes", first[:4], err, r.n)
		}
		a.Close()
		b.Close()
	}
}

func TestKeys(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKey("  " + FormatKey(priv) + "\n")
	if err != nil || !bytes.Equal(parsed, priv) {
		t.Fatalf("ParseKey round trip: %v", err)
	}
	if again, _ := PublicKey(priv); !bytes.Equal(again, pub) {
		t.Error("PublicKey does not match GenerateKey")
	}
	for _, bad := range []string{"", "zz", FormatKey(priv[:31])} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrBadKey) {
			t.Errorf("ParseKey(%q) error = %v", bad, err)
		}
	}
}

// Features are agreed when both ends offer them; an end that offers none
// speaks as before, to an end that does.
func TestFeatures(t *testing.T) {
	serverPriv, serverPub, _ := GenerateKey()
	userPriv, _, _ := GenerateKey()
	for _, c := range []struct {
		name          string
		client, serve Features
		want          Features
	}{
		{"both", Ways | Times, Ways | Times, Ways | Times},
		{"an older client", Ways, Ways | Times, Ways},
		{"an older server", Ways | Times, Ways, Ways},
		{"neither", 0, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			type accepted struct {
				conn   *Conn
				agreed Features
				err    error
			}
			done := make(chan accepted, 1)
			go func() {
				conn, _, agreed, err := AcceptOffering(b, serverPriv, everyone, c.serve)
				done <- accepted{conn, agreed, err}
			}()
			cli, agreed, err := ClientOffering(a, serverPub, userPriv, c.client)
			if err != nil {
				t.Fatal(err)
			}
			srv := <-done
			if srv.err != nil {
				t.Fatal(srv.err)
			}
			if agreed != c.want || srv.agreed != c.want {
				t.Errorf("agreed %d (client) and %d (server), want %d", agreed, srv.agreed, c.want)
			}
			traffic(t, cli, srv.conn)
		})
	}
}

// A client names its device; the server is told it with the user, and a
// server that reads only the flags is not put out by it. A refusal for
// too many devices reaches the client.
func TestADevice(t *testing.T) {
	serverPriv, serverPub, _ := GenerateKey()
	userPriv, _, _ := GenerateKey()
	device := []byte("0123456789abcdef")
	for _, c := range []struct {
		name   string
		device []byte
		refuse bool
	}{{"named", device, false}, {"unnamed", nil, false}, {"one too many", device, true}} {
		t.Run(c.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			var told []byte
			admit := func(user, dev []byte) (Refusal, bool) {
				told = append([]byte(nil), dev...)
				if c.refuse {
					return TooManyDevices, true
				}
				return Admitted, true
			}
			done := make(chan error, 1)
			var srv *Conn
			var agreed Features
			go func() {
				var err error
				srv, _, agreed, err = AcceptOffering(b, serverPriv, admit, Ways)
				done <- err
			}()
			cli, got, err := ClientFrom(a, serverPub, userPriv, Ways, c.device)
			serr := <-done
			if c.refuse {
				var refused *RefusedError
				if !errors.As(err, &refused) || refused.Reason != TooManyDevices || !strings.Contains(err.Error(), "devices") {
					t.Fatalf("a refusal for too many devices: %v", err)
				}
				return
			}
			if err != nil || serr != nil {
				t.Fatal(err, serr)
			}
			if string(told) != string(c.device) || got != Ways || agreed != Ways {
				t.Fatalf("the server was told %q, agreed %d/%d", told, got, agreed)
			}
			traffic(t, cli, srv)
		})
	}
	if _, _, err := ClientFrom(nil, serverPub, userPriv, 0, []byte("short")); err == nil {
		t.Error("a device named in too few bytes")
	}
}

// writes records each Write to the stream below, and passes it on.
type writes struct {
	io.ReadWriteCloser
	mu    sync.Mutex
	sizes []int
}

func (w *writes) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.sizes = append(w.sizes, len(p))
	w.mu.Unlock()
	return w.ReadWriteCloser.Write(p)
}

func (w *writes) seen() []int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.sizes)
}

// What is written goes below in one piece: many Noise messages in one
// write, and, corked, the first write with the next.
func TestWritesInOnePiece(t *testing.T) {
	priv, pub, _ := GenerateKey()
	a, b := net.Pipe()
	below := &writes{ReadWriteCloser: a}
	srv := make(chan *Conn, 1)
	go func() {
		c, _, err := Accept(b, priv, everyone)
		if err != nil {
			t.Error(err)
		}
		srv <- c
	}()
	cli, err := Client(below, pub)
	if err != nil {
		t.Fatal(err)
	}
	s := <-srv
	got := make(chan []byte, 1)
	read := func(n int) {
		buf := make([]byte, n)
		if _, err := io.ReadFull(s, buf); err != nil {
			t.Error(err)
		}
		got <- buf
	}
	start := len(below.seen())

	// Many messages, one write.
	big := bytes.Repeat([]byte("n"), 3*maxPlaintext+100)
	go read(len(big))
	if _, err := cli.Write(big); err != nil {
		t.Fatal(err)
	}
	if b := <-got; !bytes.Equal(b, big) {
		t.Fatal("other bytes arrived")
	}
	if w := below.seen()[start:]; len(w) != 1 {
		t.Fatalf("writes below of %d bytes: %v", len(big), w)
	}

	// Corked: the first write waits for the second, and both go as one.
	start = len(below.seen())
	cli.Cork(time.Second)
	go read(8)
	cli.Write([]byte("hello"))
	if w := below.seen()[start:]; len(w) != 0 {
		t.Fatalf("the first write went at once: %v", w)
	}
	cli.Write([]byte("abc"))
	if b := <-got; string(b) != "helloabc" {
		t.Fatalf("got %q", b)
	}
	if w := below.seen()[start:]; len(w) != 1 {
		t.Fatalf("the two writes went as %v", w)
	}
	// Then writes go at once.
	go read(3)
	cli.Write([]byte("xyz"))
	if b := <-got; string(b) != "xyz" {
		t.Fatalf("got %q", b)
	}

	// Corked, and nothing more written: it goes when the cork ends.
	cli.Cork(30 * time.Millisecond)
	go read(4)
	began := time.Now()
	cli.Write([]byte("lone"))
	if b := <-got; string(b) != "lone" || time.Since(began) < 25*time.Millisecond {
		t.Fatalf("got %q after %v", b, time.Since(began))
	}
}

// stopped passes on only the first of what is written to it once most is set, and drops the
// rest without a word, as a network that stops a connection after so much.
type stopped struct {
	io.ReadWriteCloser
	mu   sync.Mutex
	most int // -1: all of it
}

func (s *stopped) after(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.most = n
}

func (s *stopped) Write(p []byte) (int, error) {
	s.mu.Lock()
	n := len(p)
	if s.most >= 0 {
		n = min(n, s.most)
		s.most -= n
	}
	s.mu.Unlock()
	if n > 0 {
		if _, err := s.ReadWriteCloser.Write(p[:n]); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// The first thing said goes in one piece with the next, but can be read though the network
// stops the next on its way: a client knows of a welcome that much came with, and does not
// wait for all of it.
func TestTheFirstOfAPieceIsReadByItself(t *testing.T) {
	priv, pub, _ := GenerateKey()
	a, b := net.Pipe()
	below := &stopped{ReadWriteCloser: a, most: -1}
	srv := make(chan *Conn, 1)
	go func() {
		c, _, err := Accept(b, priv, everyone)
		if err != nil {
			t.Error(err)
		}
		srv <- c
	}()
	cli, err := Client(below, pub)
	if err != nil {
		t.Fatal(err)
	}
	s := <-srv
	below.after(4 << 10)
	cli.Cork(time.Second)
	go func() {
		cli.Write([]byte("welcome"))
		cli.Write(make([]byte, 15<<10))
	}()
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 7)
	if _, err := io.ReadFull(s, got); err != nil || string(got) != "welcome" {
		t.Errorf("read %q, %v", got, err)
	}
}

// What a client has its first message take along comes to the server, sealed: from one that
// begins its handshake before there is a stream to have it on. The same message again is
// opened again, as nothing in it says that it was there before.
func TestTheFirstMessageTakesMoreAlong(t *testing.T) {
	serverPriv, serverPub, _ := GenerateKey()
	userPriv, userPub, _ := GenerateKey()
	device, more := bytes.Repeat([]byte{7}, DeviceSize), []byte("what the connection is")
	b, err := Begin(serverPub, userPriv, Ways|Early, device, more)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b.First, more) || bytes.Contains(b.First, userPub) {
		t.Fatal("the first message shows what it has")
	}
	for again := range 2 {
		cli, srv := net.Pipe()
		type accepted struct {
			conn   *Conn
			more   []byte
			agreed Features
			err    error
		}
		done := make(chan accepted, 1)
		go func() {
			// The first message came by another way than the stream.
			conn, user, agreed, more, err := AcceptMore(struct {
				io.Reader
				io.WriteCloser
			}{io.MultiReader(bytes.NewReader(b.First), srv), srv}, serverPriv, everyone, Ways|Early|Short)
			if err == nil && !bytes.Equal(user, userPub) {
				err = errors.New("another user")
			}
			done <- accepted{conn, more, agreed, err}
		}()
		if again > 0 {
			io.ReadFull(cli, make([]byte, 2)) // whoever sent it again has no use for the answer
			cli.Close()
			if a := <-done; a.err == nil && !bytes.Equal(a.more, more) {
				t.Fatalf("again it has %q", a.more)
			}
			continue
		}
		conn, agreed, err := b.Finish(cli, time.Now())
		a := <-done
		if err != nil || a.err != nil {
			t.Fatal(err, a.err)
		}
		if agreed != Ways|Early || a.agreed != agreed || !bytes.Equal(a.more, more) {
			t.Fatalf("agreed on %b and %b; it had %q", agreed, a.agreed, a.more)
		}
		traffic(t, conn, a.conn)
	}
	if _, err := Begin(serverPub, userPriv, 0, device, make([]byte, maxFirstPayload-DeviceSize)); err == nil {
		t.Error("more than there is room for goes along")
	}
	if _, err := Begin(serverPub, userPriv, 0, nil, more); err == nil {
		t.Error("it goes along where no device is named")
	}
}
