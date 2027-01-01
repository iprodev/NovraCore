// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// Where a decoy arrives the server answers it, and not what it stands for. How far it
// is is measured anew then, in the same try: too near for a decoy, here, and the first
// message goes as it is. A distance that was set is not tried twice.
func TestADecoyThatArrives(t *testing.T) {
	const host = "cdn.novra.test"
	port, ca := fakeCDN(t, "127.0.0.1", host)
	at, err := transport.ParseAddress(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	// On the loopback all of them arrive, however few routers they are to go
	// through.
	known := decoy.NewKnown(decoy.Kept{Roads: map[string]decoy.Road{"127.0.0.0/24": {Far: 20, At: time.Now(), Less: 2}}}, nil, nil)
	ways := transport.CDNWays{Names: []string{"a.example.test", "b.example.test", "c.example.test"}, Known: known, TTL: 5}
	st, err := newCDN(t.Context(), transport.Env{Logger: slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug})), CDN: func() transport.CDNWays { return ways }}, carrier.Direct{},
		cdnOpts(t, map[string]any{"host": host, "server": at.String(), "ca": ca, "hello": map[string]any{"as": "decoy"}}))
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*CDN)
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	if _, _, err := s.behindDecoy(ctx, at, nil); !errors.Is(err, errArrived) {
		t.Errorf("with a distance that was set: %v", err)
	}
	if less := known.Kept().Roads["127.0.0.0/24"].Less; less != 2 || known.Rests() {
		t.Errorf("a distance that was set taught of the one measured: %d fewer", less)
	}

	// Measured, that is found in one try, and it is made as it is then.
	ways.TTL = 0
	conn, _, err := s.behindDecoy(ctx, at, nil)
	if err != nil {
		t.Fatalf("with a distance that is measured: %v", err)
	}
	conn.Close()
	if c, ok := conn.(shownConn); ok || known.Rests() {
		t.Errorf("behind %s, where none is to go; known not to get there: %v", c.name, known.Rests())
	}
	if r := known.Kept().Roads["127.0.0.0/24"]; r.Far != 1 || r.Less != 3 {
		t.Errorf("it is measured to be %d routers away, and the next goes through %d fewer", r.Far, r.Less)
	}
	if left := known.Order(ways.Names); left[0] != "a.example.test" || !known.Left(ways.Names) {
		t.Errorf("the names were blamed: %v", left)
	}
}

// A server that acknowledges all of it and says nothing has the decoy, and not what it stands for,
// as far as can be known. But where it was answered behind one lately it is the line that stands
// still: the decoy is taken to have got nowhere, and the next goes as far.
func TestADecoyThatIsAcknowledgedAndNotAnswered(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	at, err := transport.ParseAddress(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, lately := range []bool{false, true} {
		t.Run(fmt.Sprintf("answered lately %v", lately), func(t *testing.T) {
			t.Parallel()
			road := decoy.Road{Far: 20, At: time.Now(), Less: 2}
			if lately {
				road.Did = time.Now().Add(-5 * time.Hour)
			}
			known := decoy.NewKnown(decoy.Kept{Roads: map[string]decoy.Road{"127.0.0.0/24": road}}, nil, nil)
			silent := 0
			ways := transport.CDNWays{Names: []string{"a.example.test"}, Known: known, Fared: func(string, bool) { silent++ }}
			st, err := newCDN(t.Context(), transport.Env{Logger: slog.New(slog.NewTextHandler(t.Output(), nil)), CDN: func() transport.CDNWays { return ways }}, carrier.Direct{},
				cdnOpts(t, map[string]any{"host": "cdn.novra.test", "server": at.String(), "hello": map[string]any{"as": "decoy"}}))
			if err != nil {
				t.Fatal(err)
			}
			s := st.(*CDN)
			defer s.Close()
			_, _, err = s.behind(t.Context(), at, nil, "a.example.test", ways)
			less, want := known.Kept().Roads["127.0.0.0/24"].Less, 3
			if lately {
				want = 2
			}
			if err == nil || errors.Is(err, errArrived) == lately || less != want || (silent == 1) != lately {
				t.Errorf("%v; the next goes through %d routers fewer, want %d; told %d times that nothing came behind the name", err, less, want, silent)
			}
		})
	}
}

// Where the system was seen to send a decoy itself again the next is inside the message, which
// the server takes as it is meant; with a smaller first message too, and where an earlier TLS
// session is gone on with.
func TestADecoyInsideTheMessage(t *testing.T) {
	const host = "cdn.novra.test"
	port, ca := fakeCDN(t, "127.0.0.1", host)
	at, err := transport.ParseAddress(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	known := decoy.NewKnown(decoy.Kept{Copied: time.Now()}, nil, nil)
	ways := transport.CDNWays{Names: []string{"a.example.test", "b.example.test"}, Known: known}
	var log strings.Builder
	st, err := newCDN(t.Context(), transport.Env{Logger: slog.New(slog.NewTextHandler(&log, nil)), CDN: func() transport.CDNWays { return ways }}, carrier.Direct{},
		cdnOpts(t, map[string]any{"host": host, "server": at.String(), "ca": ca, "hello": map[string]any{"as": "decoy"}}))
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*CDN)
	defer s.Close()
	for i, small := range []bool{false, false, true} {
		s.tls.Small = small
		conn, _, err := s.behindDecoy(t.Context(), at, nil)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		if c, ok := conn.(shownConn); !ok || c.name != "a.example.test" {
			t.Errorf("%d: made behind %q", i, c.name)
		}
		if resumed(conn) != (i > 0) {
			t.Errorf("%d: gone on with an earlier session: %v", i, resumed(conn))
		}
		conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		conn.Read(make([]byte, 1)) // its ticket
		conn.Close()
	}
	if kept := known.Kept(); kept.Ahead.Routers != 1 || len(kept.Roads) != 0 {
		t.Errorf("learned: %+v", kept)
	}
	if !strings.Contains(log.String(), "name=a.example.test routers=1 inside=true") {
		t.Errorf("the log says:\n%s", &log)
	}
}

// A filter that answers a name it stops with a page of its own, and not in TLS,
// says so of the name as one that cuts the connection does: another is shown, each
// once, and a decoy is not taken to have arrived, though what was sent was
// acknowledged.
func TestAPageInTheServersPlace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				go io.Copy(io.Discard, c)
				time.Sleep(300 * time.Millisecond) // all of the first message is there
				c.Write([]byte("HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\nConnection: close\r\n\r\n"))
				time.Sleep(50 * time.Millisecond)
				c.(*net.TCPConn).SetLinger(0) // reset, and not closed
				c.Close()
			}()
		}
	}()
	at, err := transport.ParseAddress(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"a.example.test", "b.example.test", "c.example.test"}
	known := decoy.NewKnown(decoy.Kept{Roads: map[string]decoy.Road{"127.0.0.0/24": {Far: 20, At: time.Now(), Less: 2}}}, nil, nil)
	var fared []string
	ways := transport.CDNWays{Names: names, Known: known, Fared: func(name string, stopped bool) { fared = append(fared, fmt.Sprint(name, " ", stopped)) }}
	for _, form := range []string{"decoy", "oob", "split", "disorder", "records", ""} {
		opts := map[string]any{"host": "cdn.novra.test", "server": at.String(), "fragment": false}
		if form != "" {
			opts["hello"] = map[string]any{"as": form}
		}
		st, err := newCDN(t.Context(), transport.Env{CDN: func() transport.CDNWays { return ways }}, carrier.Direct{}, cdnOpts(t, opts))
		if err != nil {
			t.Fatalf("%q: %v", form, err)
		}
		s := st.(*CDN)
		_, _, err = s.handshake(t.Context(), at, nil)
		if !carrier.NotTLS(err) || !cut(err) || !stopped(err) || errors.Is(err, errArrived) {
			t.Errorf("%q: %v", form, err)
		}
		s.Close()
	}
	if want := []string{"a.example.test true", "b.example.test true", "c.example.test true"}; !slices.Equal(fared, want) {
		t.Errorf("the names fared: %q", fared)
	}
	if road := known.Kept().Roads["127.0.0.0/24"]; road.Less != 2 || known.Rests() || known.Left(names) {
		t.Errorf("learned of the road: %+v, resting %v; a name is left: %v", road, known.Rests(), known.Left(names))
	}
}

// A way over TLS straight to the server goes behind each name in turn as those
// through a CDN do, and says of itself what it is; its options may say that it waits
// for its turn, which is the engine's to see to.
func TestAWayOverTLSBehindADecoy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var made atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			made.Add(1)
			go func() {
				c.Read(make([]byte, 64))
				time.Sleep(100 * time.Millisecond) // what the decoy goes ahead of is sent
				c.(*net.TCPConn).SetLinger(0)
				c.Close()
			}()
		}
	}()
	names := []string{"a.example.test", "b.example.test"}
	known := decoy.NewKnown(decoy.Kept{Straight: &decoy.Kept{Roads: map[string]decoy.Road{"127.0.0.0/24": {Far: 20, At: time.Now(), Less: 2}}}}, nil, nil)
	var fared []string
	ways := transport.CDNWays{Names: names, Known: known.Straight(), Fared: func(name string, stopped bool) { fared = append(fared, fmt.Sprint(name, " ", stopped)) }}
	_, key, _ := noise.GenerateKey()
	raw, _ := json.Marshal(map[string]any{"server": ln.Addr().String(), "name": "a-server.novra.test", "server_key": noise.FormatKey(key), "hello": map[string]any{"as": "decoy"}, "waits": true})
	st, err := newTLS(t.Context(), transport.Env{CDN: func() transport.CDNWays { return ways }}, carrier.Direct{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l, err := st.(*TLS).dial(t.Context())
	if l != nil || !cut(err) || !strings.Contains(err.Error(), "session tls: TLS at 127.0.0.1:") {
		t.Errorf("a way that is cut each time: %v", err)
	}
	if want := []string{"a.example.test true", "b.example.test true"}; made.Load() != 2 || !slices.Equal(fared, want) || known.Left(names) {
		t.Errorf("%d connections, the names fared %q, one is left: %v", made.Load(), fared, known.Left(names))
	}
}
