// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// between is what passes on TLS connections as they are, and sees how each begins: whether
// its hello says a ticket, and how many bytes the server's answer to it is.
type between struct {
	addr string
	to   atomic.Value // where they go now

	mu     sync.Mutex
	begins []beginningOf
}

type beginningOf struct {
	ticket bool
	answer int
}

func startBetween(t *testing.T, to string) *between {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &between{addr: ln.Addr().String()}
	b.to.Store(to)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.pass(c)
		}
	}()
	return b
}

func (b *between) pass(near net.Conn) {
	defer near.Close()
	far, err := net.Dial("tcp", b.to.Load().(string))
	if err != nil {
		return
	}
	defer far.Close()
	b.mu.Lock()
	n := len(b.begins)
	b.begins = append(b.begins, beginningOf{})
	b.mu.Unlock()
	// The hello, till TLS has read it whole.
	said := &keeping{Conn: near}
	hello := make(chan []uint16, 1)
	quiet := &silent{said}
	tls.Server(quiet, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		hello <- h.Extensions
		return nil, io.EOF
	}}).Handshake()
	select {
	case of := <-hello:
		b.mu.Lock()
		b.begins[n].ticket = slices.Contains(of, 41) // pre_shared_key
		b.mu.Unlock()
	default:
		return
	}
	far.Write(said.read)
	go func() {
		defer near.Close()
		defer far.Close()
		buf := make([]byte, 64<<10)
		for {
			k, err := near.Read(buf)
			if k > 0 {
				b.mu.Lock()
				b.begins[n].answer = max(b.begins[n].answer, -b.begins[n].answer) // the answer is over
				b.mu.Unlock()
				far.Write(buf[:k])
			}
			if err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		k, err := far.Read(buf)
		if k > 0 {
			b.mu.Lock()
			if at := &b.begins[n].answer; *at <= 0 {
				*at -= k
			}
			b.mu.Unlock()
			near.Write(buf[:k])
		}
		if err != nil {
			return
		}
	}
}

func (b *between) saw() []beginningOf {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.begins)
}

// keeping keeps what is read of a connection; silent, what is written to it.
type keeping struct {
	net.Conn
	read []byte
}

func (k *keeping) Read(b []byte) (int, error) {
	n, err := k.Conn.Read(b)
	k.read = append(k.read, b[:n]...)
	return n, err
}

type silent struct{ net.Conn }

func (silent) Write(b []byte) (int, error) { return len(b), nil }

// A way over TLS straight to the server goes on with the TLS session of an earlier
// connection, as the ways through a CDN do: the server does not send its certificate again.
// One that is not the link's server is not taken for it by that.
func TestAWayOverTLSGoesOnWithAnEarlierSession(t *testing.T) {
	ts := startServer(t, nil)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]config.Chain{}
	for _, c := range p.Chains {
		by[strings.TrimSuffix(strings.TrimPrefix(c.Stages(), "relay > "), " > direct")] = c
	}
	server := ts.File().Inbounds[0].Listen
	dest, body := payloadServer(t, 1<<20)
	for _, form := range []string{"whole", "split", "records", "disorder", "oob"} {
		way, ok := by["tls:"+form]
		if !ok {
			t.Errorf("no way tls:%s among %v", form, slices.Sorted(maps.Keys(by)))
			continue
		}
		b := startBetween(t, server)
		way = withOptions(t, way, func(o map[string]any) { o["server"] = b.addr })
		connect := func(env transport.Env) (*chain.Chain, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			return chain.Build(ctx, builtin.Registry(), env, way)
		}
		for range 3 {
			ch, err := connect(transport.Env{})
			if err != nil {
				t.Fatalf("%s: %v", form, err)
			}
			got, err := fetch(t, ch, dest.URL)
			ch.Close()
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("%s: fetched %d bytes, %v", form, len(got), err)
			}
		}
		began := b.saw()
		if len(began) < 3 || began[0].ticket || !began[1].ticket || !began[2].ticket || began[1].answer > began[0].answer-300 || began[2].answer > began[0].answer-300 {
			t.Errorf("%s: %+v", form, began)
		}

		// Over short connections, all but the first few.
		env := overShortOnes(40)
		ch, err := connect(env)
		if err != nil {
			t.Fatalf("%s, short: %v", form, err)
		}
		got, err := fetch(t, ch, dest.URL)
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("%s, short: fetched %d bytes, %v", form, len(got), err)
		}
		with := 0
		short := b.saw()[len(began):]
		for _, s := range short {
			if s.ticket {
				with++
			}
		}
		if len(short) < 20 || with < len(short)-2 {
			t.Errorf("%s: %d of %d short connections said a ticket", form, with, len(short))
		}

		// Another server in its place, which has not the session's secret: its certificate
		// is looked at, and it is not the link's.
		other := startServer(t, nil)
		b.to.Store(other.File().Inbounds[0].Listen)
		before := len(b.saw())
		if ch, err := connect(transport.Env{}); err == nil {
			ch.Close()
			t.Errorf("%s: another server was taken for the link's", form)
		} else if !strings.Contains(err.Error(), "certificate") {
			t.Errorf("%s: another server: %v", form, err)
		}
		if now := b.saw(); len(now) == before || !now[before].ticket {
			t.Errorf("%s: it was not asked with a ticket: %+v", form, now[before:])
		}
		other.stop()
	}
}
