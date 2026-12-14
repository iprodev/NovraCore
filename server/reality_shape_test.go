// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// tap passes connections to to, and keeps what came back from it.
type tap struct {
	ln   net.Listener
	mu   sync.Mutex
	back bytes.Buffer
}

func newTap(t *testing.T, to string) *tap {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tp := &tap{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", to)
			if err != nil {
				c.Close()
				continue
			}
			go func() {
				buf := make([]byte, 32<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						s.Write(buf[:n])
					}
					if err != nil {
						s.Close()
						return
					}
				}
			}()
			go func() {
				buf := make([]byte, 32<<10)
				for {
					n, err := s.Read(buf)
					if n > 0 {
						tp.mu.Lock()
						if tp.back.Len() < 1<<20 {
							tp.back.Write(buf[:n])
						}
						tp.mu.Unlock()
						c.Write(buf[:n])
					}
					if err != nil {
						c.Close()
						return
					}
				}
			}()
		}
	}()
	return tp
}

// serverHelloGroup reads the key exchange of the first ServerHello in
// what a server sent: the group of its key_share; 0 for none.
func serverHelloGroup(b []byte) (tls.CurveID, error) {
	if len(b) < 5+4 || b[0] != 22 || b[5] != 2 {
		return 0, fmt.Errorf("no ServerHello first: % x", b[:min(len(b), 12)])
	}
	rec := b[5:][:binary.BigEndian.Uint16(b[3:5])]
	p := rec[4:]   // past the handshake header
	p = p[2+32:]   // version, random
	p = p[1+p[0]:] // session id
	p = p[2+1:]    // cipher suite, compression
	exts := p[2:][:binary.BigEndian.Uint16(p[:2])]
	for len(exts) >= 4 {
		typ, n := binary.BigEndian.Uint16(exts[:2]), binary.BigEndian.Uint16(exts[2:4])
		data := exts[4 : 4+n]
		if typ == 51 && len(data) >= 2 { // key_share
			return tls.CurveID(binary.BigEndian.Uint16(data[:2])), nil
		}
		exts = exts[4+n:]
	}
	return 0, nil
}

// A reality way answers its clients with the key exchange its site
// answers browsers with, which anyone on the way sees in the ServerHello,
// and speaks what the site speaks (ALPN): a site of X25519 alone and no
// protocol named, and one of ML-KEM and HTTP/2.
func TestRealityAnswersAsItsSite(t *testing.T) {
	site := func(name string, curves []tls.CurveID, protos []string) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "the real site") }))
		_, cert := testCA(t, name)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: curves, NextProtos: protos}
		s.EnableHTTP2 = len(protos) > 0
		s.StartTLS()
		if len(protos) == 0 {
			s.TLS.NextProtos = nil
		}
		t.Cleanup(s.Close)
		return s
	}
	old := site("old.target.test", []tls.CurveID{tls.X25519}, nil)
	pq := site("pq.target.test", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, []string{"h2", "http/1.1"})

	oldPort, pqPort := freePort(t, false), freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundReality, Listen: fmt.Sprintf("127.0.0.1:%d", oldPort), Address: fmt.Sprintf("127.0.0.1:%d", oldPort),
				Target: strings.TrimPrefix(old.URL, "https://"), ServerNames: []string{"old.target.test"}, Forms: []string{"whole"}},
			Inbound{Type: InboundReality, Listen: fmt.Sprintf("127.0.0.1:%d", pqPort), Address: fmt.Sprintf("127.0.0.1:%d", pqPort),
				Target: strings.TrimPrefix(pq.URL, "https://"), ServerNames: []string{"pq.target.test"}, Forms: []string{"whole"}},
		)
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	dest, body := payloadServer(t, 64<<10)
	for _, c := range []struct {
		port int
		want tls.CurveID
	}{{oldPort, tls.X25519}, {pqPort, tls.X25519MLKEM768}} {
		var chain *config.Chain
		for i, ch := range p.Chains {
			if ch.Stages() == "relay > reality:whole > direct" && strings.Contains(string(ch.Session.Options), fmt.Sprintf(":%d", c.port)) {
				chain = &p.Chains[i]
			}
		}
		if chain == nil {
			t.Fatalf("no reality way on port %d in the link", c.port)
		}
		tp := newTap(t, fmt.Sprintf("127.0.0.1:%d", c.port))
		via := withOptions(t, *chain, func(o map[string]any) { o["server"] = tp.ln.Addr().String() })
		ch, err := build(t, via, 20*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		got, err := fetch(t, ch, dest.URL)
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("port %d: fetched %d bytes, %v", c.port, len(got), err)
		}
		tp.mu.Lock()
		group, err := serverHelloGroup(tp.back.Bytes())
		tp.mu.Unlock()
		if err != nil || group != c.want {
			t.Errorf("port %d: the ServerHello's key exchange is %v (%v), the site's %v", c.port, group, err, c.want)
		}
	}

	// What was learned of each site, and what it is answered with.
	r, err := newRealityInbound(Inbound{Type: InboundReality, Target: strings.TrimPrefix(pq.URL, "https://"), ServerNames: []string{"pq.target.test"}}, make([]byte, 32), session.ServerConfig{}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	sh := r.shapeOf(t.Context(), "pq.target.test")
	if !sh.known || sh.curve != tls.X25519MLKEM768 || sh.alpn != "h2" {
		t.Errorf("learned of the HTTP/2 site: %+v", sh)
	}
	conf := r.tlsConfig(make([]byte, 32), "pq.target.test", sh)
	if len(conf.NextProtos) != 1 || conf.NextProtos[0] != "h2" || len(conf.CurvePreferences) != 1 || conf.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Errorf("answered with %v, %v", conf.NextProtos, conf.CurvePreferences)
	}
	r.target = strings.TrimPrefix(old.URL, "https://")
	sh = r.shapeOf(t.Context(), "old.target.test")
	if conf := r.tlsConfig(make([]byte, 32), "old.target.test", sh); conf.NextProtos != nil || len(conf.CurvePreferences) != 1 || conf.CurvePreferences[0] != tls.X25519 {
		t.Errorf("the site with no protocol named: %+v → %v, %v", sh, conf.NextProtos, conf.CurvePreferences)
	}
	// A site that cannot be asked: answered as before, and not asked
	// again for a while.
	r.target = "127.0.0.1:1"
	sh = r.shapeOf(t.Context(), "gone.target.test")
	if sh.known {
		t.Errorf("a site that does not answer is known: %+v", sh)
	}
	if conf := r.tlsConfig(make([]byte, 32), "gone.target.test", sh); len(conf.NextProtos) != 2 || conf.CurvePreferences != nil {
		t.Errorf("not known, answered with %v, %v", conf.NextProtos, conf.CurvePreferences)
	}
}

// recorder passes connections to to and keeps, for each, the TLS records
// each way, with when they came.
type recorder struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []*recorded
}

type recorded struct {
	began    time.Time
	up, down []record // client to server, server to client
}

type record struct {
	at   time.Duration // since the connection began
	typ  byte
	size int
}

func newRecorder(t *testing.T, to string) *recorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", to)
			if err != nil {
				c.Close()
				continue
			}
			rc := &recorded{began: time.Now()}
			r.mu.Lock()
			r.conns = append(r.conns, rc)
			r.mu.Unlock()
			pass := func(dst, src net.Conn, recs *[]record) {
				var pending []byte
				buf := make([]byte, 64<<10)
				for {
					n, err := src.Read(buf)
					if n > 0 {
						at := time.Since(rc.began)
						pending = append(pending, buf[:n]...)
						for len(pending) >= 5 {
							size := int(binary.BigEndian.Uint16(pending[3:5]))
							if len(pending) < 5+size {
								break
							}
							r.mu.Lock()
							*recs = append(*recs, record{at: at, typ: pending[0], size: size})
							r.mu.Unlock()
							pending = pending[5+size:]
						}
						dst.Write(buf[:n])
					}
					if err != nil {
						dst.Close()
						return
					}
				}
			}
			go pass(s, c, &rc.up)
			go pass(c, s, &rc.down)
		}
	}()
	return r
}

func (r *recorder) seen() []recorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recorded, len(r.conns))
	for i, c := range r.conns {
		out[i] = recorded{began: c.began, up: append([]record(nil), c.up...), down: append([]record(nil), c.down...)}
	}
	return out
}

// appData counts the records of application data within d of the start.
func appData(recs []record, d time.Duration) (n int, sizes []int) {
	for _, r := range recs {
		if r.typ == 23 && r.at < d {
			n++
			sizes = append(sizes, r.size)
		}
	}
	return n, sizes
}

// A way's first moments look as a web page's do, and not as two programs
// that ping each other: after the TLS handshake, a few records each way,
// the first things said by each end in one piece, not a dozen small ones;
// one connection, the others later; and what is carried goes in records of
// a web server's size, not all of one size.
func TestAWayStartsAsAWebPage(t *testing.T) {
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "the real site") }))
	_, cert := testCA(t, "www.target.test")
	site.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	site.StartTLS()
	t.Cleanup(site.Close)
	port := freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundReality, Listen: fmt.Sprintf("127.0.0.1:%d", port), Address: fmt.Sprintf("127.0.0.1:%d", port),
			Target: strings.TrimPrefix(site.URL, "https://"), ServerNames: []string{"www.target.test"}, Forms: []string{"whole"}})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var chain *config.Chain
	for i, ch := range p.Chains {
		if ch.Stages() == "relay > reality:whole > direct" {
			chain = &p.Chains[i]
		}
	}
	rec := newRecorder(t, fmt.Sprintf("127.0.0.1:%d", port))
	via := withOptions(t, *chain, func(o map[string]any) { o["server"] = rec.ln.Addr().String() })
	ch, err := build(t, via, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	time.Sleep(1500 * time.Millisecond)
	seen := rec.seen()
	if len(seen) != 1 {
		t.Errorf("%d connections in the first moments, want 1", len(seen))
	}
	// The client: its Finished, the Noise handshake, then its hello and
	// first frames in one; the server: its encrypted handshake (4), a
	// ticket, the Noise handshake, the welcome and first answers in one.
	// Each end may say one thing more (an ack); before, each said a dozen.
	up, upSizes := appData(seen[0].up, time.Second)
	down, downSizes := appData(seen[0].down, time.Second)
	t.Logf("records in the first second: %d from the client %v, %d from the server %v", up, upSizes, down, downSizes)
	if up > 4 || down > 8 {
		t.Errorf("records in the first second: %d from the client %v, %d from the server %v", up, upSizes, down, downSizes)
	}

	// What is carried: records of many sizes, up to a web server's.
	dest, body := payloadServer(t, 2<<20)
	got, err := fetch(t, ch, dest.URL)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("fetched %d bytes, %v", len(got), err)
	}
	sizes := map[int]int{}
	biggest := 0
	for _, c := range rec.seen() {
		for _, r := range c.down {
			if r.typ == 23 {
				sizes[r.size]++
				biggest = max(biggest, r.size)
			}
		}
	}
	if biggest < 8<<10 {
		t.Errorf("the biggest record of 2 MB carried is of %d bytes", biggest)
	}
	// Full records (16 kB) are what a web server sends a big file in;
	// many alike of another size are not.
	for size, n := range sizes {
		if n > 64 && size < 16<<10 {
			t.Errorf("%d records of %d bytes each, of 2 MB carried: all alike", n, size)
		}
	}
}

// The handshakes of what a session carries are padded: a TLS connection
// made through the way to a site shows, in the first records after it
// begins, writes of padded sizes, not its ClientHello's and Finished's
// own; and the far end that does not take pad frames gets none.
func TestHandshakesInsideArePadded(t *testing.T) {
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "inside") }))
	site.StartTLS()
	t.Cleanup(site.Close)
	port := freePort(t, false)
	ts := startServer(t, func(f *File) {
		for i := range f.Inbounds {
			if f.Inbounds[i].Type == InboundTLS {
				f.Inbounds[i].Listen = fmt.Sprintf("127.0.0.1:%d", port)
				f.Inbounds[i].Address = fmt.Sprintf("127.0.0.1:%d", port)
				f.Inbounds[i].Forms = []string{"whole"}
			}
		}
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var chain *config.Chain
	for i, ch := range p.Chains {
		if ch.Stages() == "relay > tls:whole > direct" {
			chain = &p.Chains[i]
		}
	}
	rec := newRecorder(t, fmt.Sprintf("127.0.0.1:%d", port))
	ch, err := build(t, withOptions(t, *chain, func(o map[string]any) { o["server"] = rec.ln.Addr().String() }), 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	time.Sleep(1200 * time.Millisecond)
	before := rec.seen()[0]
	// The way's first writes, the hello's and the welcome's, are padded.
	_, upFirst := appData(before.up, time.Second)
	_, downFirst := appData(before.down, time.Second)
	t.Logf("first second: up %v, down %v", upFirst, downFirst)
	if len(upFirst) < 3 || upFirst[2] < 900 {
		t.Errorf("the client's hello went unpadded: %v", upFirst)
	}

	// A TLS connection through the session.
	d, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	tr := site.Client().Transport.(*http.Transport).Clone()
	hello := make(chan int, 3)
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		a, err := transport.ParseAddress(addr)
		if err != nil {
			return nil, err
		}
		c, err := d.DialStream(ctx, a)
		if err != nil {
			return nil, err
		}
		return &firstWrite{Conn: c, n: hello}, nil
	}
	tr.DisableKeepAlives = true
	client := &http.Client{Timeout: 30 * time.Second, Transport: tr}
	// Three connections, one after the other: a padded record has a size
	// drawn at random, which may now and then be any one size, the
	// unpadded ClientHello's too, but not three times.
	unpadded := 0
	for i := range 3 {
		resp, err := client.Get(site.URL)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(got) != "inside" {
			t.Fatalf("fetched %q", got)
		}
		after := rec.seen()[0]
		up := after.up[len(before.up):]
		down := after.down[len(before.down):]
		before = after
		var ups, downs []int
		for _, r := range up {
			if r.typ == 23 {
				ups = append(ups, r.size)
			}
		}
		for _, r := range down {
			if r.typ == 23 {
				downs = append(downs, r.size)
			}
		}
		h := <-hello
		t.Logf("a TLS connection inside: up %v, down %v; its ClientHello %d bytes", ups, downs, h)
		// The ClientHello sealed but not padded: the relay's frame, the
		// session's and the stream's, Noise's and TLS's, 56 bytes.
		if slices.Contains(ups, h+56) {
			unpadded++
		}
		if i > 0 {
			continue
		}
		small := 0
		for _, s := range ups[:min(len(ups), 4)] {
			if s < 900 {
				small++
			}
		}
		// One small write may go before the hello: an ack of the
		// relay's answer, once the way's first writes are behind it.
		if len(ups) == 0 || small > 1 {
			t.Errorf("the client's first writes of a handshake inside went unpadded: %v", ups)
		}
		small = 0
		for _, s := range downs[:min(len(downs), 3)] {
			if s < 900 {
				small++
			}
		}
		if len(downs) == 0 || small > 0 {
			t.Errorf("the server's first writes of a handshake inside went unpadded: %v", downs)
		}
	}
	if unpadded == 3 {
		t.Error("the ClientHello inside went at its own size")
	}
}

// firstWrite tells the size of a connection's first write.
type firstWrite struct {
	net.Conn
	n    chan int
	once sync.Once
}

func (c *firstWrite) Write(p []byte) (int, error) {
	c.once.Do(func() { c.n <- len(p) })
	return c.Conn.Write(p)
}
