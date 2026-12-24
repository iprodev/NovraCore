// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/hostweb/hostwebtest"
	"github.com/iprodev/novracore/internal/transport"
)

// edge is a CDN for tests: it takes TLS for a name over TCP, and QUIC over
// UDP at the same port, encrypted to its key if it is so asked, and passes
// the requests on to an origin over plain HTTP.
type edge struct {
	addr string
	ca   []byte // the authorities of its names, and hostCA, of host alone
	host string

	hostCA []byte

	mu    sync.Mutex
	key   tls.EncryptedClientHelloKey
	retry bool // it gives its key to who asks with another
	list  []byte

	seen  bytes.Buffer // what came over TCP
	asked []string     // each request: its protocol, and whether its name was encrypted
	hands int          // handshakes begun, of both kinds
}

const edgePublic = "public.novra.test"

func startEdge(t *testing.T, ip, host string, origin int) *edge {
	t.Helper()
	e := &edge{host: host, retry: true}
	e.rotate(t)
	// A certificate for each of its names, as a CDN has: one asked for with
	// its own name shows that of its own.
	ca, cert := testCA(t, host)
	ca2, public := testCA(t, edgePublic)
	e.hostCA, e.ca = ca, slices.Concat(ca, ca2)
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("no listening on %s: %v", ip, err)
	}
	e.addr = ln.Addr().String()
	pc, err := net.ListenPacket("udp", e.addr)
	if err != nil {
		t.Skipf("the port is not free over UDP: %v", err)
	}
	to, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", origin))
	proxy := httputil.NewSingleHostReverseProxy(to)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.asked = append(e.asked, fmt.Sprintf("%s ech=%v", r.Proto, r.TLS != nil && r.TLS.ECHAccepted))
		e.mu.Unlock()
		proxy.ServeHTTP(w, r)
	})
	cfg := &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == edgePublic {
				return &public, nil
			}
			return &cert, nil
		},
		GetEncryptedClientHelloKeys: func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			k := e.key
			k.SendAsRetry = e.retry
			return []tls.EncryptedClientHelloKey{k}, nil
		},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.hands++
			return nil, nil
		}}
	web := &http.Server{Handler: h, TLSConfig: cfg.Clone()}
	go web.ServeTLS(edgeListener{ln, e}, "", "")
	h3 := &http3.Server{Handler: h, TLSConfig: http3.ConfigureTLSConfig(cfg.Clone())}
	go h3.Serve(pc)
	t.Cleanup(func() { web.Close(); h3.Close(); pc.Close() })
	return e
}

// rotate gives the edge a new key.
func (e *edge) rotate(t *testing.T) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := echConfigFor(k.PublicKey().Bytes(), edgePublic)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.key = tls.EncryptedClientHelloKey{Config: c, PrivateKey: k.Bytes()}
	e.list = append(binary.BigEndian.AppendUint16(nil, uint16(len(c))), c...)
}

// begin forgets what the edge saw; what returns it.
func (e *edge) begin() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen.Reset()
	e.asked, e.hands = nil, 0
}

func (e *edge) what() (seen []byte, asked []string, hands int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return bytes.Clone(e.seen.Bytes()), slices.Clone(e.asked), e.hands
}

type edgeListener struct {
	net.Listener
	e *edge
}

func (l edgeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return edgeConn{c, l.e}, nil
}

type edgeConn struct {
	net.Conn
	e *edge
}

func (c edgeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.e.mu.Lock()
	c.e.seen.Write(b[:n])
	c.e.mu.Unlock()
	return n, err
}

// echConfigFor is an ECHConfig for an X25519 key, HKDF-SHA256 and
// AES-128-GCM.
func echConfigFor(public []byte, name string) []byte {
	c := []byte{7, 0x00, 0x20, 0, byte(len(public))}
	c = append(c, public...)
	c = append(c, 0, 4, 0, 1, 0, 1, 32, byte(len(name)))
	c = append(append(c, name...), 0, 0)
	return append([]byte{0xfe, 0x0d, 0, byte(len(c))}, c...)
}

// cdnServer is a server with a CDN way and an XHTTP way, over HTTP/3 too,
// both through a CDN for host, and their CDNs.
func cdnServer(t *testing.T, host string, change func(f *File)) (ts *testServer, ws, x *edge) {
	t.Helper()
	wsPort, xPort := freePort(t, false), freePort(t, false)
	ts = startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", wsPort), Host: "ws." + host, Path: "/a-secret-path"},
			Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", xPort), Host: "x." + host, Path: "/another-secret", HTTP3: true})
		if change != nil {
			change(f)
		}
	})
	return ts, startEdge(t, "127.0.0.2", "ws."+host, wsPort), startEdge(t, "127.0.0.2", "x."+host, xPort)
}

// waysOf are the chains of alice's link, by their stages.
func waysOf(t *testing.T, ts *testServer) (names []string, by map[string]config.Chain) {
	t.Helper()
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	by = map[string]config.Chain{}
	for _, c := range p.Chains {
		if s := c.Stages(); strings.Contains(s, "cdn") || strings.Contains(s, "xhttp") {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "relay > "), " > direct")
			names = append(names, s)
			by[s] = c
		}
	}
	return names, by
}

// at is chain c with its CDN reached at e, trusted.
func (e *edge) at(t *testing.T, c config.Chain) config.Chain {
	t.Helper()
	return withOptions(t, c, func(o map[string]any) { o["server"], o["ca"] = e.addr, string(e.ca) })
}

// The ways through a CDN with the server's name encrypted: the form is among a
// way's in links, once the name's DNS record gives a
// configuration; over it the ways carry, over TCP and over HTTP/3, and the
// name is not on the wire; a CDN that changed its key is asked again with
// the new one, once, which is kept; one that takes none is not asked in the
// clear.
func TestWaysWithTheNameEncrypted(t *testing.T) {
	ts, ws, x := cdnServer(t, "ech1.novra.test", nil)
	names, _ := waysOf(t, ts)
	plain := "cdn:whole, cdn:decoy, cdn:oob, cdn:pieces, cdn:sni, xhttp:whole, xhttp:pieces, xhttp:sni, xhttp:h3"
	if got := strings.Join(names, ", "); got != plain {
		t.Fatalf("with no configuration known, the ways: %s", got)
	}
	for _, e := range []*edge{ws, x} {
		if st, changed := ts.ech.note(e.host, e.list, nil); !changed || st.State != ECHOn || st.Public != edgePublic {
			t.Fatalf("the ECH of %s: %+v", e.host, st)
		}
	}
	names, by := waysOf(t, ts)
	if got := strings.Join(names, ", "); got != "cdn:whole, cdn:decoy, cdn:oob, cdn:ech, cdn:pieces, cdn:sni, xhttp:ech, xhttp:whole, xhttp:pieces, xhttp:sni, xhttp:h3-ech, xhttp:h3" {
		t.Fatalf("with the configurations, the ways: %s", got)
	}
	var ways []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &ways); err != nil {
		t.Fatal(err)
	}
	if st := ways[2].ECH; len(st) != 1 || st[0].Name != ws.host || st[0].State != ECHOn {
		t.Errorf("the CDN way's ECH over the API: %+v", st)
	}

	dest, body := payloadServer(t, 1<<18)
	carries := func(what string, e *edge, c config.Chain, proto string, hands int) {
		t.Helper()
		e.begin()
		ch, err := build(t, c, 20*time.Second)
		if err != nil {
			t.Errorf("%s: %v", what, err)
			return
		}
		got, err := fetch(t, ch, dest.URL)
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: fetched %d bytes, %v", what, len(got), err)
		}
		seen, asked, n := e.what()
		for _, a := range asked {
			if a != proto+" ech=true" {
				t.Errorf("%s: asked %q", what, a)
			}
		}
		if len(asked) == 0 || n != hands {
			t.Errorf("%s: %d requests over %d handshakes, want %d", what, len(asked), n, hands)
		}
		if bytes.Contains(seen, []byte(e.host)) {
			t.Errorf("%s: the name was on the wire", what)
		}
		if proto != "HTTP/3.0" && !bytes.Contains(seen, []byte(edgePublic)) {
			t.Errorf("%s: the CDN's own name was not on the wire", what)
		}
	}
	with := func(c config.Chain, f string) config.Chain {
		return withOptions(t, c, func(o map[string]any) { o["fingerprint"] = f })
	}
	cdn, h2, h3 := ws.at(t, by["cdn:ech"]), x.at(t, by["xhttp:ech"]), x.at(t, by["xhttp:h3-ech"])
	carries("CDN", ws, cdn, "HTTP/1.1", 1)
	carries("CDN as Firefox", ws, with(cdn, "firefox"), "HTTP/1.1", 1)
	carries("CDN as Go", ws, with(cdn, "go"), "HTTP/1.1", 1)
	carries("XHTTP", x, h2, "HTTP/2.0", 1)
	carries("XHTTP over HTTP/3", x, h3, "HTTP/3.0", 1)

	for what, c := range map[string]config.Chain{
		"as Safari":      with(cdn, "safari"),
		"in pieces":      withOptions(t, cdn, func(o map[string]any) { o["fragment"] = true }),
		"for another":    withOptions(t, cdn, func(o map[string]any) { o["ech"] = map[string]string{"other.test": "AAAAAAAA"} }),
		"not base64":     withOptions(t, h2, func(o map[string]any) { o["ech"] = map[string]string{x.host: "%%"} }),
		"h3, as Safari":  with(h3, "safari"),
		"without a host": withOptions(t, h2, func(o map[string]any) { delete(o, "host") }),
	} {
		if ch, err := build(t, c, 5*time.Second); !errors.Is(err, transport.ErrBadOptions) {
			t.Errorf("%s: %v", what, err)
			if ch != nil {
				ch.Close()
			}
		}
	}

	// The CDN's keys change: the old configuration is refused, and the new
	// one asked with over another connection; from then on at once.
	ws.rotate(t)
	x.rotate(t)
	carries("CDN, an old configuration", ws, cdn, "HTTP/1.1", 2)
	carries("CDN, an old configuration again", ws, cdn, "HTTP/1.1", 1)
	carries("XHTTP over HTTP/3, an old configuration", x, h3, "HTTP/3.0", 2)
	carries("XHTTP over HTTP/3, an old configuration again", x, h3, "HTTP/3.0", 1)
	carries("XHTTP, an old configuration", x, h2, "HTTP/2.0", 1)

	// Someone on the way who refuses, showing a certificate that is not the
	// CDN's own: the configuration they give is not taken.
	ws.rotate(t)
	x.rotate(t)
	for what, c := range map[string]struct {
		e *edge
		c config.Chain
	}{"CDN": {ws, cdn}, "XHTTP over HTTP/3": {x, h3}} {
		c.e.begin()
		stranger := withOptions(t, c.c, func(o map[string]any) { o["ca"] = string(c.e.hostCA) })
		ch, err := build(t, stranger, 10*time.Second)
		if ch != nil {
			ch.Close()
		}
		if _, asked, hands := c.e.what(); err == nil || errors.Is(err, carrier.ErrECHRejected) || len(asked) > 0 || hands != 1 {
			t.Errorf("%s, refused by another: %v, after %d handshakes", what, err, hands)
		}
	}

	// It takes none, and gives none.
	for _, e := range []*edge{ws, x} {
		e.rotate(t)
		e.mu.Lock()
		e.retry = false
		e.mu.Unlock()
	}
	for what, c := range map[string]struct {
		e *edge
		c config.Chain
	}{"CDN": {ws, cdn}, "XHTTP": {x, h2}, "XHTTP over HTTP/3": {x, h3}} {
		c.e.begin()
		ch, err := build(t, c.c, 10*time.Second)
		if ch != nil {
			ch.Close()
		}
		if !errors.Is(err, carrier.ErrECHRejected) {
			t.Errorf("%s, refused with no other configuration: %v", what, err)
		}
		if seen, asked, _ := c.e.what(); len(asked) > 0 || bytes.Contains(seen, []byte(c.e.host)) {
			t.Errorf("%s, refused: %d requests, the name on the wire: %v", what, len(asked), bytes.Contains(seen, []byte(c.e.host)))
		}
	}
}

// Which chains a way through a CDN has where its forms are named, and what
// the server makes of a name's record.
func TestTheEncryptedForm(t *testing.T) {
	forms := []string{config.FormECH}
	ts, ws, x := cdnServer(t, "ech2.novra.test", func(f *File) {
		f.Inbounds[2].Forms = []string{config.FormWhole}
		f.Inbounds[2].Fingerprint = "safari"
		f.Inbounds[3].Forms = forms
	})
	ways := func() string { names, _ := waysOf(t, ts); return strings.Join(names, ", ") }
	if got := ways(); got != "cdn:whole" {
		t.Errorf("encrypted alone, and no configuration: %s", got)
	}
	ts.ech.note(ws.host, ws.list, nil)
	ts.ech.note(x.host, x.list, nil)
	if got := ways(); got != "cdn:whole, xhttp:ech, xhttp:h3-ech" {
		t.Errorf("encrypted alone: %s", got)
	}
	both := []string{config.FormWhole, config.FormECH}
	if _, err := ts.call("PATCH", "/api/inbounds/3", ChangeWayRequest{Forms: &both}, nil); err != nil {
		t.Fatal(err)
	}
	names, by := waysOf(t, ts)
	if got := strings.Join(names[:2], ", "); got != "cdn:whole, cdn:ech" {
		t.Errorf("in the order named: %s", got)
	}
	withOptions(t, by["cdn:ech"], func(o map[string]any) {
		if o["fingerprint"] != nil || o["fragment"] != false {
			t.Errorf("the encrypted chain of a way as Safari: %v", o)
		}
	})
	if code, _ := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Forms: &both}, nil); code != http.StatusBadRequest {
		t.Errorf("a TLS way's name encrypted: %d", code)
	}
	// A look that fails leaves what was found; one that finds none does not.
	if st, changed := ts.ech.note(x.host, nil, errors.New("timeout")); changed || st.State != ECHFailed || !strings.Contains(ways(), "xhttp:ech") {
		t.Errorf("after a look that failed: %+v, %s", st, ways())
	}
	if st, changed := ts.ech.note(x.host, nil, nil); !changed || st.State != ECHOff || strings.Contains(ways(), "xhttp:ech") {
		t.Errorf("after ECH was turned off: %+v, %s", st, ways())
	}
	// The same chain, whatever the keys.
	other := withOptions(t, by["cdn:ech"], func(o map[string]any) { o["ech"] = map[string]string{ws.host: "BBBBBBBB"} })
	if by["cdn:ech"].Digest() != other.Digest() || other.Digest() == by["cdn:whole"].Digest() {
		t.Error("a chain's digest changes with the CDN's keys")
	}
}

// The names looked up are those of the ways that are on; each once in an
// hour, sooner where the last look failed.
func TestLookingUpECH(t *testing.T) {
	f := &File{Inbounds: []Inbound{
		{Type: InboundCDN, Host: "A.test", Hosts: []WayHost{{Name: "b.test"}, {Name: "off.test", Off: true}, {Address: "192.0.2.1"}}},
		{Type: InboundXHTTP, Host: "a.test"},
		{Type: InboundXHTTP, Name: "direct.test"},
		{Type: InboundCDN, Host: "off2.test", Disabled: true},
	}}
	if got := cdnNames(f); !slices.Equal(got, []string{"a.test", "b.test"}) {
		t.Fatalf("the names: %v", got)
	}
	b := newECHBook()
	var mu sync.Mutex
	looks := map[string]int{}
	b.look = func(_ context.Context, name string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		looks[name]++
		if name == "b.test" {
			return nil, errors.New("timeout")
		}
		return append([]byte{0, 0}, echConfigFor(make([]byte, 32), "cdn.example")...), nil
	}
	b.refresh(context.Background(), cdnNames(f), nil)
	b.refresh(context.Background(), cdnNames(f), nil)
	if looks["a.test"] != 1 || looks["b.test"] != 1 {
		t.Errorf("looks: %v", looks)
	}
	b.names["b.test"].Looked = time.Now().Add(-echRetry)
	b.names["a.test"].Looked = time.Now().Add(-echRetry)
	b.refresh(context.Background(), cdnNames(f), nil)
	if looks["a.test"] != 1 || looks["b.test"] != 2 {
		t.Errorf("looks, %v later: %v", echRetry, looks)
	}
	if st := b.status([]string{"a.test", "b.test"}); st[0].State != ECHOn || st[0].Public != "cdn.example" || st[1].State != ECHFailed {
		t.Errorf("known: %+v", st)
	}
	b.refresh(context.Background(), []string{"b.test"}, nil)
	if len(b.names) != 1 {
		t.Errorf("a name no way asks for is kept")
	}

	// An answer as a resolver gives it.
	name := dnsmessage.MustNewName("a.test.")
	h := dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, TTL: 300}
	msg := dnsmessage.Message{Header: dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: h, Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("."),
			Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamALPN, Value: []byte("\x02h2")}, {Key: dnsmessage.SVCParamECH, Value: []byte("a list of configurations")}}}}}}}
	resp, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if c, err := echIn(resp); err != nil || string(c) != "a list of configurations" {
		t.Errorf("the configuration in the record: %q, %v", c, err)
	}
	msg.Answers = nil
	resp, _ = msg.Pack()
	if c, err := echIn(resp); err != nil || c != nil {
		t.Errorf("no record: %q, %v", c, err)
	}
	msg.RCode = dnsmessage.RCodeServerFailure
	resp, _ = msg.Pack()
	if _, err := echIn(resp); err == nil {
		t.Error("a resolver's failure is taken for a name without ECH")
	}
}

// An XHTTP way's clean addresses of its CDN: where the CDN's name leads
// nowhere, the way is up through one of them, over HTTP/2, over HTTP/3 and
// by the host's web stack; the user's own are tried too.
func TestTheCleanAddressesOfXHTTP(t *testing.T) {
	ts, _, x := cdnServer(t, "clean.novra.test", nil)
	clean := []string{"127.0.0.3", x.addr}
	var w WayView
	if _, err := ts.call("PATCH", "/api/inbounds/4", ChangeWayRequest{Clean: &clean}, &w); err != nil || !slices.Equal(w.Clean, clean) {
		t.Fatalf("the way's clean addresses: %v %v", w.Clean, err)
	}
	if code, _ := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Clean: &clean}, nil); code != http.StatusBadRequest {
		t.Errorf("a TLS way's clean addresses: %d", code)
	}
	_, by := waysOf(t, ts)
	_, port, _ := net.SplitHostPort(x.addr)
	dest, body := payloadServer(t, 1<<18)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(x.ca)
	for _, tc := range []struct {
		way, proto string
		web, own   bool
	}{{"xhttp:whole", "HTTP/2.0", false, false}, {"xhttp:h3", "HTTP/3.0", false, false}, {"xhttp:whole", "HTTP/2.0", true, false}, {"xhttp:pieces", "HTTP/2.0", false, true}} {
		name := fmt.Sprintf("%s web=%v own=%v", tc.way, tc.web, tc.own)
		c := withOptions(t, by[tc.way], func(o map[string]any) {
			if s, _ := o["servers"].([]any); len(s) != 2 || s[1] != clean[1] {
				t.Errorf("%s: the link's clean addresses: %v", name, o["servers"])
			}
			o["server"] = "127.0.0.4:" + port // where nothing is
			if !tc.web {
				o["ca"] = string(x.ca)
			}
			if tc.own {
				delete(o, "servers")
			}
		})
		x.begin()
		env := transport.Env{}
		if tc.web {
			env.Web = hostwebtest.New(roots).Bridge.For
		}
		if tc.own {
			env.CDN = func() transport.CDNWays { return transport.CDNWays{Own: []string{x.addr}} }
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		ch, err := chain.Build(ctx, builtin.Registry(), env, c)
		cancel()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got, err := fetch(t, ch, dest.URL)
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: fetched %d bytes, %v", name, len(got), err)
		}
		if _, asked, _ := x.what(); len(asked) == 0 || asked[0] != tc.proto+" ech=false" {
			t.Errorf("%s: asked %q", name, asked)
		}
	}
}
