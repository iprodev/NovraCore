// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// fakeCDN listens on ip with TLS for name, its certificate from a CA of
// its own (returned as PEM), and finishes handshakes alone.
func fakeCDN(t *testing.T, ip, name string) (port int, caPEM string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort(ip, "0"), &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Skipf("no listening on %s: %v", ip, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.(*tls.Conn).Handshake()
				buf := make([]byte, 1)
				c.Read(buf)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

// closedPort is a port nothing listens on, on 127.0.0.1.
func closedPort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func cdnOpts(t *testing.T, o map[string]any) json.RawMessage {
	t.Helper()
	_, pub, _ := noise.GenerateKey()
	o["server_key"] = noise.FormatKey(pub)
	if o["path"] == nil {
		o["path"] = "/ws"
	}
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCDNTriesItsCleanAddresses(t *testing.T) {
	const host = "cdn.test"
	cdnGood.Delete(host)
	t.Cleanup(func() { cdnGood.Delete(host) })
	port, ca := fakeCDN(t, "127.0.0.2", host)
	dead := closedPort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The server's own address answers nothing; the link's other one
	// does.
	raw := cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false,
		"server": "127.0.0.1:" + strconv.Itoa(dead), "servers": []string{"127.0.0.2:" + strconv.Itoa(port)}})
	st, err := newCDN(ctx, transport.Env{}, carrier.Direct{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*CDN)
	defer s.Close()
	conn, at, err := s.reach(ctx)
	if err != nil {
		t.Fatalf("the CDN was not reached at its clean address: %v", err)
	}
	conn.Close()
	if v, ok := cdnGood.Load(host); ok {
		t.Fatalf("an address at which the server itself did not answer yet is remembered: %v", v)
	}
	at.answered()
	if v, ok := cdnGood.Load(host); !ok || v.(goodAt).at.String() != "127.0.0.2:"+strconv.Itoa(port) {
		t.Fatalf("the address that answered is not remembered: %v", v)
	}
	if list, _ := s.places.addresses(ctx); list[0].String() != "127.0.0.2:"+strconv.Itoa(port) {
		t.Fatalf("the address that answered last is not tried first: %v", list)
	}

	// The user's own come before the link's: an address alone takes the
	// server's port.
	cdnGood.Delete(host)
	raw = cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false,
		"server": "127.0.0.1:" + strconv.Itoa(port), "servers": []string{"127.0.0.3"}})
	st, err = newCDN(ctx, transport.Env{CDN: func() transport.CDNWays { return transport.CDNWays{Own: []string{"127.0.0.2", "bad"}} }}, carrier.Direct{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	s = st.(*CDN)
	defer s.Close()
	want := []string{"127.0.0.2:" + strconv.Itoa(port), "127.0.0.3:" + strconv.Itoa(port), "127.0.0.1:" + strconv.Itoa(port)}
	list, _ := s.places.addresses(ctx)
	if len(list) != len(want) {
		t.Fatalf("addresses %v, want %v", list, want)
	}
	for i := range want {
		if list[i].String() != want[i] {
			t.Fatalf("addresses %v, want %v", list, want)
		}
	}

	// Only, the server's own alone, which answers nothing here.
	cdnGood.Store(host, goodAt{at: mustAddr(t, "127.0.0.2:"+strconv.Itoa(port))})
	raw = cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false, "only": true,
		"server": "127.0.0.1:" + strconv.Itoa(dead), "servers": []string{"127.0.0.2:" + strconv.Itoa(port)}})
	st, err = newCDN(ctx, transport.Env{}, carrier.Direct{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	s = st.(*CDN)
	defer s.Close()
	if _, _, err := s.reach(ctx); err == nil {
		t.Fatal("only: another address than the server's was tried")
	}

	// A bad address in the link is refused.
	if _, err := newCDN(ctx, transport.Env{}, carrier.Direct{}, cdnOpts(t, map[string]any{"host": host, "servers": []string{"cdn.example.org"}})); err == nil {
		t.Fatal("a name among the servers")
	}
}

func TestCDNProbe(t *testing.T) {
	const host = "probe.test"
	port, ca := fakeCDN(t, "127.0.0.2", host)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	at, decoys := mustAddr(t, "127.0.0.2:"+strconv.Itoa(port)), map[string]any{"as": "decoy"}
	for _, tc := range []struct {
		name    string
		of      map[string]any // the way
		ask     CDNAsk
		at      transport.Address
		answers bool
	}{
		{"as the way does", map[string]any{"host": host, "fragment": false}, CDNAsk{}, at, true},
		{"for its own name, whole and in two", map[string]any{"host": host, "hello": decoys}, CDNAsk{Form: "whole"}, at, true},
		{"cut", map[string]any{"host": host}, CDNAsk{Form: "split"}, at, true},
		{"for another name, which the CDN has", map[string]any{"host": "other.test", "hello": decoys}, CDNAsk{Name: host, Form: "whole"}, at, true},
		{"for one that it does not have", map[string]any{"host": host, "fragment": false}, CDNAsk{Name: "other.test", Form: "whole"}, at, false},
		{"the way's own is not the CDN's", map[string]any{"host": "other.test", "fragment": false}, CDNAsk{}, at, false},
		{"where nothing listens", map[string]any{"host": host, "fragment": false}, CDNAsk{}, mustAddr(t, "127.0.0.1:"+strconv.Itoa(closedPort(t))), false},
	} {
		tc.of["ca"] = ca
		took, err := CDNProbe(ctx, transport.Env{}, carrier.Direct{}, cdnOpts(t, tc.of), tc.at, tc.ask)
		if (err == nil) != tc.answers || tc.answers && took <= 0 {
			t.Errorf("%s: %v after %v", tc.name, err, took)
		}
	}
}

func mustAddr(t *testing.T, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Each address tried is in the log with how far it got: TCP refused, a
// hello with no answer, one cut, one answered; and where the user calls it
// off, how far it had got by then.
func TestCDNSaysHowFarEachAddressGot(t *testing.T) {
	const host = "far.test"
	cdnGood.Delete(host)
	t.Cleanup(func() { cdnGood.Delete(host) })
	// Listeners that take a connection and read a hello: one then says
	// nothing, the other cuts it.
	listen := func(ip string, cut bool) string {
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Skipf("no listening on %s: %v", ip, err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Read(make([]byte, 100))
				if cut {
					c.(*net.TCPConn).SetLinger(0)
					c.Close()
				} else {
					t.Cleanup(func() { c.Close() })
				}
			}
		}()
		return ln.Addr().String()
	}
	silent, cutting := listen("127.0.0.4", false), listen("127.0.0.5", true)
	refusing := "127.0.0.1:" + strconv.Itoa(closedPort(t))
	port, ca := fakeCDN(t, "127.0.0.2", host)
	answering := "127.0.0.2:" + strconv.Itoa(port)

	reach := func(ctx context.Context, server string, servers ...string) string {
		var said syncBuffer
		raw := cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false, "server": server, "servers": servers})
		st, err := newCDN(ctx, transport.Env{Logger: slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelDebug}))}, carrier.Direct{}, raw)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if conn, _, err := st.(*CDN).reach(ctx); err == nil {
			conn.Close()
		}
		time.Sleep(200 * time.Millisecond) // the others end
		return said.String()
	}
	expect := func(said, address string, wants ...string) {
		t.Helper()
		for _, line := range strings.Split(said, "\n") {
			if !strings.Contains(line, "address="+address) {
				continue
			}
			for _, want := range wants {
				if !strings.Contains(line, want) {
					t.Errorf("%s: %q is not in: %s", address, want, line)
				}
			}
			return
		}
		t.Errorf("%s is not in the log:\n%s", address, said)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	said := reach(ctx, answering, refusing, cutting, silent)
	expect(said, refusing, "TCP was refused")
	expect(said, cutting, "cut at the hello", "tcp=")
	expect(said, silent, "with no answer", "tcp=", "another address answered")
	expect(said, answering, `far="it answered"`, "handshake=", "answer=")

	// Called off by the user.
	cdnGood.Delete(host)
	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	said = reach(ctx, silent)
	expect(said, silent, "with no answer", "called off", "tcp=")
}

// syncBuffer is a buffer written by several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// Where the device has IPv6 the server's address over it goes ahead of those
// over IPv4, but the user's own; one that was tried and did not answer as soon
// goes after what did, on the network it was tried on.
func TestCDNTriesIPv6First(t *testing.T) {
	const host = "six.test"
	t.Cleanup(func() { cdnGood.Clear() })
	was := hasIPv6
	t.Cleanup(func() { hasIPv6 = was })
	hasIPv6 = func(context.Context) bool { return true }
	looked := &names.Resolver{Ask: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("64:ff9b::203.0.113.7"), netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("2001:db8::8")}, nil
	}}
	ways := transport.CDNWays{Network: "a", Own: []string{"203.0.113.1"}, Clean: []string{"203.0.113.2"}}
	st, err := newCDN(t.Context(), transport.Env{Names: looked, CDN: func() transport.CDNWays { return ways }}, carrier.Direct{},
		cdnOpts(t, map[string]any{"host": host, "server": "203.0.113.4:443", "servers": []string{"203.0.113.3"}}))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	places := st.(*CDN).places
	is := func(what string, want ...string) string {
		t.Helper()
		list, key := places.addresses(t.Context())
		var got []string
		for _, a := range list {
			got = append(got, strings.TrimSuffix(a.String(), ":443"))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
		return key
	}
	key := is("IPv6", "203.0.113.1", "[2001:db8::7]", "203.0.113.2", "203.0.113.3", "203.0.113.4")
	cdnGood.Store(key, goodAt{at: mustAddr(t, "203.0.113.3:443")})
	is("one over IPv4 that answered before", "203.0.113.1", "[2001:db8::7]", "203.0.113.3", "203.0.113.2", "203.0.113.4")
	cdnGood.Store(key, goodAt{at: mustAddr(t, "203.0.113.3:443"), afterSix: true})
	is("one that answered sooner", "203.0.113.3", "203.0.113.1", "[2001:db8::7]", "203.0.113.2", "203.0.113.4")
	ways.Network = "b"
	is("another network", "203.0.113.1", "[2001:db8::7]", "203.0.113.2", "203.0.113.3", "203.0.113.4")
	hasIPv6 = func(context.Context) bool { return false }
	is("no IPv6", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4")
}
