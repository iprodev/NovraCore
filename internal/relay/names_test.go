// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/transport"
)

// answerA answers a DNS query with one A record, at.
func answerA(t *testing.T, query []byte, at [4]byte) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		t.Error(err)
		return nil
	}
	q, err := p.Question()
	if err != nil {
		t.Error(err)
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: at})
	resp, err := b.Finish()
	if err != nil {
		t.Error(err)
	}
	return resp
}

// askName asks conn, DNS over TCP, for name's A record and returns it.
func askName(t *testing.T, conn net.Conn, id uint16, name string) [4]byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, _ := b.Finish()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		t.Fatal(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		t.Fatalf("no answer: %v", err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || h.ID != id {
		t.Fatalf("answer %v, ID %d", err, h.ID)
	}
	p.SkipAllQuestions()
	a, err := p.AnswerHeader()
	if err != nil {
		t.Fatal(err)
	}
	if a.Type != dnsmessage.TypeA {
		t.Fatalf("answer of type %v", a.Type)
	}
	r, err := p.AResource()
	if err != nil {
		t.Fatal(err)
	}
	return r.A
}

// resolverHere is the address a test's names are asked at.
var resolverHere = netip.MustParseAddr("127.0.0.1")

func withNamesPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	old := namesPort
	namesPort = port
	t.Cleanup(func() { namesPort = old })
	return port
}

// TestPlainNamesGoOverHTTPS: a stream to port 53 of a resolver the relay
// asks over HTTPS is answered by asking each query there.
func TestPlainNamesGoOverHTTPS(t *testing.T) {
	port := withNamesPort(t)
	var asked atomic.Int32
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		asked.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(answerA(t, query, [4]byte{192, 0, 2, 1}))
	}))
	doh.EnableHTTP2 = true // as resolvers over HTTPS speak
	doh.StartTLS()
	defer doh.Close()
	roots := x509.NewCertPool()
	roots.AddCert(doh.Certificate())
	s := &Server{
		Policy:         Policy{AllowPrivate: true},
		NamesOverHTTPS: map[netip.Addr]string{resolverHere: doh.URL + "/dns-query"},
		NamesRoots:     roots,
	}
	conn, err := s.dial(context.Background(), transport.AddressFromAddrPort(netip.AddrPortFrom(resolverHere, port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i, name := range []string{"example.com.", "example.org."} {
		if got := askName(t, conn, uint16(100+i), name); got != [4]byte{192, 0, 2, 1} {
			t.Errorf("%s: %v", name, got)
		}
	}
	if asked.Load() != 2 {
		t.Errorf("asked over HTTPS %d times, want 2", asked.Load())
	}
}

// TestPlainNamesFallBackToPlain: where the resolver cannot be asked over
// HTTPS, the query goes on plain, to its port 53.
func TestPlainNamesFallBackToPlain(t *testing.T) {
	port := withNamesPort(t)
	ln, err := net.Listen("tcp", netip.AddrPortFrom(resolverHere, port).String())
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
				defer c.Close()
				var size [2]byte
				for {
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					resp := answerA(t, q, [4]byte{192, 0, 2, 2})
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
				}
			}()
		}
	}()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	nowhere := closed.Addr().String()
	closed.Close()
	s := &Server{Policy: Policy{AllowPrivate: true}, NamesOverHTTPS: map[netip.Addr]string{resolverHere: "https://" + nowhere + "/dns-query"}}
	conn, err := s.dial(context.Background(), transport.AddressFromAddrPort(netip.AddrPortFrom(resolverHere, port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := askName(t, conn, 7, "example.com."); got != [4]byte{192, 0, 2, 2} {
		t.Errorf("answered %v, want the plain resolver's", got)
	}

	// Without NamesOverHTTPS the stream goes to the resolver as it is.
	plain := &Server{Policy: Policy{AllowPrivate: true}}
	direct, err := plain.dial(context.Background(), transport.AddressFromAddrPort(netip.AddrPortFrom(resolverHere, port)))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if _, ok := direct.(*net.TCPConn); !ok {
		t.Errorf("with names off, a %T", direct)
	}
}
