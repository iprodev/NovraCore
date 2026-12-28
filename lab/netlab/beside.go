// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// What a user asks for beside what is big: names, by the client's tunnel device as a
// phone's applications do, which the client then asks a resolver for over HTTPS through the
// tunnel; and connections over TLS, to the first byte of their answer.

const (
	// namesZone is what the names asked for are in: each is another, so that none is known.
	namesZone = "names.lab.test."
	// nameWithin and tlsWithin are for how long one is waited for.
	nameWithin = 15 * time.Second
	tlsWithin  = 40 * time.Second
	tlsPort    = 4443
)

// resolverChain is how long the certificates of the resolvers over HTTPS and of the site
// over TLS are together: about as long as real ones are.
const resolverChain = 3000

// overHTTPS has the resolvers the client asks through the tunnel answer over HTTPS, and a
// site be there over TLS.
func (f *front) overHTTPS() error {
	cert, err := f.leaf("resolver.test", resolverChain, probed...)
	if err != nil {
		return err
	}
	for _, a := range probed {
		ln, err := net.Listen("tcp4", a+":443")
		if err != nil {
			return err
		}
		s := &http.Server{ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}, Handler: http.HandlerFunc(answerOverHTTPS)}
		go s.ServeTLS(ln, "", "")
	}
	site, err := f.leaf("site.test", resolverChain)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", siteAddr, tlsPort))
	if err != nil {
		return err
	}
	s := &http.Server{ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{Certificates: []tls.Certificate{site}, NextProtos: []string{"http/1.1"}}, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, 1000))
	})}
	go s.ServeTLS(ln, "", "")
	return nil
}

func answerOverHTTPS(w http.ResponseWriter, r *http.Request) {
	q, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	var m dnsmessage.Message
	if err != nil || m.Unpack(q) != nil || len(m.Questions) != 1 {
		http.Error(w, "no query", http.StatusBadRequest)
		return
	}
	m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
	if m.Questions[0].Type == dnsmessage.TypeA {
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: netip.MustParseAddr(siteAddr).As4()}}}
	}
	out, err := m.Pack()
	if err != nil {
		http.Error(w, "no answer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(out)
}

// asked are things asked for, and how long each took: below 0, no answer.
type asked struct {
	mu   sync.Mutex
	at   []float64 // since the user was there, in seconds
	took []float64
	why  map[string]int
}

func (a *asked) add(at, took float64, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		took = -1
		if a.why == nil {
			a.why = map[string]int{}
		}
		a.why[err.Error()]++
	}
	a.at, a.took = append(a.at, at), append(a.took, took)
}

// told is how many there were, and of those what part was answered within so many seconds,
// and the middle and the 95th of a hundred; one with no answer is the last.
func (a *asked) told(within float64) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.took)
	if n == 0 {
		return "none"
	}
	in, none, all := 0, 0, slices.Clone(a.took)
	for i, t := range all {
		switch {
		case t < 0:
			none++
			all[i] = 999
		case t <= within:
			in++
		}
	}
	slices.Sort(all)
	return fmt.Sprintf("%d, %.1f %% within %g s, mid %.2f s, 95 %% %.2f s, %d with no answer", n, 100*float64(in)/float64(n), within, all[n/2], all[min(n*95/100, n-1)], none)
}

// asks has the user ask for names and connections, as the options say, until ctx is done;
// what it returns waits for the last of them.
func (u *user) asks(ctx context.Context, o *options) (wait func()) {
	var all sync.WaitGroup
	one := func(a *asked, get func(n int) error, n int) {
		all.Go(func() {
			at := time.Now()
			err := get(n)
			if ctx.Err() != nil && err != nil && time.Since(at) < 10*time.Second {
				return // the run was over before it could
			}
			a.add(at.Sub(u.began).Seconds(), time.Since(at).Seconds(), err)
		})
	}
	every := func(d time.Duration, a *asked, get func(n int) error, from int) {
		if d <= 0 {
			return
		}
		all.Go(func() {
			tick := time.NewTicker(d)
			defer tick.Stop()
			for n := from; ; n++ {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					one(a, get, n)
				}
			}
		})
	}
	for n := range o.namesAtOnce {
		one(&u.names, u.name, n)
	}
	every(o.nameEvery, &u.names, u.name, o.namesAtOnce)
	every(o.tlsEvery, &u.overTLS, u.tls, 0)
	return all.Wait
}

// name asks for the nth name by the client's tunnel device: of a resolver that is nowhere,
// for the client takes every query, whoever it is for.
func (u *user) name(n int) error {
	name, err := dnsmessage.NewName(fmt.Sprintf("n%d-%d.%s", n, u.began.UnixNano()%1e6, namesZone))
	if err != nil {
		return err
	}
	q, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(n), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		return err
	}
	var c net.Conn
	if err := u.cl.in(func() (err error) { c, err = net.Dial("udp4", "198.51.100.99:53"); return err }); err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(nameWithin))
	if _, err := c.Write(q); err != nil {
		return err
	}
	b := make([]byte, 2048)
	for {
		k, err := c.Read(b)
		if err != nil {
			return fmt.Errorf("nothing in %v", nameWithin)
		}
		if k < 12 || binary.BigEndian.Uint16(b) != uint16(n) {
			continue
		}
		if rcode := b[3] & 15; rcode != 0 {
			return fmt.Errorf("the client answers that it failed (%d)", rcode)
		}
		return nil
	}
}

// tls opens a connection over TLS to the site and asks it for something, to the first byte.
func (u *user) tls(int) error {
	c, err := dial(u.cl, tlsPort, tlsWithin)
	if err != nil {
		return fmt.Errorf("not opened")
	}
	defer c.Close()
	t := tls.Client(c, &tls.Config{ServerName: "site.test", InsecureSkipVerify: true, VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { return nil }})
	if err := t.Handshake(); err != nil {
		return fmt.Errorf("no TLS")
	}
	fmt.Fprintf(t, "GET / HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")
	if _, err := bufio.NewReader(t).ReadByte(); err != nil {
		return fmt.Errorf("no answer")
	}
	return nil
}

// tellAsked says how what was asked for fared, and adds it to the results.
func (u *user) tellAsked(o *options) {
	if o.nameEvery > 0 || o.namesAtOnce > 0 {
		fmt.Printf("%-30s names: %s %v\n", "", u.names.told(3), u.names.why)
	}
	if o.tlsEvery > 0 {
		fmt.Printf("%-30s over TLS, to the first byte: %s %v\n", "", u.overTLS.told(8), u.overTLS.why)
	}
	if o.results == "" {
		return
	}
	u.mu.Lock()
	sent, waits := make([]float64, len(u.sent)), make([]float64, len(u.sent))
	for i, at := range u.sent {
		sent[i], waits[i] = at.Sub(u.began).Seconds(), -1
		if d, ok := u.took[i]; ok {
			waits[i] = d.Seconds()
		}
	}
	u.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"name": o.name, "names_at": u.names.at, "names": u.names.took, "tls_at": u.overTLS.at, "tls": u.overTLS.took, "sent": sent, "waits": waits})
	if f, err := os.OpenFile(o.results+".asked", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		f.Write(append(b, '\n'))
		f.Close()
	}
}
