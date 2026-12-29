// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
)

const (
	pageHost  = "page.novra.test"
	otherHost = "elsewhere.novra.test"
	pageBody  = "novra://a-link\n"
	// pictureBody is how large the page's picture is.
	pictureBody = 80 << 10
	// Where the CDN of these tests is, and an address on the local network.
	pageAtCDN, pageNear = "127.0.0.2", "127.0.0.3"
)

// webSite is a page's server, at one or more addresses, behind a filter that stops
// connections by the name in the first record of TLS, which is all it reads.
type webSite struct {
	port  int
	conf  *tls.Config
	stops string // "reset", "page" or "silence" for a name that is stopped; "" for none
	most  int    // how much each connection may bring down before it is stopped, as stops says; 0 all

	mu    sync.Mutex
	conns []string // each: where, and how much its first record had
	asked []string // each request: its host and path
}

func newWebSite(t *testing.T, stops string, certified ...string) *webSite {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test"}, DNSNames: certified,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots, ranges := pageRoots, pageRanges
	pageRoots, pageRanges = x509.NewCertPool(), []string{pageAtCDN + "/32"}
	pageRoots.AddCert(leaf)
	t.Cleanup(func() { pageRoots, pageRanges = roots, ranges })
	return &webSite{stops: stops, conf: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
}

// at has the site served at ip too.
func (s *webSite) at(t *testing.T, ip string) *webSite {
	t.Helper()
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, strconv.Itoa(s.port)))
	if err != nil {
		t.Skipf("no %s here: %v", ip, err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	served := &connsOf{addr: ln.Addr(), conns: make(chan net.Conn), closed: make(chan struct{})}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.asked = append(s.asked, r.Host[:strings.LastIndex(r.Host, ":")]+r.URL.Path)
		s.mu.Unlock()
		switch r.URL.Path {
		case "/sub":
			w.Header().Set("Profile-Title", r.Header.Get("User-Agent"))
			io.WriteString(w, pageBody)
		case "/sub/icon":
			w.Write(make([]byte, pictureBody))
		case "/moved":
			http.Redirect(w, r, fmt.Sprintf("https://%s:%d/sub", otherHost, s.port), http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})}
	go srv.Serve(tls.NewListener(served, s.conf))
	t.Cleanup(func() { srv.Close(); ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				first := make([]byte, 5)
				if _, err := io.ReadFull(c, first); err != nil {
					c.Close()
					return
				}
				n := int(first[3])<<8 | int(first[4])
				first = append(first, make([]byte, n)...)
				if _, err := io.ReadFull(c, first[5:]); err != nil {
					c.Close()
					return
				}
				s.mu.Lock()
				s.conns = append(s.conns, fmt.Sprint(ip, " ", n))
				s.mu.Unlock()
				// One that begins a name, whole or not, is stopped.
				if s.most > 0 {
					served.conns <- &stoppedConn{Conn: &begunConn{Conn: c, b: first}, left: s.most, silent: s.stops == "silence"}
					return
				}
				if name := bytes.Contains(first, []byte(pageHost[:1])) && n > 64; !name || s.stops == "" {
					served.conns <- &begunConn{Conn: c, b: first}
					return
				}
				switch s.stops {
				case "page":
					go io.Copy(io.Discard, c)
					time.Sleep(50 * time.Millisecond)
					io.WriteString(c, "HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\nConnection: close\r\n\r\n")
					time.Sleep(50 * time.Millisecond)
				case "silence":
					io.Copy(io.Discard, c)
				}
				c.(*net.TCPConn).SetLinger(0)
				c.Close()
			}()
		}
	}()
	return s
}

// what are the connections there were since it was last asked, and what was asked for.
func (s *webSite) what() (conns, asked []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	conns, asked, s.conns, s.asked = s.conns, s.asked, nil, nil
	return conns, asked
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (s *webSite) url(path string) string {
	return fmt.Sprintf("https://%s:%d%s", pageHost, s.port, path)
}

// connsOf is a listener of connections that are given to it.
type connsOf struct {
	addr   net.Addr
	conns  chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func (l *connsOf) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *connsOf) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *connsOf) Addr() net.Addr { return l.addr }

// begunConn is a connection of which b was read already.
type begunConn struct {
	net.Conn
	b []byte
}

func (c *begunConn) Read(p []byte) (int, error) {
	if len(c.b) > 0 {
		n := copy(p, c.b)
		c.b = c.b[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// stoppedConn is a connection that is let through for so many bytes, and no further.
type stoppedConn struct {
	net.Conn
	left   int
	silent bool
}

func (c *stoppedConn) Write(p []byte) (int, error) {
	if n := min(len(p), c.left); n > 0 {
		c.left -= n
		if _, err := c.Conn.Write(p[:n]); err != nil {
			return 0, err
		}
	}
	if c.left == 0 && !c.silent {
		c.Conn.(*begunConn).Conn.(*net.TCPConn).SetLinger(0)
		c.Close()
		return 0, net.ErrClosed
	}
	return len(p), nil
}

// pageEngine is an engine that looks names up to at, or not at all.
func pageEngine(at ...string) *Engine {
	e := New(Config{Logger: quietLog(), Memory: &helloMemory{}, Network: func() string { return "wifi home" }})
	e.names.Ask = func(_ context.Context, host string) ([]netip.Addr, error) {
		if len(at) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []netip.Addr
		for _, a := range at {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	return e
}

func (s *webSite) fetch(t *testing.T, e *Engine, path string, of ...config.Chain) (Fetched, time.Duration, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	began := time.Now()
	f, err := e.FetchPage(ctx, s.url(path), "text/plain", "", of)
	return f, time.Since(began), err
}

// A page behind the CDN comes with the first try where nothing is stopped, over one
// connection, and nothing is learned of the network. One that answers, but not with
// the page, has answered, and one that shows another's certificate is not asked again.
func TestAPageThatNothingStops(t *testing.T) {
	s := newWebSite(t, "", pageHost, otherHost).at(t, pageAtCDN)
	e := pageEngine(pageAtCDN)
	f, took, err := s.fetch(t, e, "/sub")
	if err != nil || string(f.Body) != pageBody || f.Header.Get("Profile-Title") != "Novra" || took > time.Second {
		t.Fatalf("%q after %v, %v", f.Body, took, err)
	}
	if conns, asked := s.what(); len(conns) != 1 || !slices.Equal(asked, []string{pageHost + "/sub"}) {
		t.Errorf("connections %q, asked for %q", conns, asked)
	}
	if known := e.knownOn("wifi home"); known.Stops() || known.Goes() != "" {
		t.Error("the network is known to stop pages")
	}

	var said *pageStatusError
	if _, _, err := s.fetch(t, e, "/none"); !errors.As(err, &said) || !strings.Contains(err.Error(), "404") {
		t.Errorf("a page that is not there: %v", err)
	}
	if conns, _ := s.what(); len(conns) != 1 {
		t.Errorf("a page that is not there was asked for over %q", conns)
	}

	// It says that it is elsewhere, behind the CDN too.
	if f, _, err := s.fetch(t, e, "/moved"); err != nil || string(f.Body) != pageBody {
		t.Errorf("a page that moved: %q, %v", f.Body, err)
	}
	if _, asked := s.what(); !slices.Equal(asked, []string{pageHost + "/moved", otherHost + "/sub"}) {
		t.Errorf("a page that moved was asked for as %q", asked)
	}

	other := newWebSite(t, "", "another.novra.test").at(t, pageAtCDN)
	var cert *tls.CertificateVerificationError
	if _, took, err := other.fetch(t, pageEngine(pageAtCDN), "/sub"); err == nil || took > 2*time.Second {
		t.Errorf("with another's certificate: %v after %v", err, took)
	} else if !errors.As(err, &cert) && !strings.Contains(err.Error(), "certificate") {
		t.Errorf("with another's certificate: %v", err)
	}
	if conns, asked := other.what(); len(asked) != 0 || len(conns) > pageBeside+1 {
		t.Errorf("with another's certificate: connections %q, asked for %q", conns, asked)
	}
}

// Where the network stops connections by the page's name, whatever it does with them,
// the page comes in the form that gets through, soon enough to be waited for; that is
// known the next time, and by the ways through a CDN.
func TestAPageThatIsStoppedByItsName(t *testing.T) {
	for _, stops := range []string{"reset", "page", "silence"} {
		t.Run(stops, func(t *testing.T) {
			s := newWebSite(t, stops, pageHost).at(t, pageAtCDN)
			e := pageEngine(pageAtCDN)
			if stops == "silence" {
				e.ApplyCDN(config.CDNSettings{Forms: []string{hellos.Whole, hellos.Split, hellos.Records}})
			}
			f, took, err := s.fetch(t, e, "/sub")
			if err != nil || string(f.Body) != pageBody || took > 10*time.Second {
				t.Fatalf("%q after %v, %v", f.Body, took, err)
			}
			time.Sleep(50 * time.Millisecond) // another to it may be under way
			conns, _ := s.what()
			t.Logf("after %v, over connections whose first records had %q", took.Round(10*time.Millisecond), conns)
			if last := conns[len(conns)-1]; last != fmt.Sprint(pageAtCDN, " ", hellos.Initial().Record) {
				t.Errorf("it came over one whose first record had %s", last)
			}
			known := e.knownOn("wifi home")
			if !known.Stops() || known.Goes() != hellos.Records {
				t.Errorf("known of the network: stops %v, goes %q", known.Stops(), known.Goes())
			}
			f, took, err = s.fetch(t, e, "/sub")
			if conns, _ := s.what(); err != nil || string(f.Body) != pageBody || len(conns) != 1 {
				t.Errorf("the next time: %q after %v, %v, over %q", f.Body, took, err, conns)
			}
			if chains := cdnChains(t, nil); e.helloWaits("wifi home", chains[7]) {
				t.Error("the ways through a CDN are not to go in the forms that hide their names")
			}
		})
	}
}

// A picture that belongs to a page comes as the page does. Where the network stops every
// connection after so much of it, it does not come; it is then not asked for again in each
// form, nor is anything learned of them.
func TestAPicture(t *testing.T) {
	for _, stops := range []string{"", "reset", "silence"} {
		t.Run(cmp.Or(stops, "nothing stops it"), func(t *testing.T) {
			s := newWebSite(t, stops, pageHost).at(t, pageAtCDN)
			if stops != "" {
				s.most = 40 << 10
			}
			e := pageEngine(pageAtCDN)
			if f, _, err := s.fetch(t, e, "/sub"); err != nil || string(f.Body) != pageBody {
				t.Fatalf("the page: %q, %v", f.Body, err)
			}
			s.what()
			ctx, cancel := context.WithTimeout(t.Context(), pageAsked+time.Second)
			defer cancel()
			began := time.Now()
			b, err := e.FetchPicture(ctx, s.url("/sub/icon"), "", nil, pictureBody)
			took := time.Since(began).Round(10 * time.Millisecond)
			if (err == nil) != (stops == "") || err == nil && len(b) != pictureBody {
				t.Errorf("%d bytes after %v, %v", len(b), took, err)
			}
			if stops == "reset" && took > time.Second {
				t.Errorf("it was given up after %v", took)
			}
			if conns, _ := s.what(); len(conns) != 1 {
				t.Errorf("it was asked for over %q", conns)
			}
			if known := e.knownOn("wifi home"); known.Stops() || known.Goes() != "" {
				t.Errorf("known of the network: stops %v, goes %q", known.Stops(), known.Goes())
			}
			if stops != "" {
				return
			}
			if _, err := e.FetchPicture(ctx, s.url("/sub/icon"), "", nil, pictureBody-1); !errors.Is(err, ErrLarge) {
				t.Errorf("one that is too large: %v", err)
			}
		})
	}
}

// Where the page's name is looked up falsely, or not at all, the page is found at the
// CDN; its address there is known from then on, and stands in for the false one.
func TestAPageWhoseNameIsLookedUpFalsely(t *testing.T) {
	for what, at := range map[string][]string{"to nowhere": {"10.10.34.36"}, "to the local network": {pageNear}, "not at all": nil} {
		t.Run(what, func(t *testing.T) {
			s := newWebSite(t, "", pageHost).at(t, pageAtCDN)
			e := pageEngine(at...)
			f, took, err := s.fetch(t, e, "/sub")
			if err != nil || string(f.Body) != pageBody || took > 5*time.Second {
				t.Fatalf("%q after %v, %v", f.Body, took, err)
			}
			t.Logf("after %v", took.Round(10*time.Millisecond))
			if e.knownOn("wifi home").Stops() {
				t.Error("the network is known to stop pages by their names")
			}
		})
	}
	// Where it was found stands in for the false address the next time.
	e := pageEngine("10.10.34.36")
	p := e.newPage(t.Context(), mustURL(t, "https://"+pageHost+"/sub"), "", "", nil)
	p.came = netip.MustParseAddr("104.16.0.9")
	p.got(&pageTry{form: hellos.Whole, atCDN: true}, nil)
	if p := e.newPage(t.Context(), mustURL(t, "https://"+pageHost+"/sub"), "", "", nil); !p.behind || p.near {
		t.Errorf("found at the CDN, it is not known to be there: behind %v, near %v", p.behind, p.near)
	}
}

// A page on the local network is asked for there, as it always was, and nowhere else.
func TestAPageOnTheLocalNetwork(t *testing.T) {
	s := newWebSite(t, "", pageHost).at(t, pageAtCDN).at(t, pageNear)
	f, _, err := s.fetch(t, pageEngine(pageNear), "/sub")
	if conns, _ := s.what(); err != nil || string(f.Body) != pageBody || len(conns) != 1 || !strings.HasPrefix(conns[0], pageNear) {
		t.Errorf("%q, %v, over %q", f.Body, err, conns)
	}
}

// Where a page is asked for, and in which forms, in turn.
func TestTheTriesOfAPage(t *testing.T) {
	const network = "wifi home"
	order := func(p *page) (out []string) {
		for _, try := range p.tries() {
			where := "own "
			if try.atCDN {
				where = "cdn "
			}
			out = append(out, where+try.form)
		}
		return out
	}
	of := func(e *Engine, chains ...config.Chain) *page {
		p := e.newPage(t.Context(), mustURL(t, "https://"+pageHost+"/sub"), "", "", chains)
		if len(p.cdn) == 0 || len(p.cdn) > pageInstead {
			t.Errorf("%d other addresses: %v", len(p.cdn), p.cdn)
		}
		return p
	}
	// Those that this system sends; of its name encrypted it has none.
	all := slices.DeleteFunc(slices.Clone(hellos.Forms), func(f string) bool { return f == hellos.ECH || !sendsForm(f) })
	with := func(where string, forms []string) (out []string) {
		for _, f := range forms {
			out = append(out, where+f)
		}
		return out
	}

	e := pageEngine("104.16.0.1")
	if p := of(e); !p.behind || !slices.Equal(order(p), with("cdn ", all)) {
		t.Errorf("behind the CDN: %v", order(p))
	}
	elsewhere := pageEngine("203.0.113.5")
	if p, want := of(elsewhere), slices.Concat([]string{"own whole", "cdn whole"}, with("own ", all[1:]), with("cdn ", all[1:])); p.behind || p.near || !slices.Equal(order(p), want) {
		t.Errorf("at a server of its own: %v, want %v", order(p), want)
	}
	for _, at := range []string{"10.10.34.36", "192.168.1.9", "198.18.0.7", "100.64.0.1"} {
		if p := of(pageEngine(at)); !p.near || !slices.Equal(order(p), append([]string{"own whole"}, with("cdn ", all)...)) {
			t.Errorf("at %s: %v", at, order(p))
		}
	}
	if p := of(pageEngine()); !p.own.IsZero() || !slices.Equal(order(p), with("cdn ", all)) {
		t.Errorf("looked up nowhere: %v", order(p))
	}

	// As the user says, or the page's servers; the addresses that work go first, the
	// user's before the server's, on the page's port.
	given := cdnChains(t, map[string]any{"names": []string{"a.example.test"}, "clean": []string{"203.0.113.9"}, "forms": []string{"split", "whole", "ech"}, "split": 3})
	p := of(e, given...)
	if !slices.Equal(order(p), []string{"cdn split", "cdn whole"}) || p.ways.Split != 3 || !slices.Equal(p.ways.Names, []string{"a.example.test"}) || p.cdn[0].String() != "203.0.113.9:443" {
		t.Errorf("as the server gives: %v, %+v, at %v", order(p), p.ways, p.cdn)
	}
	e.ApplyCDN(config.CDNSettings{Addresses: []string{"203.0.113.77:8443"}, Forms: []string{"whole", "oob"}, Split: 1})
	p = of(e, given...)
	if !slices.Equal(order(p), []string{"cdn whole", "cdn oob"}) || p.ways.Split != 1 || p.cdn[0].String() != "203.0.113.77:443" || p.cdn[1].String() != "203.0.113.9:443" {
		t.Errorf("as the user says: %v, %+v, at %v", order(p), p.ways, p.cdn)
	}
	e.ApplyCDN(config.CDNSettings{Forms: []string{"ech"}})
	if p := of(e); !slices.Equal(order(p), []string{"cdn whole"}) {
		t.Errorf("in no form there is: %v", order(p))
	}

	// What got through last goes first, where the network stops them.
	e.ApplyCDN(config.CDNSettings{})
	e.knownOn(network).Went(hellos.Records)
	if p := of(e); order(p)[0] != "cdn whole" {
		t.Errorf("on a network that stops none: %v", order(p))
	}
	e.knownOn(network).Stopped()
	e.knownOn(network).Went(hellos.Records)
	if p := of(e); order(p)[0] != "cdn records" || order(p)[1] != "cdn whole" || len(order(p)) != len(all) {
		t.Errorf("on one where the records got through: %v", order(p))
	}
}
