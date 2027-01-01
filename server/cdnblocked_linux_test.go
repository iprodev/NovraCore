// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
)

// filtered is a network in front of a CDN: a connection whose first packet has one of stops in it is
// cut, and, if most is set, every one once so many bytes came from the CDN.
type filtered struct {
	to string

	mu      sync.Mutex
	stops   []string
	shut    bool // every connection is cut
	most    int64
	refuses func(ip string) bool // the CDN does not have the server there
}

func (f *filtered) listen(t *testing.T, ip string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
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
			go f.pass(c.(*net.TCPConn), ip)
		}
	}()
}

func (f *filtered) pass(c *net.TCPConn, ip string) {
	defer c.Close()
	first := make([]byte, 4096)
	n, err := c.Read(first)
	if err != nil {
		return
	}
	f.mu.Lock()
	// It reads the first packet alone, and does not put together what came in two.
	stopped := f.shut || packetsOf(c) == 1 && slices.ContainsFunc(f.stops, func(name string) bool { return bytes.Contains(first[:n], []byte(name)) })
	most, refuses := f.most, f.refuses != nil && f.refuses(ip)
	f.mu.Unlock()
	if stopped {
		c.SetLinger(0)
		return
	}
	to, err := net.Dial("tcp4", f.to)
	if err != nil {
		return
	}
	defer to.Close()
	if refuses {
		fmt.Fprintf(to, "refuse ") // which the CDN reads ahead of it all
	} else {
		fmt.Fprintf(to, "accept ")
	}
	to.Write(first[:n])
	go func() { io.Copy(to, c); to.(*net.TCPConn).CloseWrite() }()
	if most == 0 {
		io.Copy(c, to)
		return
	}
	io.CopyN(c, to, most)
	io.Copy(io.Discard, to) // nothing comes any more, and nobody says why
}

// packetsOf is how many packets with something in them came on c.
func packetsOf(c *net.TCPConn) (n uint32) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	raw.Control(func(fd uintptr) {
		if i, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			n = i.Data_segs_in
		}
	})
	return n
}

// marked is the CDN's listener: each connection is told ahead whether the server is to be had there.
type marked struct{ net.Listener }

type markedConn struct {
	net.Conn
	refuses bool
}

func (m marked) Accept() (net.Conn, error) {
	c, err := m.Listener.Accept()
	if err != nil {
		return nil, err
	}
	word := make([]byte, 7)
	if _, err := io.ReadFull(c, word); err != nil {
		c.Close()
		return c, nil
	}
	return markedConn{c, string(word) == "refuse "}, nil
}

// A search for addresses of the CDN where the network cuts every connection that shows the server's
// name: the addresses are found by a name that it lets through, and the way is carried through them in
// the form that gets there, until there are as many as are wanted, though some do not have the
// server. Where each connection is stopped soon those at which the server answered are found. And a CDN
// that has none of the names is asked for the server's own.
func TestASearchOfTheCDNWhereTheNameIsBlocked(t *testing.T) {
	const own, stopped, open = "cdn.novra.test", "stopped.novra.test", "open.novra.test"
	cdnPort := freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", cdnPort), Host: own, Path: "/a-secret-path", Forms: []string{"whole", "split"}})
	})
	// The CDN has the server's name and, where it is the big one, the others.
	caPEM, cert := testCA(t, own, stopped, open)
	origin, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", cdnPort))
	proxy := httputil.NewSingleHostReverseProxy(origin)
	edge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(connKey{}).(*tls.Conn); ok && c.NetConn().(markedConn).refuses {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	edge.Listener = marked{edge.Listener}
	var mu sync.Mutex
	others := true
	edge.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if h.ServerName == own || others {
			return &cert, nil
		}
		return nil, fmt.Errorf("no such name here: %q", h.ServerName)
	}}
	edge.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }
	edge.StartTLS()
	defer edge.Close()

	f := &filtered{to: edge.Listener.Addr().String()}
	port := freePort(t, false)
	const addresses = 20
	for i := range addresses {
		f.listen(t, fmt.Sprintf("127.0.1.%d", i+1), port)
	}
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var forms []string
	for i, c := range p.Chains {
		if c.Session != nil && c.Session.Type == "cdn" {
			forms = append(forms, c.Session.Form())
			p.Chains[i] = withOptions(t, c, func(o map[string]any) { o["server"], o["ca"] = own+".invalid:"+strconv.Itoa(port), string(caPEM) })
		}
	}
	if !slices.Equal(forms, []string{"whole", "split"}) {
		t.Fatalf("the ways through the CDN: %q", forms)
	}
	dest, _ := payloadServer(t, 1<<16)

	for _, tc := range []struct {
		name    string
		stops   []string
		shut    bool
		refuses func(ip string) bool
		most    int64
		own     bool // the CDN has the server's name alone
		found   int
		works   bool
		state   string
		tried   int // addresses the way is carried through, at the most
	}{
		{name: "nothing is stopped", found: 4, works: true, state: "done", tried: 4},
		{name: "its name is cut", stops: []string{own}, found: 4, works: true, state: "done", tried: 4},
		{name: "and the first of the names that are let through elsewhere", stops: []string{own, stopped}, found: 4, works: true, state: "done", tried: 4},
		{name: "eight of the twenty do not have the server", stops: []string{own}, refuses: func(ip string) bool { return strings.ContainsAny(ip[len(ip)-1:], "1234") }, found: 4, works: true, state: "done", tried: 12},
		{name: "none has", refuses: func(string) bool { return true }, state: "failed", tried: 12},
		{name: "every connection is stopped soon", most: 20 << 10, found: 4, state: "done", tried: 4},
		{name: "another CDN", own: true, found: 4, works: true, state: "done", tried: 4},
		{name: "another CDN, its name cut", stops: []string{own}, own: true, found: 4, works: true, state: "done", tried: 4},
		{name: "nothing gets through", shut: true, state: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.mu.Lock()
			f.stops, f.shut, f.most, f.refuses = tc.stops, tc.shut, tc.most, tc.refuses
			f.mu.Unlock()
			mu.Lock()
			others = !tc.own
			mu.Unlock()
			e := engine.New(engine.Config{Registry: builtin.Registry()})
			e.ApplyCDN(config.CDNSettings{Names: []string{stopped, open}})
			sub := e.Subscribe()
			defer sub.Cancel()
			var kept []string
			began := time.Now()
			if err := e.ScanCDN(p, engine.CDNScanOptions{Chain: -1, Ranges: []string{"127.0.1.0/26"}, Want: 4, URL: dest.URL,
				Done: func(_ int, found []string) { kept = found }}); err != nil {
				t.Fatal(err)
			}
			var end, checking *engine.CDNScanUpdate
			for timeout := time.After(2 * time.Minute); end == nil; {
				select {
				case u := <-sub.C:
					switch s := u.CDNScan; {
					case s == nil || s.State == "searching":
					case s.State == "checking":
						checking = s
					default:
						end = s
					}
				case <-timeout:
					t.Fatal("the search did not end")
				}
			}
			t.Logf("%v: %s, %d found", time.Since(began).Round(time.Millisecond), end.State, len(end.Found))
			if end.State != tc.state || len(kept) != len(end.Found) {
				t.Fatalf("the search ended %+v, and %v is kept", end, kept)
			}
			if len(end.Found) != tc.found {
				t.Errorf("found %+v", end.Found)
			}
			for _, a := range end.Found {
				if a.Works != tc.works || a.Stopped == tc.works || !slices.Contains(kept, a.Address) {
					t.Errorf("found %+v, kept %v", a, kept)
				}
			}
			if checking == nil != (tc.tried == 0) || tc.tried > 0 && (len(checking.Found) != addresses || checking.Done > tc.tried) {
				t.Errorf("while it was checked: %+v", checking)
			}
		})
	}
}

type connKey struct{}
