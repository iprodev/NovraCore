// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// stopping is a filter that stops a connection for the name it shows: it puts together what
// each to port 443 begins with, what it saw first of each byte standing, however that was cut
// up. Of one that shows name nothing passes from there on, and its far end is cut off (Accept),
// which has the client told that it is over; or, mute, not. And of any no more than most packets
// pass, both ways together, if that is not 0. One that goes by packets puts nothing together: it
// looks for a name in each by itself, and goes by the first that it sees.
type stopping struct {
	net.Listener
	name    string
	mute    bool
	packets bool
	most    int

	mu    sync.Mutex
	conns map[netip.AddrPort]*beginning
	shown map[string]int // how many showed each name
}

type beginning struct {
	first  uint32
	got    []byte
	have   []bool
	name   string
	far    *net.TCPConn
	passed int
}

func (f *stopping) pass(p packet) (passes bool) {
	const syn = 2
	of, port := p.src, p.dst.Port()
	if !p.up {
		of, port = p.dst, p.src.Port()
	}
	if port != 443 {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.conns[of]
	if p.up && p.flags&syn != 0 && (c == nil || c.first != p.seq+1) {
		c = &beginning{first: p.seq + 1}
		f.conns[of] = c
	}
	if c == nil {
		return true
	}
	if f.most > 0 && c.passed >= f.most {
		return false
	}
	defer func() {
		if passes {
			c.passed++
		}
	}()
	if !p.up || p.flags&syn != 0 || c.name != "" {
		return c.name != f.name
	}
	if f.packets {
		if c.name = readName(p.payload); c.name == "" && bytes.Contains(p.payload, []byte(f.name)) {
			c.name = f.name
		}
	} else {
		at := int(p.seq - c.first)
		for len(c.got) < at+len(p.payload) {
			c.got, c.have = append(c.got, 0), append(c.have, false)
		}
		for i, b := range p.payload {
			if !c.have[at+i] {
				c.got[at+i], c.have[at+i] = b, true
			}
		}
		whole := slices.Index(c.have, false)
		if whole < 0 {
			whole = len(c.have)
		}
		c.name = readName(c.got[:whole])
	}
	if c.name == "" {
		return true
	}
	f.shown[c.name]++
	if c.name != f.name {
		return true
	}
	if c.far != nil && !f.mute {
		cutOff(c.far)
	}
	return false
}

// read is how many connections showed each name.
func (f *stopping) read() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.shown)
}

func cutOff(c *net.TCPConn) {
	c.SetLinger(0)
	c.Close()
}

// Accept is of the far end, where what the filter stopped is cut off.
func (f *stopping) Accept() (net.Conn, error) {
	conn, err := f.Listener.Accept()
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.conns[conn.RemoteAddr().(*net.TCPAddr).AddrPort()]; c != nil {
		if c.far = conn.(*net.TCPConn); c.name == f.name && !f.mute {
			cutOff(c.far)
		}
	}
	return conn, nil
}

// said is what a program wrote, readable while it still does.
type said struct {
	mu   sync.Mutex
	text strings.Builder
}

func (s *said) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.Write(p)
}

func (s *said) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.String()
}

// The programs themselves, on a network that stops each connection which shows the server's
// name, whole or in pieces, and on which there is the CDN over TCP and nothing else: behind a
// decoy alone does one get through, and it does. That takes all there is to a decoy: how far
// the CDN is, measured as the engine measures it, another's name on the way there, and what is
// meant in its place.
//
// And where the network says nothing of what it stops, and stops every connection after few
// packets besides: whatever else the client tries hangs, for a minute if it is let, and that is
// not waited for.
//
// And on a system that sends the decoy itself again, as an old phone's does: the CDN answers that,
// and the next is inside the message.
func TestTheProgramConnectsWhereOnlyADecoyGetsThrough(t *testing.T) {
	const name = "hidden.example.test"
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	programs := t.TempDir()
	novra, tunnelserver, older := filepath.Join(programs, "novra"), filepath.Join(programs, "tunnelserver"), filepath.Join(programs, "older")
	build := exec.Command("go", "build", "-o", programs+string(filepath.Separator), "github.com/iprodev/novracore/cmd/novra", "github.com/iprodev/novracore/internal/e2e/tunnelserver")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the programs: %v\n%s", err, out)
	}
	build = exec.Command("go", "build", "-ldflags", "-X github.com/iprodev/novracore/internal/decoy.asIf=copies", "-o", older, "github.com/iprodev/novracore/cmd/novra")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the client as on an older system: %v\n%s", err, out)
	}
	cert, _ := certificate(t, name)
	ca := filepath.Join(programs, "ca.pem")
	must(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600))
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "from the site") }))
	defer site.Close()
	at := site.Listener.Addr().String()

	for _, tc := range []struct {
		what, kind string
		filter     *stopping
		within     time.Duration
		client     string
	}{
		{"cdn", server.InboundCDN, &stopping{}, time.Minute, novra},
		{"xhttp", server.InboundXHTTP, &stopping{}, time.Minute, novra},
		{"cdn, nothing said, and few packets of each", server.InboundCDN, &stopping{mute: true, most: 48}, 40 * time.Second, novra},
		{"cdn, each packet looked at by itself", server.InboundCDN, &stopping{packets: true}, time.Minute, novra},
		{"cdn, on a system that sends a decoy itself again", server.InboundCDN, &stopping{packets: true}, time.Minute, older},
		{"xhttp, on a system that sends a decoy itself again", server.InboundXHTTP, &stopping{packets: true}, time.Minute, older},
	} {
		t.Run(tc.what, func(t *testing.T) {
			kind, novra := tc.kind, tc.client
			start := func(what string, cmd *exec.Cmd, start func() error) *said {
				t.Helper()
				out := &said{}
				cmd.Stdout, cmd.Stderr = out, out
				must(t, start())
				t.Cleanup(func() {
					cmd.Process.Kill()
					cmd.Wait()
					if t.Failed() {
						t.Logf("%s:\n%s", what, out)
					}
				})
				return out
			}

			// The server, which is not on the network: the CDN alone knows where it is.
			free, err := net.Listen("tcp4", "127.0.0.1:0")
			must(t, err)
			behind := free.Addr().String()
			free.Close()
			dir := t.TempDir()
			private, _, err := server.GenerateKey()
			must(t, err)
			must(t, os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(private)), 0o600))
			user, err := server.NewUser("hemn")
			must(t, err)
			config := filepath.Join(dir, "config.json")
			must(t, (&server.File{
				State: "state.json", Exit: server.Exit{AllowPrivate: true}, Users: []server.User{user},
				Inbounds: []server.Inbound{{Type: kind, Listen: behind, Address: farIP, Host: name, Path: "/a-secret-path", Forms: []string{"whole", "decoy", "split"}}},
			}).WriteFile(config))
			s, err := server.Open(config, nil)
			must(t, err)
			link, err := s.UserLink("hemn")
			must(t, err)
			serves := exec.Command(tunnelserver, "-config", config)
			start("the server", serves, serves.Start)
			for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				c, err := net.Dial("tcp4", behind)
				if err == nil {
					c.Close()
					break
				}
				if time.Now().After(end) {
					t.Fatalf("the server is not there: %v", err)
				}
			}

			// The CDN, twelve routers away, which passes on what it is asked by name.
			r := newRoad(t, 12, 5)
			filter := tc.filter
			filter.name, filter.conns, filter.shown = name, map[netip.AddrPort]*beginning{}, map[string]int{}
			r.far.in(t, func() { filter.Listener, err = net.Listen("tcp4", farIP+":443") })
			must(t, err)
			quiet := log.New(io.Discard, "", 0)
			arrived := make(chan string, 256) // the names it was asked by that are not its own
			cdn := &http.Server{ErrorLog: quiet, Handler: &httputil.ReverseProxy{ErrorLog: quiet, FlushInterval: -1,
				Rewrite: func(r *httputil.ProxyRequest) { r.Out.URL.Scheme, r.Out.URL.Host = "http", behind },
			}, TLSConfig: &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if h.ServerName != name {
					arrived <- h.ServerName
				}
				return &cert, nil
			}}}
			go cdn.ServeTLS(filter, "", "")
			t.Cleanup(func() { cdn.Close() })
			r.watch(filter.pass, nil)

			// The client.
			r.near.in(t, func() {
				var lo netlink.Link
				if lo, err = netlink.LinkByName("lo"); err == nil {
					err = netlink.LinkSetUp(lo)
				}
			})
			must(t, err)
			store := filepath.Join(dir, "store")
			if out, err := exec.Command(novra, "settings", "set", "-dir", store, "health.targets", at).CombinedOutput(); err != nil {
				t.Fatalf("novra settings set: %v\n%s", err, out)
			}
			connects := exec.Command(novra, "connect", "-v", "-dir", store, "-listen", "127.0.0.1:1080", link)
			connects.Env = append(os.Environ(), "SSL_CERT_FILE="+ca)
			began := time.Now()
			says := start("the client", connects, func() (err error) {
				r.near.in(t, func() { err = connects.Start() })
				return err
			})
			connected := regexp.MustCompile(`msg=connected .*chain="?relay > ([^ "]+)`)
			var over []string
			for ; over == nil; time.Sleep(20 * time.Millisecond) {
				if over = connected.FindStringSubmatch(says.String()); over == nil && time.Since(began) > tc.within {
					t.Fatalf("not connected in %v; the names that were shown: %v", time.Since(began).Round(time.Second), filter.read())
				}
			}
			took := time.Since(began).Round(10 * time.Millisecond)
			if form := kind + ":decoy"; over[1] != form {
				t.Errorf("connected over %s, and only %s gets through", over[1], form)
			}
			var conn net.Conn
			r.near.in(t, func() { conn, err = net.Dial("tcp4", "127.0.0.1:1080") })
			must(t, err)
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			to, err := transport.ParseAddress(at)
			must(t, err)
			must(t, socks5.Connect(conn, to))
			io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
			if page, err := io.ReadAll(conn); err != nil || !strings.HasSuffix(string(page), "from the site") {
				t.Errorf("a page through the tunnel: %q, %v", page, err)
			}
			if filter.read()[name] == 0 {
				t.Error("nothing was stopped: this is not the network it is to be")
			}
			if again := strings.Contains(says.String(), "this system sent a decoy itself again"); again != (novra == older) {
				t.Errorf("a system that sends the decoy itself again: %v, known to: %v", novra == older, again)
			} else if n := len(arrived); n > 0 != again {
				t.Errorf("the CDN was asked for another name %d times", n)
			}
			t.Logf("connected over %s after %v; the names that were shown: %v", over[1], took, filter.read())
		})
	}
}
