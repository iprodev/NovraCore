// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// freePort finds a port free on the loopback, for TCP and, if udp, UDP too. It is none that
// the system gives a connection for its own end (from 32768 on, on Linux): one made
// meanwhile might have it before the server does.
func freePort(t *testing.T, udp bool) int {
	t.Helper()
	for range 400 {
		port := 10000 + rand.IntN(20000)
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		// A port given once is not given again: a TCP port and a UDP
		// one may otherwise be the same, and two ways then clash.
		portsGiven.Lock()
		given := portsGiven.m[port]
		if portsGiven.m == nil {
			portsGiven.m = map[int]bool{}
		}
		portsGiven.m[port] = true
		portsGiven.Unlock()
		if given {
			ln.Close()
			continue
		}
		if !udp {
			ln.Close()
			return port
		}
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		ln.Close()
		if err == nil {
			pc.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// portsGiven are the ports freePort gave.
var portsGiven struct {
	sync.Mutex
	m map[int]bool
}

// testServer is a server run from a file in a directory of its own.
type testServer struct {
	*Server
	path  string
	token string
	api   string
	stop  func()
	// client calls the API; over HTTPS it checks the certificate's pin.
	client *http.Client
	pin    string
}

// pinnedClient trusts the one certificate whose key has pin, as a panel
// does.
func pinnedClient(pin string) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // the pin is checked instead
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if hex.EncodeToString(sum[:]) != pin {
				return errors.New("not the server's certificate")
			}
			return nil
		},
	}}}
}

func startServer(t *testing.T, mutate func(f *File)) *testServer {
	t.Helper()
	dir := t.TempDir()
	priv, _, _ := noise.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(noise.FormatKey(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, dnsPort, apiPort := freePort(t, false), freePort(t, true), freePort(t, false)
	alice, _ := NewUser("alice")
	f := &File{
		Exit: Exit{AllowPrivate: true},
		Inbounds: []Inbound{
			{Type: InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test"},
			{Type: InboundDNS, Listen: fmt.Sprintf("127.0.0.1:%d", dnsPort), Zone: "t.novra.test", Resolvers: []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)}},
		},
		Users: []User{alice},
		API:   &API{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), Token: NewToken()},
		State: "state.json",
	}
	if mutate != nil {
		mutate(f)
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	return runServer(t, path)
}

func runServer(t *testing.T, path string) *testServer {
	t.Helper()
	return runServerWith(t, path, nil, nil)
}

// runServerWith is runServer with a log, and with the server as prepare makes it before it runs.
func runServerWith(t *testing.T, path string, log *slog.Logger, prepare func(*Server)) *testServer {
	t.Helper()
	s, err := Open(path, log)
	if err != nil {
		t.Fatal(err)
	}
	if prepare != nil {
		prepare(s)
	}
	// No test asks the internet for the names it makes up.
	s.ech.look = func(context.Context, string) ([]byte, error) { return nil, errors.New("not looked up in tests") }
	s.machine.interfaces = func() []string { return nil }
	s.machine.lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("not looked up in tests") }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	ts := &testServer{Server: s, path: path, token: s.File().API.Token, api: "http://" + s.File().API.Listen, client: http.DefaultClient}
	if s.File().API.TLS {
		_, pin, err := APITLS(filepath.Dir(path), s.File().API)
		if err != nil {
			t.Fatal(err)
		}
		ts.api, ts.client, ts.pin = "https://"+s.File().API.Listen, pinnedClient(pin), pin
	}
	stopped := false
	ts.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}
	t.Cleanup(ts.stop)
	// Wait for the API to answer: everything is listening by then.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := ts.call("GET", "/api/status", nil, nil); err == nil {
			return ts
		}
		select {
		case err := <-done:
			stopped = true
			t.Fatalf("the server stopped as it started: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the server did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// call asks the management API; out, if not nil, gets the answer.
func (ts *testServer) call(method, path string, body, out any) (int, error) {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ts.api+path, r)
	req.Header.Set("Authorization", "Bearer "+ts.token)
	resp, err := ts.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// payloadServer serves n bytes of a known pattern.
func payloadServer(t *testing.T, n int) (*httptest.Server, []byte) {
	t.Helper()
	body := bytes.Repeat([]byte("novra-0123456789"), n/16+1)[:n]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, body
}

// connect builds one chain of a link.
func connect(t *testing.T, link string, index int) (*chain.Chain, error) {
	t.Helper()
	return connectWithin(t, link, index, 20*time.Second)
}

// connectWithin builds one chain of a link, giving up after d.
func connectWithin(t *testing.T, link string, index int, d time.Duration) (*chain.Chain, error) {
	t.Helper()
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if index >= len(p.Chains) {
		t.Fatalf("the link has %d chains", len(p.Chains))
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[index])
}

// fetch gets url through a chain.
func fetch(t *testing.T, ch *chain.Chain, url string) ([]byte, error) {
	t.Helper()
	resp, err := clientOver(t, ch).Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// clientOver is an HTTP client whose connections go through ch.
func clientOver(t *testing.T, ch *chain.Chain) *http.Client {
	t.Helper()
	d, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			a, err := transport.ParseAddress(addr)
			if err != nil {
				return nil, err
			}
			return d.DialStream(ctx, a)
		},
		DisableKeepAlives: true,
	}}
}

type accounter interface {
	Account(context.Context) (relay.Account, error)
}

func TestUsersOverEveryWay(t *testing.T) {
	ts := startServer(t, nil)
	dest, body := payloadServer(t, 96<<10)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var ways []string
	for _, c := range p.Chains {
		ways = append(ways, c.Stages())
	}
	var names, want []string
	for _, form := range hellos.Straight {
		names, want = append(names, "tls "+form), append(want, "relay > tls:"+form+" > direct")
	}
	names, want = append(names, "dns"), append(want, "relay > noise-kcp > dns > dns")
	if !slices.Equal(ways, want) {
		t.Fatalf("alice's link: %q", ways)
	}
	if p.Name != "novra.test (alice)" || p.ID != "novra-test" {
		t.Errorf("profile %q, %q", p.ID, p.Name)
	}
	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			ch, err := connect(t, link, i)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			got, err := fetch(t, ch, dest.URL)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("fetched %d bytes, %v", len(got), err)
			}
			// Over DNS on a busy runner, with the race detector, an
			// answer can take a while.
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			a, err := ch.Stages()[0].(accounter).Account(ctx)
			if err != nil || a.Name != "alice" || a.Down < int64(len(body)) || a.Quota != 0 || !a.Expires.IsZero() {
				t.Errorf("alice's account: %+v, %v", a, err)
			}
		})
	}
	var users []UserView
	if _, err := ts.call("GET", "/api/users", nil, &users); err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Name != "alice" || users[0].Down < 2*int64(len(body)) || users[0].State != "active" {
		t.Errorf("users: %+v", users)
	}

	// A user the server does not know is not answered, over either way.
	stranger, _ := NewUser("stranger")
	sp, err := UserProfile(ts.File(), ts.PublicKey(), ts.pins(ts.File()), nil, &stranger)
	if err != nil {
		t.Fatal(err)
	}
	strangerLink, _ := config.EncodeLink(sp)
	for i := range 2 {
		ch, err := connectWithin(t, strangerLink, i, 4*time.Second)
		var refused *noise.RefusedError
		if err == nil || errors.As(err, &refused) {
			t.Errorf("chain %d: a stranger got %v", i, err)
		}
		if ch != nil {
			ch.Close()
		}
	}
	// Nor is a client without a key, where none is let in.
	keyless, _ := ts.KeylessLink()
	if ch, err := connectWithin(t, keyless, 1, 4*time.Second); err == nil {
		ch.Close()
		t.Error("a client without a key got in")
	}
}

// get asks the TLS inbound for a page, as a browser would.
func get(t *testing.T, addr, path string) (int, string) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "novra.test", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if p := conn.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Errorf("ALPN: %q", p)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: novra.test\r\nConnection: close\r\n\r\n", path)
	data, _ := io.ReadAll(conn)
	resp := string(data)
	var code int
	fmt.Sscanf(resp, "HTTP/1.1 %d", &code)
	return code, resp
}

func TestTheDecoy(t *testing.T) {
	ts := startServer(t, nil)
	addr := ts.File().Inbounds[0].Listen
	if code, resp := get(t, addr, "/"); code != 200 || !strings.Contains(resp, "<h1>Welcome</h1>") {
		t.Errorf("the page: %d\n%s", code, resp)
	}
	if code, _ := get(t, addr, "/admin"); code != 404 {
		t.Errorf("another path: %d", code)
	}

	// With a web server named, it answers instead.
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "a real site, asked for %s", r.URL.Path)
	}))
	defer site.Close()
	ts2 := startServer(t, func(f *File) { f.Inbounds[0].Decoy = strings.TrimPrefix(site.URL, "http://") })
	if code, resp := get(t, ts2.File().Inbounds[0].Listen, "/blog"); code != 200 || !strings.Contains(resp, "a real site, asked for /blog") {
		t.Errorf("through the decoy: %d\n%s", code, resp)
	}
}

func TestQuotaAndTheAPI(t *testing.T) {
	ts := startServer(t, func(f *File) {
		bob, _ := NewUser("bob")
		bob.Quota = 100e3
		f.Users = append(f.Users, bob)
	})
	dest, body := payloadServer(t, 1<<20)
	link, _ := ts.UserLink("bob")

	// Bob's quota runs out in the middle of a download: his session is
	// ended, and he is told so when he comes again.
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fetch(t, ch, dest.URL)
	ch.Close()
	if err == nil && bytes.Equal(got, body) {
		t.Fatal("bob downloaded more than his quota")
	}
	var bobNow UserView
	ts.call("GET", "/api/users/bob", nil, &bobNow)
	// What gets past the cut is at most what one write carries.
	if bobNow.Used > 100e3+64<<10 {
		t.Errorf("bob moved %d bytes on a quota of 100 kB", bobNow.Used)
	}
	_, err = connect(t, link, 0)
	var refused *noise.RefusedError
	if !errors.As(err, &refused) || refused.Reason != noise.UsedUp {
		t.Fatalf("bob came again: %v", err)
	}
	var v UserView
	if _, err := ts.call("GET", "/api/users/bob", nil, &v); err != nil || v.State != "used up" || v.Link != link {
		t.Errorf("bob: %+v, %v", v, err)
	}

	// More quota lets him in again.
	if _, err := ts.call("PATCH", "/api/users/bob", map[string]any{"quota": "10MB"}, &v); err != nil || v.Quota != 10e6 || v.State != "active" {
		t.Fatalf("more quota: %+v, %v", v, err)
	}
	ch, err = connect(t, link, 0)
	if err != nil {
		t.Fatalf("bob with more quota: %v", err)
	}
	ch.Close()
	if _, err := ts.call("PATCH", "/api/users/bob", map[string]any{"reset": true}, &v); err != nil || v.Used != 0 {
		t.Errorf("reset: %+v, %v", v, err)
	}

	// A user added through the API gets a link that works.
	if code, err := ts.call("POST", "/api/users", map[string]any{"name": "dave", "days": 30, "quota": "1GB"}, &v); err != nil || code != http.StatusCreated {
		t.Fatalf("add dave: %d, %v", code, err)
	}
	if v.Name != "dave" || v.Quota != 1e9 || v.ExpiresAt.Sub(time.Now()) < 29*24*time.Hour || v.Link == "" {
		t.Errorf("dave: %+v", v)
	}
	daveLink := v.Link
	ch, err = connect(t, daveLink, 1)
	if err != nil {
		t.Fatalf("dave over DNS: %v", err)
	}
	ch.Close()
	if code, _ := ts.call("POST", "/api/users", map[string]any{"name": "dave"}, nil); code != http.StatusConflict {
		t.Errorf("dave again: %d", code)
	}
	if code, _ := ts.call("POST", "/api/users", map[string]any{"name": "no spaces"}, nil); code != http.StatusBadRequest {
		t.Errorf("a bad name: %d", code)
	}

	// Turned off, he is told so; removed, he hears nothing.
	if _, err := ts.call("PATCH", "/api/users/dave", map[string]any{"disabled": true}, &v); err != nil || v.State != "disabled" {
		t.Fatalf("turn dave off: %+v, %v", v, err)
	}
	_, err = connect(t, daveLink, 0)
	if !errors.As(err, &refused) || refused.Reason != noise.Disabled {
		t.Errorf("dave turned off: %v", err)
	}
	if code, err := ts.call("DELETE", "/api/users/dave", nil, nil); err != nil || code != http.StatusNoContent {
		t.Fatalf("remove dave: %d, %v", code, err)
	}
	_, err = connectWithin(t, daveLink, 0, 4*time.Second)
	if err == nil || errors.As(err, &refused) {
		t.Errorf("dave removed: %v", err)
	}
	if code, _ := ts.call("GET", "/api/users/dave", nil, nil); code != http.StatusNotFound {
		t.Errorf("dave removed, asked for: %d", code)
	}

	// The file holds every change.
	f, err := ReadFile(ts.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.User("dave"); ok {
		t.Error("dave is still in the file")
	}
	if bob, _ := f.User("bob"); bob.Quota != 10e6 {
		t.Errorf("bob in the file: %+v", bob)
	}

	// A user written into the file by hand comes in with a reload.
	erin, _ := NewUser("erin")
	f.Users = append(f.Users, erin)
	if err := f.WriteFile(ts.path); err != nil {
		t.Fatal(err)
	}
	if code, err := ts.call("POST", "/api/reload", nil, nil); err != nil || code != http.StatusNoContent {
		t.Fatalf("reload: %d, %v", code, err)
	}
	erinLink, err := ts.UserLink("erin")
	if err != nil {
		t.Fatal(err)
	}
	ch, err = connect(t, erinLink, 0)
	if err != nil {
		t.Fatalf("erin: %v", err)
	}
	ch.Close()

	// Without the token, nothing.
	ts.token = "wrong"
	if code, _ := ts.call("GET", "/api/users", nil, nil); code != http.StatusUnauthorized {
		t.Errorf("a wrong token: %d", code)
	}
}

func TestKeylessAndWhatIsKept(t *testing.T) {
	ts := startServer(t, func(f *File) { f.Keyless = true })
	dest, body := payloadServer(t, 32<<10)
	link, err := ts.KeylessLink()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connect(t, link, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fetch(t, ch, dest.URL)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("a client without a key: %d bytes, %v", len(got), err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, err = ch.Stages()[0].(accounter).Account(ctx)
	cancel()
	if transport.CodeOf(err) != transport.DialNotAllowed {
		t.Errorf("a client without a key asked for its account: %v", err)
	}
	ch.Close()
	var st StatusView
	if _, err := ts.call("GET", "/api/status", nil, &st); err != nil || st.Keyless == nil || st.Keyless.Down < int64(len(body)) || len(st.Inbounds) != 2 {
		t.Errorf("status: %+v, %v", st, err)
	}

	// What was used is written when the server stops, and read when it
	// starts again.
	ts.stop()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(ts.path), "state.json"))
	if err != nil || !strings.Contains(string(data), `"keyless"`) {
		t.Fatalf("the state file: %s, %v", data, err)
	}
	again := runServer(t, ts.path)
	if u := again.book.usage()[KeylessName]; u.Down < int64(len(body)) {
		t.Errorf("after starting again: %+v", u)
	}
}

// The API over HTTPS, as a panel reaches it: its certificate checked by
// its key's pin, the server's version and since when it runs in its
// status; plain HTTP and another pin get nowhere.
func TestAPIOverHTTPS(t *testing.T) {
	ts := startServer(t, func(f *File) { f.API.TLS = true })
	var st StatusView
	if _, err := ts.call("GET", "/api/status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if st.Since.IsZero() || time.Since(st.Since) > time.Minute || st.Users != 1 {
		t.Errorf("status: %+v", st)
	}
	if resp, err := http.Get("http://" + ts.File().API.Listen + "/api/status"); err == nil {
		resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Errorf("plain HTTP answered %d", resp.StatusCode)
		}
	}
	other := *ts
	other.client = pinnedClient(strings.Repeat("0", 64))
	if _, err := other.call("GET", "/api/status", nil, nil); err == nil {
		t.Error("a client with another pin was answered")
	}
	// The certificate stays: its pin is the same the next time.
	if _, pin, err := APICertificate(filepath.Dir(ts.path)); err != nil || pin != ts.pin {
		t.Errorf("the pin changed: %v", err)
	}

	// A certificate from files instead: the API serves it, by its pin.
	_, cert := testCA(t, "api.novra.test")
	dir := t.TempDir()
	certPEM, keyPEM := pemOf(t, cert)
	os.WriteFile(filepath.Join(dir, "api-le.crt"), certPEM, 0o644)
	os.WriteFile(filepath.Join(dir, "api-le.key"), keyPEM, 0o600)
	ts2 := startServer(t, func(f *File) {
		f.API.TLS, f.API.Certificate, f.API.CertificateKey = true, filepath.Join(dir, "api-le.crt"), filepath.Join(dir, "api-le.key")
	})
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if ts2.pin != hex.EncodeToString(sum[:]) {
		t.Errorf("the pin of the file's certificate: %s", ts2.pin)
	}
	if _, err := ts2.call("GET", "/api/status", nil, nil); err != nil {
		t.Error(err)
	}
	if err := (&File{API: &API{Listen: ":1", Token: NewToken(), Certificate: "a.crt"}}).Validate(); err == nil {
		t.Error("a certificate without its key")
	}
}

// pemOf is a certificate and its key in PEM.
func pemOf(t *testing.T, cert tls.Certificate) (certPEM, keyPEM []byte) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cert.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// A management API whose address something else has does not keep the
// ways from being served; it comes up once the address is free.
func TestAnAPIWhoseAddressIsTaken(t *testing.T) {
	before := apiRetryEvery
	apiRetryEvery = 100 * time.Millisecond
	t.Cleanup(func() { apiRetryEvery = before })
	holder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	priv, _, _ := noise.GenerateKey()
	os.WriteFile(filepath.Join(dir, "server.key"), []byte(noise.FormatKey(priv)+"\n"), 0o600)
	tlsPort := freePort(t, false)
	alice, _ := NewUser("alice")
	f := &File{
		Exit:     Exit{AllowPrivate: true},
		Inbounds: []Inbound{{Type: InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test"}},
		Users:    []User{alice},
		API:      &API{Listen: holder.Addr().String(), Token: NewToken()},
		State:    "state.json",
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	dest, body := payloadServer(t, 64<<10)
	link, _ := s.UserLink("alice")
	for range 100 { // no API says when the way is there
		if c, err := net.Dial("tcp", f.Inbounds[0].Listen); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatalf("the TLS way with the API's address taken: %v", err)
	}
	got, err := fetch(t, ch, dest.URL)
	ch.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("through the TLS way: %v", err)
	}

	holder.Close()
	ts := &testServer{Server: s, token: f.API.Token, api: "http://" + f.API.Listen, client: http.DefaultClient}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := ts.call("GET", "/api/status", nil, nil); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the API did not come up once its address was free")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type reporter interface {
	Report(context.Context, relay.Report) error
}

// A client's report is kept with its user and without its address, and
// a session may send only a few.
func TestReports(t *testing.T) {
	ts := startServer(t, nil)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	sent := relay.Report{Engine: "v0.40.0", OS: "android", Operator: "432-35", Tries: []relay.Try{
		{Way: "tls", Form: "whole", Port: 443, OK: true, MS: 420},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range reportsAtOnce + 2 {
		err := ch.Stages()[0].(reporter).Report(ctx, sent)
		if want := i < reportsAtOnce; (err == nil) != want {
			t.Fatalf("report %d: %v", i, err)
		}
	}
	var got struct{ Reports []Report }
	if _, err := ts.call("GET", "/api/reports", nil, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Reports) != reportsAtOnce {
		t.Fatalf("%d reports kept", len(got.Reports))
	}
	r := got.Reports[0]
	if r.User != "alice" || r.Country != "" || r.Time.IsZero() || r.Operator != "432-35" || len(r.Tries) != 1 || !r.Tries[0].OK {
		t.Errorf("report: %+v", r)
	}
	last := got.Reports[len(got.Reports)-1]
	if _, err := ts.call("GET", "/api/reports?after="+strconv.FormatInt(r.Seq, 10), nil, &got); err != nil || len(got.Reports) != reportsAtOnce-1 {
		t.Errorf("after the first: %d, %v", len(got.Reports), err)
	}
	if _, err := ts.call("GET", "/api/reports?since="+last.Time.Add(time.Second).Format(time.RFC3339), nil, &got); err != nil || len(got.Reports) != 0 {
		t.Errorf("since: %d, %v", len(got.Reports), err)
	}
}

type hinter interface {
	Hints(context.Context) (relay.Hints, error)
}

// Through a real connection: the hints the reports make, and a user on
// several servers told what they used on all of them, as a panel says.
func TestHintsAndSharedThroughTheTunnel(t *testing.T) {
	ts := startServer(t, nil)
	for range 3 {
		ts.reports.add(Report{Time: time.Now(), Country: "IR", Report: relay.Report{Operator: "432-11", Tries: []relay.Try{{Way: "tls", Form: "whole", Port: 443, OK: true, MS: 400}}}})
	}
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h, err := ch.Stages()[0].(hinter).Hints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mci := h.Networks["432-11"]; len(mci) != 1 || mci[0].Way != "tls" || mci[0].OK != 3 || len(h.Networks["IR"]) != 1 || h.You.Country != "" {
		t.Fatalf("hints: %+v", h)
	}

	var res SharedResult
	if _, err := ts.call("PUT", "/api/shared", SharedRequest{Users: map[string]Shared{"alice": {UsedElsewhere: 7e9, Quota: 20e9}}}, &res); err != nil || res.Users != 1 {
		t.Fatalf("shared: %+v, %v", res, err)
	}
	a, err := ch.Stages()[0].(accounter).Account(ctx)
	if err != nil || a.Quota != 20e9 || a.Down < 7e9 {
		t.Errorf("the account: %+v, %v", a, err)
	}
	var u UserView
	if _, err := ts.call("GET", "/api/users/alice", nil, &u); err != nil || u.Shared == nil || u.Shared.UsedElsewhere != 7e9 || u.Down >= 7e9 {
		t.Errorf("as shown: %+v, %v", u, err)
	}
	if code, _ := ts.call("PUT", "/api/shared", SharedRequest{TTL: -5}, nil); code != http.StatusBadRequest {
		t.Errorf("a bad request: %d", code)
	}
}
