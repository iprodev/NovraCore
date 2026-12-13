// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/session"
)

// listening reports whether something answers on TCP address.
func listening(address string) bool {
	c, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// waitFor waits a while for ok.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 5 s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A server with the management API alone: its ways are added through
// the API, start at once, move, go off and on, and go away, without the
// server being started again; users added before there was a way get
// their links once there is one.
func TestABareServer(t *testing.T) {
	ts := startServer(t, func(f *File) {
		f.Inbounds = nil
		f.Users = nil
		f.Address = "127.0.0.1"
	})
	var ways []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &ways); err != nil || len(ways) != 0 {
		t.Fatalf("the ways of a bare server: %v, %v", ways, err)
	}
	var st StatusView
	if _, err := ts.call("GET", "/api/status", nil, &st); err != nil || st.Address != "127.0.0.1" || len(st.Inbounds) != 0 {
		t.Fatalf("the status of a bare server: %+v, %v", st, err)
	}

	// A user, with no way to reach the server yet: no link.
	var bob UserView
	if code, err := ts.call("POST", "/api/users", NewUserRequest{Name: "bob"}, &bob); err != nil || code != http.StatusCreated || bob.Link != "" {
		t.Fatalf("a user on a bare server: %d %+v %v", code, bob, err)
	}
	if code, _ := ts.call("GET", "/api/users/bob/link", nil, nil); code != http.StatusConflict {
		t.Fatalf("the link of a user on a bare server: %d, want 409", code)
	}

	// A TLS way, on a port of the operator's.
	port := freePort(t, false)
	var tlsWay WayView
	if code, err := ts.call("POST", "/api/inbounds", WaySpec{Type: "tls", Port: port}, &tlsWay); err != nil || code != http.StatusCreated {
		t.Fatalf("adding a TLS way: %d %v", code, err)
	}
	if tlsWay.N != 1 || tlsWay.State != "serving" || tlsWay.Port != port || tlsWay.Reach != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Fatalf("the TLS way: %+v", tlsWay)
	}
	if !listening(fmt.Sprintf("127.0.0.1:%d", port)) {
		t.Fatal("the TLS way added does not listen")
	}

	// Bob reaches the server through it, at once.
	if _, err := ts.call("GET", "/api/users/bob", nil, &bob); err != nil || bob.Link == "" {
		t.Fatalf("bob's link once there is a way: %v", err)
	}
	dest, body := payloadServer(t, 32<<10)
	ch, err := connect(t, bob.Link, 0)
	if err != nil {
		t.Fatalf("through the TLS way added: %v", err)
	}
	got, err := fetch(t, ch, dest.URL)
	ch.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("through the TLS way added: %v", err)
	}

	// A second way of a type, on a port chosen for it.
	var sshWay WayView
	if _, err := ts.call("POST", "/api/inbounds", WaySpec{Type: "ssh"}, &sshWay); err != nil || sshWay.N != 2 || sshWay.State != "serving" || sshWay.Port == 0 {
		t.Fatalf("adding an SSH way: %+v %v", sshWay, err)
	}
	f := ts.File()
	if f.Inbounds[1].Secret == "" || f.Inbounds[1].User != "ubuntu" {
		t.Fatalf("the SSH way's sign-in: %+v", f.Inbounds[1])
	}

	// A port that is taken is refused, and nothing changes.
	holder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	held := holder.Addr().(*net.TCPAddr).Port
	if code, _ := ts.call("POST", "/api/inbounds", WaySpec{Type: "tls", Port: held}, nil); code != http.StatusConflict {
		t.Fatalf("a way on a port that is taken: %d, want 409", code)
	}
	if code, _ := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Port: sshWay.Port}, nil); code != http.StatusConflict {
		t.Fatalf("moving a way onto another's port: %d, want 409", code)
	}
	if code, _ := ts.call("POST", "/api/inbounds", WaySpec{Type: "reality"}, nil); code != http.StatusBadRequest {
		t.Fatalf("a reality way with no target: %d, want 400", code)
	}
	if code, _ := ts.call("POST", "/api/inbounds", WaySpec{Type: "carrier-pigeon"}, nil); code != http.StatusBadRequest {
		t.Fatalf("a way of no type: %d, want 400", code)
	}
	if n := len(ts.File().Inbounds); n != 2 {
		t.Fatalf("%d ways after the refusals, want 2", n)
	}

	// The TLS way moves; the old port is let go, the link follows.
	moved := freePort(t, false)
	var w WayView
	if _, err := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Port: moved}, &w); err != nil || w.Port != moved || w.State != "serving" {
		t.Fatalf("moving the TLS way: %+v %v", w, err)
	}
	waitFor(t, "the old port let go", func() bool { return !listening(fmt.Sprintf("127.0.0.1:%d", port)) })
	if !listening(fmt.Sprintf("127.0.0.1:%d", moved)) {
		t.Fatal("the TLS way does not listen where it was moved")
	}
	if ts.File().Inbounds[0].Address != fmt.Sprintf("127.0.0.1:%d", moved) {
		t.Fatalf("the TLS way's address after the move: %s", ts.File().Inbounds[0].Address)
	}
	ts.call("GET", "/api/users/bob", nil, &bob)
	ch, err = connect(t, bob.Link, 0)
	if err != nil {
		t.Fatalf("through the TLS way moved: %v", err)
	}
	ch.Close()

	// Off, and on again.
	off, on := true, false
	if _, err := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Disabled: &off}, &w); err != nil || w.State != "off" || !w.Disabled {
		t.Fatalf("turning the TLS way off: %+v %v", w, err)
	}
	waitFor(t, "the way off let its port go", func() bool { return !listening(fmt.Sprintf("127.0.0.1:%d", moved)) })
	if _, err := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Disabled: &on}, &w); err != nil || w.State != "serving" {
		t.Fatalf("turning the TLS way on: %+v %v", w, err)
	}
	if !listening(fmt.Sprintf("127.0.0.1:%d", moved)) {
		t.Fatal("the TLS way turned on does not listen")
	}

	// The status shows the ways that are on, with how they fare.
	if _, err := ts.call("GET", "/api/status", nil, &st); err != nil || len(st.Inbounds) != 2 || st.Inbounds[0].State != "serving" {
		t.Fatalf("the status: %+v %v", st, err)
	}

	// Away; the server goes on with none.
	for range 2 {
		if code, err := ts.call("DELETE", "/api/inbounds/1", nil, nil); err != nil || code != http.StatusNoContent {
			t.Fatalf("taking a way away: %d %v", code, err)
		}
	}
	waitFor(t, "the ways taken away let their ports go", func() bool {
		return !listening(fmt.Sprintf("127.0.0.1:%d", moved)) && !listening(fmt.Sprintf("127.0.0.1:%d", sshWay.Port))
	})
	if code, _ := ts.call("DELETE", "/api/inbounds/1", nil, nil); code != http.StatusNotFound {
		t.Fatalf("taking away a way that is not there: %d, want 404", code)
	}
	written, err := ReadFile(ts.path)
	if err != nil || len(written.Inbounds) != 0 || written.Address != "127.0.0.1" {
		t.Fatalf("the file after: %+v %v", written, err)
	}
}

// A way that cannot listen does not keep the others from being served:
// it is shown as failed, and served once its port is free.
func TestAWayThatCannotListen(t *testing.T) {
	before := apiRetryEvery
	apiRetryEvery = 100 * time.Millisecond
	t.Cleanup(func() { apiRetryEvery = before })
	holder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	held := holder.Addr().String()
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundSSH, Listen: held, Address: held, User: "ubuntu", Secret: "0123456789abcdef"})
	})
	var ways []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &ways); err != nil || len(ways) != 3 {
		t.Fatalf("the ways: %v %v", ways, err)
	}
	if ways[0].State != "serving" || ways[2].State != "failed" || !strings.Contains(ways[2].Error, "address already in use") {
		t.Fatalf("the ways, one of whose ports is taken: %+v", ways)
	}
	alice, _ := ts.User("alice")
	ch, err := connect(t, alice.Link, 0)
	if err != nil {
		t.Fatalf("through the TLS way, with another's port taken: %v", err)
	}
	ch.Close()

	holder.Close()
	waitFor(t, "the way served once its port is free", func() bool {
		ts.call("GET", "/api/inbounds", nil, &ways)
		return ways[2].State == "serving"
	})
	if !listening(held) {
		t.Fatal("the SSH way does not listen once its port is free")
	}
}

// A file whose ways change is taken as it is, when it is read again.
func TestWaysChangeOnReload(t *testing.T) {
	ts := startServer(t, nil)
	f := ts.File()
	port := freePort(t, false)
	next := *f
	next.Inbounds = append([]Inbound{}, f.Inbounds...)
	next.Inbounds[0].Listen = fmt.Sprintf("127.0.0.1:%d", port)
	next.Inbounds[0].Address = next.Inbounds[0].Listen
	old := f.Inbounds[0].Listen
	if err := next.WriteFile(ts.path); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.call("POST", "/api/reload", nil, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the old port let go", func() bool { return !listening(old) })
	if !listening(next.Inbounds[0].Listen) {
		t.Fatal("the way does not listen where the file now says")
	}
}

func TestNewWay(t *testing.T) {
	f := &File{Address: "198.51.100.7"}
	for _, kind := range []string{"tls", "xhttp", "ssh", "quic"} {
		in, err := NewWay(f, WaySpec{Type: kind})
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if !strings.HasPrefix(in.Address, "198.51.100.7:") || in.Listen == "" {
			t.Fatalf("%s: %+v", kind, in)
		}
		f.Inbounds = append(f.Inbounds, in)
	}
	if f.Inbounds[0].Listen == f.Inbounds[1].Listen && f.Inbounds[1].Type != InboundQUIC {
		t.Fatalf("two ways on one port: %+v", f.Inbounds)
	}
	r, err := NewWay(f, WaySpec{Type: "reality", Target: "www.example.org"})
	if err != nil || r.Target != "www.example.org:443" {
		t.Fatalf("reality: %+v %v", r, err)
	}
	c, err := NewWay(f, WaySpec{Type: "cdn", Host: "cdn.example.org"})
	if err != nil || c.Host != "cdn.example.org" || c.Path == "" || c.Address != "" {
		t.Fatalf("cdn: %+v %v", c, err)
	}
	if _, err := NewWay(f, WaySpec{Type: "cdn"}); err == nil {
		t.Fatal("a CDN way with no host")
	}
	q, err := NewWay(f, WaySpec{Type: "quic", Obfs: true})
	if err != nil || q.Obfs == "" {
		t.Fatalf("quic, scrambled: %+v %v", q, err)
	}
	// With no address, the ways say where the machine is.
	g := &File{Inbounds: []Inbound{{Type: InboundTLS, Name: "vpn.example.org", Address: "203.0.113.9:443"}}}
	if g.Host() != "vpn.example.org" {
		t.Fatalf("the host of a file with no address: %q", g.Host())
	}
	in, err := NewWay(g, WaySpec{Type: "quic"})
	if err != nil || in.Name != "vpn.example.org" {
		t.Fatalf("a way beside a named one: %+v %v", in, err)
	}
	// With nowhere to say, none is made.
	if _, err := NewWay(&File{}, WaySpec{Type: "tls"}); err == nil {
		t.Fatal("a TLS way with no address to give it")
	}
	// A plain XHTTP way: no name, no certificate, a port of web sites
	// without TLS; not through a CDN, and of no other type.
	x, err := NewWay(f, WaySpec{Type: "xhttp", Plain: true, Port: 8880})
	if err != nil || !x.Plain || x.Name != "" || x.Certificate != "" || x.Address != "198.51.100.7:8880" || x.hasCertificate() || x.overTLS() {
		t.Fatalf("xhttp, plain: %+v %v", x, err)
	}
	if _, err := NewWay(f, WaySpec{Type: "xhttp", Plain: true, Host: "cdn.example.org"}); err == nil {
		t.Fatal("a plain XHTTP way through a CDN")
	}
	if _, err := NewWay(f, WaySpec{Type: "tls", Plain: true}); err == nil {
		t.Fatal("a plain TLS way")
	}
	// A certificate from files goes to the new way too.
	h := &File{Inbounds: []Inbound{{Type: InboundTLS, Name: "vpn.example.org", Certificate: "/etc/c.pem", CertificateKey: "/etc/k.pem"}}}
	in, err = NewWay(h, WaySpec{Type: "xhttp"})
	if err != nil || in.Certificate != "/etc/c.pem" || in.CertificateKey != "/etc/k.pem" {
		t.Fatalf("the certificate of a way beside one from files: %+v %v", in, err)
	}
}

func TestABareFile(t *testing.T) {
	f := &File{Users: []User{}, API: &API{Listen: "127.0.0.1:8090", Token: NewToken()}}
	if err := f.Validate(); err != nil {
		t.Fatalf("a file with the API alone: %v", err)
	}
	f.API = nil
	if err := f.Validate(); err == nil {
		t.Fatal("a file with neither a way nor the API")
	}
	f.API = &API{Listen: "127.0.0.1:8090", Token: NewToken()}
	f.Address = "203.0.113.9:443"
	if err := f.Validate(); err == nil {
		t.Fatal("an address with a port")
	}
}

// A DNS way added beside a resolver of the machine's own that has port 53
// on the loopback (as systemd-resolved does on 127.0.0.53) answers on the
// machine's own address, and leaves that resolver alone. It needs root,
// for port 53.
func TestADNSWayBesideTheMachinesResolver(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("port 53 needs root")
	}
	udp, err := net.ListenPacket("udp", "127.0.0.53:53")
	if err != nil {
		t.Skipf("no stand-in for the machine's resolver: %v", err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", "127.0.0.53:53")
	if err != nil {
		t.Skipf("no stand-in for the machine's resolver: %v", err)
	}
	defer tcp.Close()
	own := ownAddress()
	if own == "" {
		t.Skip("this machine has no route out")
	}
	in, err := NewWay(&File{Address: "198.51.100.7"}, WaySpec{Type: "dns", Zone: "t.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if in.Listen != net.JoinHostPort(own, "53") {
		t.Fatalf("the DNS way listens on %q, want %s:53", in.Listen, own)
	}
}

// Through the API: a user's devices, limited, and who is online over
// which way; a way changed whole; the address moved for every way; the
// machine's figures; a user added with a key of the panel's.
func TestPhaseEightAPI(t *testing.T) {
	ts := startServer(t, func(f *File) {
		f.Users[0].Devices = 1
		f.Inbounds = f.Inbounds[:1] // TLS alone
	})
	alice, _ := ts.User("alice")
	ch, err := connect(t, alice.Link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	dest, body := payloadServer(t, 64<<10)
	if got, err := fetch(t, ch, dest.URL); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("through the tunnel: %v", err)
	}
	var users []UserView
	if _, err := ts.call("GET", "/api/users", nil, &users); err != nil || len(users) != 1 {
		t.Fatal(err)
	}
	u := users[0]
	if u.Devices != 1 || len(u.Online) != 1 || len(u.Online[0].Ways) != 1 || u.Online[0].Ways[0] != "tls" || len(u.Online[0].From) != 1 || u.Online[0].From[0] != "127.0.0.1" {
		t.Fatalf("alice online: %+v", u)
	}
	// What she used is what went through, give or take the protocol's
	// own: not each way's.
	if u.Used < int64(len(body)) || u.Used > int64(len(body))*2 {
		t.Errorf("alice used %d for %d", u.Used, len(body))
	}

	// A second device, while the first is on: turned away, told why.
	session.SetDevice([]byte("another-device!!"))
	defer session.SetDevice(nil)
	_, err = connectWithin(t, alice.Link, 0, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "devices") {
		t.Fatalf("a second device: %v", err)
	}

	// A user with the panel's key; a bad key is refused.
	key, _ := NewUser("x")
	var bob UserView
	if code, err := ts.call("POST", "/api/users", NewUserRequest{Name: "bob", Key: key.Key, Devices: 3}, &bob); err != nil || code != http.StatusCreated || bob.Devices != 3 {
		t.Fatalf("bob: %d %v %+v", code, err, bob)
	}
	if f := ts.File(); f.Users[1].Key != key.Key {
		t.Errorf("bob's key: %s", f.Users[1].Key)
	}
	if code, _ := ts.call("POST", "/api/users", NewUserRequest{Name: "carol", Key: "00"}, nil); code != http.StatusBadRequest {
		t.Errorf("a bad key: %d", code)
	}
	if code, _ := ts.call("POST", "/api/users", NewUserRequest{Name: "dave", Key: key.Key}, nil); code != http.StatusBadRequest {
		t.Errorf("a key another user has: %d", code)
	}
	two := 2
	if _, err := ts.call("PATCH", "/api/users/alice", ChangeUserRequest{Devices: &two}, &u); err != nil || u.Devices != 2 {
		t.Errorf("alice's devices changed: %v %+v", err, u)
	}

	// What her app is not shown of what is left: kept in order, each
	// once; told nothing else; and shown again.
	hide := []string{"days", "volume", "days"}
	if _, err := ts.call("PATCH", "/api/users/alice", ChangeUserRequest{Hide: &hide}, &u); err != nil || strings.Join(u.Hide, " ") != "volume days" {
		t.Errorf("alice's app hides: %v %+v", err, u)
	}
	if f := ts.File(); strings.Join(f.Users[0].Hide, " ") != "volume days" {
		t.Errorf("the file keeps %v", f.Users[0].Hide)
	}
	wrong := []string{"name"}
	if code, _ := ts.call("PATCH", "/api/users/alice", ChangeUserRequest{Hide: &wrong}, nil); code != http.StatusBadRequest {
		t.Errorf("hiding the name: %d", code)
	}
	var erin UserView
	if code, err := ts.call("POST", "/api/users", NewUserRequest{Name: "erin", Hide: []string{"days"}}, &erin); err != nil || code != http.StatusCreated || strings.Join(erin.Hide, " ") != "days" {
		t.Errorf("erin: %d %v %+v", code, err, erin)
	}
	none := []string{}
	var shown UserView
	if _, err := ts.call("PATCH", "/api/users/alice", ChangeUserRequest{Hide: &none}, &shown); err != nil || shown.Name != "alice" || len(shown.Hide) != 0 {
		t.Errorf("alice's app shows it all again: %v %+v", err, shown)
	}
	if f := ts.File(); f.Users[0].Hide != nil {
		t.Errorf("the file keeps %v", f.Users[0].Hide)
	}

	// The TLS way changed: its name, its forms, and back.
	name, forms := "other.test", []string{"pieces"}
	var w WayView
	if _, err := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Name: &name, Forms: &forms}, &w); err != nil || w.Name != "other.test" || len(w.Forms) != 1 || w.State != "serving" || w.Certificate != CertSelf {
		t.Fatalf("the way changed: %v %+v", err, w)
	}
	bad := "203.0.113.7"
	if code, _ := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Name: &bad}, nil); code != http.StatusBadRequest {
		t.Errorf("a TLS name that is an address: %d", code)
	}
	if ts.File().Inbounds[0].Name != "other.test" {
		t.Error("a refused change was kept")
	}

	// The address, for every way.
	var st StatusView
	if _, err := ts.call("PUT", "/api/address", map[string]any{"address": "vpn.example.org", "ways": true}, &st); err != nil || st.Address != "vpn.example.org" {
		t.Fatalf("the address: %v %+v", err, st)
	}
	_, port, _ := net.SplitHostPort(ts.File().Inbounds[0].Listen)
	if a := ts.File().Inbounds[0].Address; a != "vpn.example.org:"+port {
		t.Errorf("the way's address: %s", a)
	}

	// The machine.
	var sys SystemView
	if _, err := ts.call("GET", "/api/system", nil, &sys); err != nil || sys.Cores < 1 || sys.Process.Goroutines < 1 {
		t.Fatalf("the machine: %v %+v", err, sys)
	}
	if runtime.GOOS == "linux" && (sys.Memory.Total == 0 || sys.Uptime == 0 || sys.Disk.Total == 0 || sys.Process.Memory == 0) {
		t.Errorf("the machine, on Linux: %+v", sys)
	}
}

// The ways are put in another order: the file, the numbers and the links
// follow it, and no way stops.
func TestOrderWays(t *testing.T) {
	ts := startServer(t, nil)
	var ways []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &ways); err != nil || len(ways) != 2 || ways[0].Type != "tls" || ways[1].Type != "dns" {
		t.Fatalf("the ways: %v %+v", err, ways)
	}
	tlsAt := ways[0].Listen
	for _, bad := range [][]int{{1}, {1, 1}, {2, 3}, {0, 1}, nil} {
		if code, _ := ts.call("PUT", "/api/inbounds/order", map[string]any{"order": bad}, nil); code != http.StatusBadRequest {
			t.Errorf("order %v: %d", bad, code)
		}
	}
	if code, err := ts.call("PUT", "/api/inbounds/order", map[string]any{"order": []int{2, 1}}, &ways); err != nil || code != http.StatusOK {
		t.Fatalf("the new order: %d %v", code, err)
	}
	if len(ways) != 2 || ways[0].Type != "dns" || ways[0].N != 1 || ways[1].Type != "tls" || ways[1].N != 2 {
		t.Fatalf("after: %+v", ways)
	}
	if f, err := ReadFile(ts.path); err != nil || f.Inbounds[0].Type != InboundDNS {
		t.Fatalf("the file: %v", err)
	}
	alice, _ := ts.User("alice")
	p, err := config.DecodeLink(alice.Link)
	// DNS first now, then TLS in each of its forms.
	if err != nil || len(p.Chains) < 2 || !strings.Contains(p.Chains[0].Stages(), "dns") || !strings.Contains(p.Chains[1].Stages(), "tls") {
		t.Fatalf("the link's chains: %v %v", err, p.Chains)
	}
	if !listening(tlsAt) {
		t.Error("the TLS way stopped")
	}
	if ch, err := connect(t, alice.Link, 1); err != nil {
		t.Fatalf("over TLS, second now: %v", err)
	} else {
		ch.Close()
	}
}
