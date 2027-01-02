// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/certs"
	"github.com/iprodev/novracore/internal/config"
)

// treeOf is every file under dir, by name.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func stopped(tree map[string]string) map[string]string {
	for name := range tree { // what a server writes as it runs and ends
		if name == "state.json" || name == HistoryFile || name == ReportsFile || strings.HasSuffix(name, ".log") {
			delete(tree, name)
		}
	}
	return tree
}

// aWholeServer is a server with something of everything that a backup holds, and its ways'
// certificates in every place they can be.
func aWholeServer(t *testing.T) *testServer {
	t.Helper()
	_, ownCert, ownKey := anAuthority(t, []string{"own.novra.test"}, nil, time.Now().Add(24*time.Hour))
	_, farCert, farKey := anAuthority(t, []string{"far.novra.test"}, nil, time.Now().Add(48*time.Hour).Truncate(time.Second))
	far := t.TempDir()
	os.WriteFile(filepath.Join(far, "fullchain.pem"), []byte(farCert), 0o600)
	os.WriteFile(filepath.Join(far, "privkey.pem"), []byte(farKey), 0o600)
	ts := startServer(t, func(f *File) {
		bob, _ := NewUser("bob")
		bob.Quota, bob.Devices, bob.Note = 50e9, 3, "a note"
		f.Users = append(f.Users, bob)
		at := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
		secret := strings.Repeat("s", 24)
		for _, in := range []Inbound{
			{Type: InboundSSH, User: "ubuntu", Secret: secret},
			{Type: InboundWebRTC, User: "abcd", Secret: secret},
			{Type: InboundTLS, Name: "far.novra.test", Certificate: filepath.Join(far, "fullchain.pem"), CertificateKey: filepath.Join(far, "privkey.pem")},
			{Type: InboundTLS, Name: "own.novra.test"},
		} {
			p := at(freePort(t, true))
			in.Listen, in.Address = p, p
			f.Inbounds = append(f.Inbounds, in)
		}
		f.LightWarp = &LightWarp{API: "127.0.0.1:1", Token: "the-machine's-own", RenewH: 48}
		f.Learn, f.LogMax, f.Panel = config.LearnOff, 33, "NovraPanel at panel.test"
	})
	if _, err := ts.call("PUT", "/api/inbounds/6/certificate", CertRequest{Use: UseFiles, Certificate: ownCert, Key: ownKey}, nil); err != nil {
		t.Fatal(err)
	}
	// The rules a routing begins with were given; the operator took one away.
	if r := ts.Routing(); !slices.ContainsFunc(r.Rules, func(r RoutingRule) bool { return slices.Contains(r.Protocol, "bittorrent") }) {
		t.Fatalf("the routing begins with %+v", r)
	}
	if err := ts.SetRouting(Routing{Rules: []RoutingRule{{Domain: []string{"ext:ours.dat:list"}, Outbound: "block"}}}); err == nil {
		t.Fatal("a list that is not there was taken")
	}
	if err := os.WriteFile(filepath.Join(ts.dir, "ours.dat"), siteList("list", "blocked.novra.test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ts.SetRouting(Routing{Rules: []RoutingRule{{Domain: []string{"ext:ours.dat:list"}, Outbound: "block"}}}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{InboundSSH, InboundWebRTC} { // whose keys are made as they are first wanted
		if link, err := ts.UserLink("alice"); err != nil || !strings.Contains(fmt.Sprint(linkKinds(t, link)), kind) {
			t.Fatalf("%s: %v %v", kind, err, linkKinds(t, link))
		}
	}
	ts.book.mu.Lock()
	ts.book.byName["bob"].up.Store(3e9)
	ts.book.byName["bob"].down.Store(7e9)
	ts.book.byName["bob"].last = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	ts.book.mu.Unlock()
	ts.book.changed.Store(true)
	return ts
}

// siteList is a list file with one tag.
func siteList(tag, domain string) []byte {
	field := func(n byte, b []byte) []byte { return append([]byte{n<<3 | 2, byte(len(b))}, b...) }
	entry := append(field(1, []byte(strings.ToUpper(tag))), field(2, append([]byte{1 << 3, 2}, field(2, []byte(domain))...))...)
	return field(1, entry)
}

func linkKinds(t *testing.T, link string) (kinds []string) {
	t.Helper()
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range p.Chains {
		kinds = append(kinds, c.Session.Type)
	}
	return kinds
}

// anEmptyServer is a server as its installer leaves it on another machine: a key, a token and an
// API of its own, and a way of its own.
func anEmptyServer(t *testing.T) *testServer {
	t.Helper()
	return startServer(t, func(f *File) {
		f.Inbounds, f.Users = f.Inbounds[:1], nil
		f.LightWarp = &LightWarp{API: "127.0.0.1:2", Token: "another"}
	})
}

// restored puts b in ts through its API, and returns the server that starts again.
func restored(t *testing.T, ts *testServer, req RestoreRequest) (*testServer, RestoreResult) {
	t.Helper()
	again := make(chan struct{})
	ts.SetRestart(func() { close(again) })
	var res RestoreResult
	if status, err := ts.call("POST", "/api/restore", req, &res); err != nil || status != http.StatusAccepted || !res.Restarting {
		t.Fatalf("restoring: %d, %+v, %v", status, res, err)
	}
	select {
	case <-again:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not start again")
	}
	ts.stop()
	return runServer(t, ts.path), res
}

// A server is put back whole on another machine: the links its users have reach it there, with the
// keys they know, and it knows what each has used; while what is the machine's own stays its own.
func TestBackupOfAServer(t *testing.T) {
	old := aWholeServer(t)
	link, err := old.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	var b Backup
	if _, err := old.call("GET", "/api/backup", nil, &b); err != nil {
		t.Fatal(err)
	}
	if b.Kind != BackupKind || b.Format != BackupFormat || len(b.Left) > 0 || b.Users["bob"].Down != 7e9 {
		t.Fatalf("the backup: %s %d, left %v, bob %+v", b.Kind, b.Format, b.Left, b.Users["bob"])
	}
	if s := string(b.Config); strings.Contains(s, old.token) || strings.Contains(s, "the-machine's-own") || strings.Contains(s, `"state"`) || strings.Contains(s, `"api"`) {
		t.Error("the backup has what is the machine's own")
	}
	var names []string
	for _, f := range b.Files {
		if f.Name == APIKeyFile || len(f.Data) == 0 {
			t.Errorf("the backup has %s, %d bytes", f.Name, len(f.Data))
		}
		names = append(names, f.Name)
	}
	for _, want := range []string{"server.key", SelfCertFile, SelfKeyFile, SSHHostKeyFile, WebRTCCertificateFile, "ours.dat"} {
		if !slices.Contains(names, want) {
			t.Errorf("the backup has no %s: %v", want, names)
		}
	}
	wasUsers, wasRouting := old.Users(), old.Routing()
	old.stop() // its ports are wanted

	ts, res := restored(t, anEmptyServer(t), RestoreRequest{Backup: b})
	// The certificate that was elsewhere is still there, and is read there.
	if len(res.Moved) != 0 {
		t.Errorf("moved: %+v", res.Moved)
	}
	if !bytes.Equal(ts.PublicKey(), old.PublicKey()) {
		t.Error("the server has another key")
	}
	if got := ts.File(); got.API.Token == old.token || got.LightWarp.Token != "another" || got.LightWarp.RenewH != 48 || got.State != "state.json" || got.Learn != config.LearnOff || got.LogMax != 33 {
		t.Errorf("the file: API %+v, LightWarp %+v, state %s, learn %s, log %d", got.API, got.LightWarp, got.State, got.Learn, got.LogMax)
	}
	if got := ts.Users(); !reflect.DeepEqual(got, wasUsers) {
		t.Errorf("the users:\n%+v\nwere\n%+v", got, wasUsers)
	}
	if got := ts.Routing(); !reflect.DeepEqual(got, wasRouting) {
		t.Errorf("the routing is %+v, was %+v", got, wasRouting)
	}
	if now, err := ts.UserLink("alice"); err != nil || now != link {
		t.Errorf("the link is another: %v", err)
	}
	origin, want := payloadServer(t, 100<<10)
	for i, kind := range linkKinds(t, link) {
		ch, err := connect(t, link, i)
		if err != nil {
			t.Errorf("%s: %v", kind, err)
			continue
		}
		if got, err := fetch(t, ch, origin.URL); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes, %v", kind, len(got), err)
		}
		ch.Close()
	}
	var again Backup
	if _, err := ts.call("GET", "/api/backup", nil, &again); err != nil {
		t.Fatal(err)
	}
	// But for where the machine has it, and what was used since, it is the same backup.
	again.Dir = b.Dir
	again.Config = json.RawMessage(strings.ReplaceAll(string(again.Config), ts.dir, b.Dir))
	again.At, b.At, again.Users, b.Users = time.Time{}, time.Time{}, nil, nil
	if x, y := mustJSON(t, again), mustJSON(t, b); x != y {
		t.Errorf("the backup of the server put back:\n%s\nwas\n%s", x, y)
	}
	if _, err := os.Stat(filepath.Join(ts.dir, restoreDir)); err == nil {
		t.Error("what waited is still there")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// On a machine with another address: what was reached at the one before, or listened on it, is here
// at this one's; names stay.
func TestBackupToAnotherAddress(t *testing.T) {
	_, ipCert, ipKey := anAuthority(t, nil, []net.IP{net.ParseIP("203.0.113.5")}, time.Now().Add(24*time.Hour))
	_, farCert, farKey := anAuthority(t, []string{"far.novra.test"}, nil, time.Now().Add(48*time.Hour).Truncate(time.Second))
	old := startServer(t, func(f *File) { f.Address = "203.0.113.5" })
	dir := filepath.Join(old.dir, CertsDir, "203.0.113.5")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, certs.CertFile), []byte(ipCert), 0o600)
	os.WriteFile(filepath.Join(dir, certs.KeyFile), []byte(ipKey), 0o600)
	b, err := old.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old.stop()
	b.Addresses = []string{"203.0.113.5", "2001:db8::5"}
	secret := strings.Repeat("s", 24)
	var f File
	json.Unmarshal(b.Config, &f)
	f.Inbounds = []Inbound{
		{Type: InboundTLS, Listen: ":8443", Address: "203.0.113.5", Certificate: filepath.Join(dir, certs.CertFile), CertificateKey: filepath.Join(dir, certs.KeyFile)},
		{Type: InboundTLS, Listen: ":8444", Address: "[2001:db8::5]:443", Hosts: []WayHost{{Address: "203.0.113.5:2053"}, {Address: "front.novra.test"}}},
		{Type: InboundDNS, Listen: "203.0.113.5:53", Zone: "t.novra.test"},
		{Type: InboundDNS, Listen: "127.0.0.1:5300", Zone: "u.novra.test"},
		{Type: InboundCDN, Host: "cdn.novra.test", Path: "/abcdefgh"},
		{Type: InboundTURN, Secret: secret, Address: "203.0.113.5", Peers: []string{"198.51.100.9", "203.0.113.5"}},
		{Type: InboundWebRTC, User: "abcd", Secret: secret, Address: "203.0.113.5", Relays: []Relay{{URLs: []string{"turn:203.0.113.5:3478?transport=udp", "turn:198.51.100.9:3478?transport=tcp"}, Secret: secret}}},
		{Type: InboundTLS, Listen: ":8445", Name: "far.novra.test", Address: "203.0.113.5", Certificate: "/nowhere/fullchain.pem", CertificateKey: "/nowhere/privkey.pem"},
	}
	b.Config = json.RawMessage(mustJSON(t, &f))
	b.Files = append(b.Files, BackupFile{Path: "/nowhere/fullchain.pem", Data: []byte(farCert)}, BackupFile{Path: "/nowhere/privkey.pem", Data: []byte(farKey)})

	ts := anEmptyServer(t)
	ts.SetRestart(func() {})
	res, err := ts.Restore(t.Context(), RestoreRequest{Backup: b, To: "198.51.100.77"})
	if err != nil {
		t.Fatal(err)
	}
	ts.stop()
	s, err := Open(ts.path, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := s.File()
	in := got.Inbounds
	own, _ := s.listensAt("203.0.113.5:53")
	if host, _, _ := net.SplitHostPort(own); host != "" {
		if ip := netip.MustParseAddr(host); !slices.Contains(s.ownAddresses(), ip) {
			t.Errorf("it is to listen on %s, which the machine does not have", own)
		}
	}
	for what, is := range map[string]bool{
		"the server's address":                     got.Address == "198.51.100.77",
		"a way's address":                          in[0].Address == "198.51.100.77",
		"a way's IPv6 address":                     in[1].Address == "198.51.100.77:443",
		"another host's":                           in[1].Hosts[0].Address == "198.51.100.77:2053" && in[1].Hosts[1].Address == "front.novra.test",
		"where the DNS way listens":                in[2].Listen == own && !strings.Contains(own, "203.0.113.5"),
		"a way on the loopback":                    in[3].Listen == "127.0.0.1:5300",
		"a way through a CDN":                      in[4].Host == "cdn.novra.test" && in[4].Address == "",
		"the relay's peers":                        slices.Equal(in[5].Peers, []string{"198.51.100.9", "198.51.100.77"}),
		"the relays named":                         slices.Equal(in[6].Relays[0].URLs, []string{"turn:198.51.100.77:3478?transport=udp", "turn:198.51.100.9:3478?transport=tcp"}),
		"a certificate for the address before":     in[0].Certificate == CertSelf,
		"a certificate another program kept up":    strings.HasPrefix(in[7].Certificate, filepath.Join(ts.dir, OwnCertsDir)),
		"which is not renewed any more, as it was": !exists(filepath.Join(ts.dir, CertsDir, "203.0.113.5", certs.CertFile)),
	} {
		if !is {
			t.Errorf("%s: %+v", what, in)
		}
	}
	if len(s.PublicKey()) == 0 || !slices.ContainsFunc(res.Moved, func(m Moved) bool {
		return m.Way == 8 && m.What == "certificate" && !m.Until.IsZero() && m.From == "/nowhere/fullchain.pem"
	}) || !slices.ContainsFunc(res.Moved, func(m Moved) bool { return m.Way == 1 && m.What == "certificate" && m.To == CertSelf }) {
		t.Errorf("what was moved: %+v", res.Moved)
	}
	if _, err := s.certFor(in[7]); err != nil {
		t.Errorf("the certificate that was elsewhere: %v", err)
	}
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// What a user has used is no less after a backup was put back than before, whichever had more, and
// what was used while it waited is not lost.
func TestARestoreTakesNoUseAway(t *testing.T) {
	ts := startServer(t, func(f *File) {
		bob, _ := NewUser("bob")
		f.Users = append(f.Users, bob)
	})
	use := func(name string, up, down int64) {
		a := ts.book.byName[name]
		a.up.Store(up)
		a.down.Store(down)
		ts.book.changed.Store(true)
	}
	use("alice", 10, 100)
	use("bob", 10, 100)
	b, err := ts.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	use("alice", 40, 400)
	use("bob", 1, 2)
	ts.SetRestart(func() {})
	if _, err := ts.Restore(t.Context(), RestoreRequest{Backup: b}); err != nil {
		t.Fatal(err)
	}
	use("alice", 50, 500) // the server goes on until it ends
	ts.stop()
	ts = runServer(t, ts.path)
	u := ts.book.usage()
	if u["alice"] != (Usage{Up: 50, Down: 500}) || u["bob"] != (Usage{Up: 10, Down: 100}) {
		t.Errorf("after: %+v", u)
	}
}

// A backup that cannot be taken whole changes nothing, and says why.
func TestARestoreIsWholeOrNotAtAll(t *testing.T) {
	old := aWholeServer(t)
	b, err := old.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old.stop()
	ts := anEmptyServer(t)
	restarted := false
	ts.SetRestart(func() { restarted = true })
	before := stopped(treeOf(t, ts.dir))
	change := func(f func(b *Backup)) Backup {
		c := b
		c.Files = slices.Clone(b.Files)
		f(&c)
		return c
	}
	file := func(name string, data string) func(*Backup) {
		return func(c *Backup) {
			c.Files = slices.DeleteFunc(c.Files, func(f BackupFile) bool { return f.Name == name })
			if data != "" {
				c.Files = append(c.Files, BackupFile{Name: name, Data: []byte(data)})
			}
		}
	}
	for what, tc := range map[string]struct {
		b    Backup
		says string
	}{
		"not a backup":                    {change(func(c *Backup) { c.Kind = "novra-panel-backup" }), "not a backup"},
		"a newer format":                  {change(func(c *Backup) { c.Format = 2 }), "bring this server up to date"},
		"a configuration of a newer one":  {change(func(c *Backup) { c.Config = json.RawMessage(`{"later":1,` + string(c.Config[1:])) }), "bring this server up to date"},
		"a configuration that is not one": {change(func(c *Backup) { c.Config = json.RawMessage(`{"inbounds":[{"type":"tls","address":"x:y:z"}]}`) }), "configuration"},
		"no key":                          {change(file("server.key", "")), "key"},
		"a key that is not one":           {change(file("server.key", "abc")), "key"},
		"a certificate with another key":  {change(file(SelfKeyFile, "abc")), SelfCertFile},
		"a host key that is not one":      {change(file(SSHHostKeyFile, "abc")), SSHHostKeyFile},
		"a list the routing needs":        {change(file("ours.dat", "")), "ours.dat"},
		"a file out of the directory":     {change(file("../evil", "x")), "none of a server's"},
		"the API's own key":               {change(file(APIKeyFile, "x")), "none of a server's"},
		"what the root helper reads":      {change(file(UpdateRequestFile, "x")), "none of a server's"},
		"a hidden file":                   {change(file(".x", "x")), "none of a server's"},
	} {
		var answer map[string]any
		status, err := ts.call("POST", "/api/restore", RestoreRequest{Backup: tc.b}, &answer)
		if err == nil || status != http.StatusBadRequest || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %d %v", what, status, err)
		}
	}
	if after := stopped(treeOf(t, ts.dir)); !maps.Equal(after, before) {
		t.Errorf("the directory changed: %v, was %v", slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(before)))
	}
	if restarted {
		t.Error("the server started again")
	}
	// It still takes changes, and a backup that is whole.
	if _, err := ts.AddUser(NewUserRequest{Name: "carol"}); err != nil {
		t.Error(err)
	}
	ts.SetRestart(nil)
	if status, err := ts.call("POST", "/api/restore", RestoreRequest{Backup: b}, nil); status != http.StatusConflict {
		t.Errorf("a server that cannot start itself again: %d %v", status, err)
	}
}

// However a server ends as a backup is put in place, it is after the next start all as the backup
// has it, or all as it was.
func TestARestoreThatIsCutShort(t *testing.T) {
	old := aWholeServer(t)
	b, err := old.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old.stop()
	ts := anEmptyServer(t)
	ts.stop()
	was := stopped(treeOf(t, ts.dir))

	// at puts the tree into a directory of its own, and gives the server there.
	at := func(tree map[string]string) string {
		dir := t.TempDir()
		for name, data := range tree {
			if err := writeSynced(filepath.Join(dir, filepath.FromSlash(name)), []byte(data)); err != nil {
				t.Fatal(err)
			}
		}
		return filepath.Join(dir, "config.json")
	}
	open := func(path string) (*Server, map[string]string) {
		t.Helper()
		s, err := Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		tree := treeOf(t, filepath.Dir(path))
		for name, data := range tree {
			tree[name] = strings.ReplaceAll(data, filepath.Dir(path), "DIR")
		}
		return s, tree
	}
	s, err := Open(at(was), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetRestart(func() {})
	if _, err := s.Restore(t.Context(), RestoreRequest{Backup: b}); err != nil {
		t.Fatal(err)
	}
	waits := map[string]string{}
	for name, data := range treeOf(t, s.dir) {
		waits[name] = strings.ReplaceAll(data, s.dir, "DIR")
	}

	// Before it is taken: written in part, or all but for the last step.
	half := maps.Clone(was)
	for name, data := range waits {
		if rest, ok := strings.CutPrefix(name, restoreDir+"/"); ok {
			half[restoreDir+restoring+"/"+rest] = data[:len(data)/2]
		}
	}
	if _, tree := open(at(half)); tree[restoreDir+restoring+"/state.json"] != "" || tree["server.key"] != was["server.key"] || tree["config.json"] != was["config.json"] {
		t.Errorf("one that was not taken: %v", slices.Sorted(maps.Keys(tree)))
	}

	// After: with each number of files in place.
	var files []string
	for name := range waits {
		if rest, ok := strings.CutPrefix(name, restoreDir+"/files/"); ok {
			files = append(files, rest)
		}
	}
	slices.Sort(files)
	var want map[string]string
	for n := 0; n <= len(files); n++ {
		tree := map[string]string{}
		for name, data := range waits {
			tree[name] = data
		}
		for _, name := range files[:n] {
			tree[name] = tree[restoreDir+"/files/"+name]
			delete(tree, restoreDir+"/files/"+name)
		}
		path := at(tree)
		for name := range tree { // the paths in it are this directory's
			p := filepath.Join(filepath.Dir(path), filepath.FromSlash(name))
			if raw, err := os.ReadFile(p); err == nil {
				os.WriteFile(p, bytes.ReplaceAll(raw, []byte("DIR"), []byte(filepath.Dir(path))), 0o600)
			}
		}
		s, got := open(path)
		delete(got, "state.json") // which says when it was written
		if want == nil {
			want = got
		}
		if !maps.Equal(got, want) {
			t.Errorf("with %d files in place: %v, want %v", n, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
		}
		if u := s.book.usage()["bob"]; u.Down != 7e9 || s.book.givenRules() != (rulesGiven{Torrents: true}) || len(s.File().Users) != 2 {
			t.Errorf("with %d files in place: bob %+v, rules %+v, %d users", n, u, s.book.givenRules(), len(s.File().Users))
		}
	}
	if want["server.key"] == was["server.key"] || len(files) < 8 {
		t.Errorf("the files of the backup: %v", files)
	}
}
