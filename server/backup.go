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
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/certs"
	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/rtc"
)

// A backup is all that makes this server the one its users' links know, and its operator: its
// configuration with its users, its keys and certificates, and what each user has used. What
// is the machine's own is not in it: the management API, how LightWarp is reached, where the
// state is kept; nor are its log, its history and its reports. Put back (Restore), on this
// machine or on another, it is the same server: all of it, or, where anything of it cannot be
// taken, nothing.

const (
	// BackupKind is what a backup says it is, and BackupFormat its format.
	BackupKind   = "novra-server-backup"
	BackupFormat = 1
	// MaxBackup is the largest the API takes.
	MaxBackup = 32 << 20
	// maxBackupFiles bounds what a backup's files hold together: as text they are a third more,
	// and the users are beside them.
	maxBackupFiles = MaxBackup / 2
)

// Backup is a server, for it to be put back.
type Backup struct {
	Kind   string    `json:"kind"`
	Format int       `json:"format"`
	At     time.Time `json:"at"`
	// Version is the program's.
	Version string `json:"version,omitempty"`
	// Dir is the configuration's directory, which paths in Config may begin with.
	Dir string `json:"dir"`
	// Addresses are the machine's own, that its ways may be reached at or listen on.
	Addresses []string `json:"addresses,omitempty"`
	// Config is the configuration (File), without what is the machine's own.
	Config json.RawMessage `json:"config"`
	Files  []BackupFile    `json:"files,omitempty"`
	// Users are what each user has used, and when they were last connected.
	Users map[string]UserUse `json:"users,omitempty"`
	// TorrentsRule and LocalRule are state.rulesGiven: without them rules the operator took
	// away would be given again.
	TorrentsRule bool `json:"torrents_rule,omitempty"`
	LocalRule    bool `json:"local_rule,omitempty"`
	// LightWarp is how many tunnels LightWarp has here, where the server had it installed.
	LightWarp int `json:"lightwarp_tunnels,omitempty"`
	// Left are files that could not be read, or were too large.
	Left []string `json:"left,omitempty"`
}

// BackupFile is a file of a backup: Name beside the configuration, with slashes; or Path, where
// a way's certificate is elsewhere on the machine.
type BackupFile struct {
	Name string `json:"name,omitempty"`
	Path string `json:"path,omitempty"`
	Data []byte `json:"data"`
}

// UserUse is what a user has used, and when they were last connected.
type UserUse struct {
	Up   int64     `json:"up,omitempty"`
	Down int64     `json:"down,omitempty"`
	Last time.Time `json:"last,omitzero"`
}

// inside is the path p, of a file named in the configuration in dir, relative to dir, with
// slashes; false for one that is elsewhere.
func inside(dir, p string) (string, bool) {
	rel, err := filepath.Rel(dir, resolve(dir, p))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// certificateOfFile reports whether a way's certificate is in a file.
func (in Inbound) certificateOfFile() bool {
	return in.Certificate != "" && in.Certificate != CertSelf && in.Certificate != CertACME
}

// Backup returns the server as it is now.
func (s *Server) Backup(ctx context.Context) (Backup, error) {
	tunnels := s.lightWarpTunnels(ctx)
	// Nothing of it is changed meanwhile.
	s.editing.Lock()
	defer s.editing.Unlock()
	f := *s.File()
	b := Backup{Kind: BackupKind, Format: BackupFormat, At: s.now().UTC().Truncate(time.Second), Version: s.version, Dir: s.dir}
	for _, a := range append([]string{f.Host(), s.machine.address(f.Host()).String()}, machineAddresses()...) {
		if ip, err := netip.ParseAddr(a); err == nil && !slices.Contains(b.Addresses, ip.Unmap().String()) {
			b.Addresses = append(b.Addresses, ip.Unmap().String())
		}
	}

	size := 0
	took := map[string]bool{}
	take := func(file BackupFile, at string, must bool) error {
		if key := file.Name + "\n" + file.Path; took[key] {
			return nil
		} else {
			took[key] = true
		}
		data, err := os.ReadFile(at)
		switch {
		case errors.Is(err, fs.ErrNotExist) && !must:
			return nil // not made yet: made when first wanted
		case err != nil && must:
			return err
		case err != nil || size+len(data) > maxBackupFiles:
			b.Left = append(b.Left, file.Name+file.Path)
			return nil
		}
		size += len(data)
		file.Data = data
		b.Files = append(b.Files, file)
		return nil
	}
	// The server's key first: without it there is nothing to put back.
	name, in := inside(s.dir, f.keyFile(s.dir))
	if !in {
		name, f.KeyFile = "server.key", ""
	}
	if err := take(BackupFile{Name: name}, s.File().keyFile(s.dir), true); err != nil {
		return Backup{}, err
	}
	for _, name := range []string{SelfCertFile, SelfKeyFile, SSHHostKeyFile, WebRTCCertificateFile} {
		take(BackupFile{Name: name}, filepath.Join(s.dir, name), false)
	}
	for _, dir := range []string{CertsDir, OwnCertsDir} {
		filepath.WalkDir(filepath.Join(s.dir, dir), func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				name, _ := inside(s.dir, p)
				take(BackupFile{Name: name}, p, false)
			}
			return nil
		})
	}
	for _, in := range f.Inbounds {
		if !in.certificateOfFile() {
			continue
		}
		for _, p := range []string{in.Certificate, in.CertificateKey} {
			at := filepath.Clean(resolve(s.dir, p))
			if name, ok := inside(s.dir, at); ok {
				take(BackupFile{Name: name}, at, false)
			} else {
				take(BackupFile{Path: at}, at, false)
			}
		}
	}
	for _, name := range f.listsByHand(s.dir) {
		take(BackupFile{Name: name}, filepath.Join(s.dir, name), false)
	}

	f.API, f.State = nil, ""
	if f.LightWarp != nil {
		f.LightWarp = nil
		if h := s.File().LightWarp.RenewH; h != 0 {
			f.LightWarp = &LightWarp{RenewH: h}
		}
	}
	config, err := json.Marshal(&f)
	if err != nil {
		return Backup{}, err
	}
	b.Config = config
	b.Users = s.book.uses()
	given := s.book.givenRules()
	b.TorrentsRule, b.LocalRule = given.Torrents, given.Local
	b.LightWarp = tunnels
	return b, nil
}

// listsByHand are the files of lists in dir that come from no address: someone put them there.
func (f *File) listsByHand(dir string) (names []string) {
	lists := GeoLists{}
	if f.Geo != nil {
		lists = *f.Geo
	}
	for name, from := range map[string]string{"geosite.dat": lists.SiteURL, "geoip.dat": lists.IPURL} {
		if _, err := os.Stat(filepath.Join(dir, name)); from == "" && err == nil {
			names = append(names, name)
		}
	}
	for _, name := range extNamed(f.Routing) {
		if !slices.ContainsFunc(lists.Files, func(l GeoFile) bool { return l.Name == name }) && geo.CheckExtName(name) == nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// lightWarpTunnels is how many tunnels LightWarp has, where the server had it installed; 0
// where not, or where it does not say.
func (s *Server) lightWarpTunnels(ctx context.Context) int {
	if _, err := os.Stat(filepath.Join(s.dir, LightWarpResultFile)); err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, _, err := s.lightWarpCall(ctx, http.MethodGet, "/api/status", nil)
	var st struct {
		Count int `json:"count"`
	}
	if err != nil || json.Unmarshal(raw, &st) != nil || st.Count < 0 || st.Count > MaxLightWarp {
		return 0
	}
	return st.Count
}

// uses is what each user has used, and when they were last connected.
func (b *book) uses() map[string]UserUse {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]UserUse{}
	for name, a := range b.byName {
		u := UserUse{Up: a.up.Load(), Down: a.down.Load(), Last: a.last.UTC()}
		for l := range a.sessions {
			if len(l.ways) > 0 {
				u.Last = b.now().UTC().Truncate(time.Second)
			}
		}
		if u != (UserUse{}) {
			out[name] = u
		}
	}
	return out
}

// RestoreRequest is a backup to be put back; To, where clients reach this machine, if it is
// another one than the backup's: what was reached at the one before, or listened on it, is here
// then. Names stay as they are.
type RestoreRequest struct {
	Backup
	To string `json:"to,omitempty"`
}

// Moved is something of a way that is not as it was in the backup, since this machine is another
// one: What is "address", "listen", "peers", "relays" or "certificate".
type Moved struct {
	Way  int    `json:"way,omitempty"` // its number; 0 for the server's own address
	What string `json:"what"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Until is, of a certificate that another program kept up where it was, when it ends:
	// nothing renews the copy here.
	Until time.Time `json:"until,omitzero"`
}

// RestoreResult is what came of a RestoreRequest that was taken: the server starts again now.
type RestoreResult struct {
	Restarting bool    `json:"restarting"`
	Moved      []Moved `json:"moved,omitempty"`
}

// restoreDir is where, beside the configuration, a backup that was taken waits for the server to
// start again, whole: what is there is put in place before anything else is read. While it is
// being written it has restoring at its end.
const (
	restoreDir = "restore"
	restoring  = ".new"
)

// waiting is what of a backup is not a file of the configuration's directory.
type waiting struct {
	Users map[string]UserUse `json:"users,omitempty"`
	rulesGiven
}

// errNewerServer is a backup that this server does not know all of.
func errNewerServer(b Backup, why error) error {
	v := b.Version
	if v == "" {
		v = "another version"
	}
	return badRequest("the backup is of novra-server %s, and this one cannot take all of it: bring this server up to date first (%v)", v, why)
}

// Restore takes a backup: it is checked whole, written beside the configuration, and put in place
// as the server starts again, which it does at once. No user has used less after it than before.
func (s *Server) Restore(ctx context.Context, req RestoreRequest) (RestoreResult, error) {
	b := req.Backup
	if b.Kind != BackupKind {
		return RestoreResult{}, badRequest("this is not a backup of novra-server")
	}
	if b.Format != BackupFormat {
		return RestoreResult{}, errNewerServer(b, fmt.Errorf("format %d", b.Format))
	}
	if s.restart == nil {
		return RestoreResult{}, &apiError{http.StatusConflict, "a backup is put in place as the server starts again, and this one cannot start itself again: it is not run by systemd", ErrConfig}
	}
	var f File
	dec := json.NewDecoder(bytes.NewReader(b.Config))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return RestoreResult{}, errNewerServer(b, err)
	}
	files := map[string][]byte{}     // by name
	elsewhere := map[string][]byte{} // by path
	for _, file := range b.Files {
		switch {
		case file.Name != "" && fs.ValidPath(file.Name) && mayRestore(file.Name):
			files[file.Name] = file.Data
		case file.Name == "" && filepath.IsAbs(file.Path):
			elsewhere[file.Path] = file.Data
		default:
			return RestoreResult{}, badRequest("the backup has a file that is none of a server's: %q", file.Name+file.Path)
		}
	}

	// From here until the server ends nothing else is changed: it would be lost.
	s.editing.Lock()
	kept := false
	defer func() {
		if !kept {
			s.editing.Unlock()
		}
	}()
	now := s.File()
	f.API, f.State = now.API, now.State
	if now.LightWarp != nil {
		own := *now.LightWarp
		own.RenewH = 0
		if f.LightWarp != nil {
			own.RenewH = f.LightWarp.RenewH
		}
		if f.LightWarp = &own; own == (LightWarp{}) {
			f.LightWarp = nil
		}
	}
	stage := filepath.Join(s.dir, restoreDir+restoring)
	if err := os.RemoveAll(stage); err != nil {
		return RestoreResult{}, err
	}
	defer os.RemoveAll(stage)

	var res RestoreResult
	s.fitFiles(&f, b, files, elsewhere, &res)
	if req.To != "" {
		if err := s.move(&f, b, req.To, files, &res); err != nil {
			return RestoreResult{}, err
		}
	}
	if err := f.Validate(); err != nil {
		return RestoreResult{}, badRequest("the backup's configuration: %v", err)
	}
	if err := s.checkFiles(&f, files); err != nil {
		return RestoreResult{}, badRequest("the backup: %v", err)
	}
	if err := s.checkLists(ctx, &f, files); err != nil {
		return RestoreResult{}, badRequest("the backup's routing: %v", err)
	}

	config, err := f.Marshal()
	if err != nil {
		return RestoreResult{}, err
	}
	files[filepath.Base(s.path)] = config
	for name, data := range files {
		if err := writeSynced(filepath.Join(stage, "files", filepath.FromSlash(name)), data); err != nil {
			return RestoreResult{}, err
		}
	}
	rest, err := json.Marshal(waiting{b.Users, rulesGiven{Torrents: b.TorrentsRule, Local: b.LocalRule}})
	if err != nil {
		return RestoreResult{}, err
	}
	if err := writeSynced(filepath.Join(stage, "state.json"), rest); err != nil {
		return RestoreResult{}, err
	}
	// With this one step it is taken: a server that ends after it, however it ends, starts as the
	// backup has it, and one that ends before it as it was.
	to := filepath.Join(s.dir, restoreDir)
	if err := os.RemoveAll(to); err != nil {
		return RestoreResult{}, err
	}
	if err := os.Rename(stage, to); err != nil {
		return RestoreResult{}, err
	}
	syncDir(s.dir)
	kept = true
	res.Restarting = true
	s.log.Info("a backup is put in place as the server starts again, which it does now", "of", b.At, "users", len(f.Users), "ways", len(f.Inbounds))
	return res, nil
}

// mayRestore reports whether a backup may have the file name: none of the machine's own, and none
// that the server's root helper reads.
func mayRestore(name string) bool {
	switch first, _, _ := strings.Cut(name, "/"); first {
	case APICertFile, APIKeyFile, UpdateRequestFile, UpdateResultFile, UpdaterFile, LightWarpResultFile, AcmeWebroot,
		restoreDir, restoreDir + restoring, "config.json":
		return false
	}
	return path.Clean(name) == name && !strings.HasPrefix(name, ".")
}

// fitFiles has f name its files as they will be here: those beside the configuration where this
// one's is, and a way's certificate that was elsewhere on its machine where it is on this one
// too, or a copy of it, kept with those the operator gave.
func (s *Server) fitFiles(f *File, b Backup, files, elsewhere map[string][]byte, res *RestoreResult) {
	// here is where a file is on this machine that was at p on the other; false for one that was
	// not beside the configuration, and then where it was.
	here := func(p string) (string, bool) {
		if p = filepath.Clean(resolve(b.Dir, p)); !filepath.IsAbs(p) {
			return p, true
		}
		if name, ok := inside(b.Dir, p); ok {
			return filepath.Join(s.dir, filepath.FromSlash(name)), true
		}
		return p, false
	}
	if f.KeyFile != "" {
		f.KeyFile, _ = here(f.KeyFile)
	}
	for i := range f.Inbounds {
		in := &f.Inbounds[i]
		if !in.certificateOfFile() {
			continue
		}
		cert, beside := here(in.Certificate)
		key, too := here(in.CertificateKey)
		if beside && too {
			in.Certificate, in.CertificateKey = cert, key
			continue
		}
		if _, err := tls.LoadX509KeyPair(cert, key); err == nil {
			in.Certificate, in.CertificateKey = cert, key
			continue // the same machine, or one that has them there too: they go on being renewed
		}
		m := Moved{Way: i + 1, What: "certificate", From: cert, To: CertSelf}
		in.Certificate, in.CertificateKey = CertSelf, ""
		if pair, err := tls.X509KeyPair(elsewhere[cert], elsewhere[key]); err == nil {
			sum := sha256.Sum256(pair.Certificate[0])
			dir := OwnCertsDir + "/" + hex.EncodeToString(sum[:6])
			files[dir+"/"+certs.CertFile], files[dir+"/"+certs.KeyFile] = elsewhere[cert], elsewhere[key]
			in.Certificate = filepath.Join(s.dir, filepath.FromSlash(dir), certs.CertFile)
			in.CertificateKey = filepath.Join(s.dir, filepath.FromSlash(dir), certs.KeyFile)
			m.To = in.Certificate
			if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
				m.Until = leaf.NotAfter.UTC()
			}
		}
		res.Moved = append(res.Moved, m)
	}
}

// move has f reached at to, where it was reached at the address of the machine b was taken on,
// and listen on this machine's addresses, where it listened on one of that one's. Names stay.
func (s *Server) move(f *File, b Backup, to string, files map[string][]byte, res *RestoreResult) error {
	to = strings.Trim(strings.TrimSpace(to), "[]")
	now, err := netip.ParseAddr(to)
	if err != nil {
		return badRequest("to: %q is not an address", to)
	}
	now = now.Unmap()
	was := map[netip.Addr]bool{}
	for _, a := range append(slices.Clone(b.Addresses), f.Address) {
		if ip, err := netip.ParseAddr(strings.Trim(a, "[]")); err == nil && ip.Unmap() != now {
			was[ip.Unmap()] = true
		}
	}
	// at is host as it is here; false where it is as it was.
	at := func(host string) (string, bool) {
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil || !was[ip.Unmap()] {
			return host, false
		}
		return now.String(), true
	}
	// hostPort is that for a host with a port, or without.
	hostPort := func(addr string) (string, bool) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return at(addr)
		}
		h, moved := at(host)
		if !moved {
			return addr, false
		}
		return net.JoinHostPort(h, port), true
	}
	change := func(way int, what string, v *string, as func(string) (string, bool)) {
		if next, moved := as(*v); moved {
			res.Moved = append(res.Moved, Moved{Way: way, What: what, From: *v, To: next})
			*v = next
		}
	}
	change(0, "address", &f.Address, at)
	for i := range f.Inbounds {
		in, n := &f.Inbounds[i], i+1
		change(n, "address", &in.Address, hostPort)
		for j := range in.Hosts {
			change(n, "address", &in.Hosts[j].Address, hostPort)
		}
		for j := range in.Peers {
			change(n, "peers", &in.Peers[j], at)
		}
		for j := range in.Relays {
			for k := range in.Relays[j].URLs {
				change(n, "relays", &in.Relays[j].URLs[k], func(u string) (string, bool) { return relayAt(u, hostPort) })
			}
		}
		change(n, "listen", &in.Listen, s.listensAt)
		s.certificateMoved(n, in, was, files, res)
	}
	// What was for the addresses before is not asked for again.
	for name := range files {
		rest, ok := strings.CutPrefix(name, CertsDir+"/")
		if dir, _, in := strings.Cut(rest, "/"); ok && in {
			if ip, err := netip.ParseAddr(strings.ReplaceAll(dir, "_", ":")); err == nil && was[ip.Unmap()] {
				delete(files, name)
			}
		}
	}
	return nil
}

// relayAt is a relay's address ("turn:HOST:PORT?transport=udp") with its host as hostPort has it.
func relayAt(u string, hostPort func(string) (string, bool)) (string, bool) {
	scheme, rest, ok := strings.Cut(u, ":")
	if !ok {
		return u, false
	}
	addr, query, asks := strings.Cut(rest, "?")
	next, moved := hostPort(addr)
	if !moved {
		return u, false
	}
	if u = scheme + ":" + next; asks {
		u += "?" + query
	}
	return u, true
}

// listensAt is where a way listens that listened on an address this machine does not have: on
// this machine's own of its kind, or on all of them where it has none.
func (s *Server) listensAt(listen string) (string, bool) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.IsUnspecified() || ip.IsLoopback() {
		return listen, false
	}
	own := s.ownAddresses()
	if slices.Contains(own, ip.Unmap()) {
		return listen, false
	}
	for _, a := range own {
		if a.Is4() == ip.Unmap().Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			return net.JoinHostPort(a.String(), port), true
		}
	}
	return ":" + port, true
}

// ownAddresses are this machine's, the one it reaches the world from first.
func (s *Server) ownAddresses() (own []netip.Addr) {
	if a, err := netip.ParseAddr(ownAddress()); err == nil {
		own = append(own, a.Unmap())
	}
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own = append(own, p.Addr().Unmap().WithZone(""))
		}
	}
	return own
}

// certificateMoved gives a way the server's own certificate, which links pin, where an authority
// signed the one it has for an address of the machine before: no client would take it here.
func (s *Server) certificateMoved(n int, in *Inbound, was map[netip.Addr]bool, files map[string][]byte, res *RestoreResult) {
	name, ok := inside(s.dir, in.Certificate)
	if !in.certificateOfFile() || in.Name != "" || !ok {
		return
	}
	chain := chainOf(files[name])
	if len(chain) == 0 || len(chain[0].DNSNames) > 0 {
		return // what does not read, checkFiles says
	}
	for _, ip := range chain[0].IPAddresses {
		a, _ := netip.AddrFromSlice(ip)
		if was[a.Unmap()] && (strings.HasPrefix(name, CertsDir+"/") || trustedFor(chain, ip.String(), s.now())) {
			res.Moved = append(res.Moved, Moved{Way: n, What: "certificate", From: ip.String(), To: CertSelf})
			in.Certificate, in.CertificateKey = CertSelf, ""
			return
		}
	}
}

// chainOf are the certificates in PEM text, those that read.
func chainOf(text []byte) (chain []*x509.Certificate) {
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return chain
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			chain = append(chain, c)
		}
	}
}

// checkFiles sees that f starts with files: that its key is one, and each certificate with its
// key. What is not among them is made by the server as it is first wanted.
func (s *Server) checkFiles(f *File, files map[string][]byte) error {
	name, _ := inside(s.dir, f.keyFile(s.dir))
	if _, err := noise.ParseKey(strings.TrimSpace(string(files[name]))); err != nil {
		return fmt.Errorf("the server's key, %s: %w", name, err)
	}
	if b, ok := files[SelfCertFile]; ok {
		if _, err := tls.X509KeyPair(b, files[SelfKeyFile]); err != nil {
			return fmt.Errorf("%s: %w", SelfCertFile, err)
		}
	}
	if b, ok := files[SSHHostKeyFile]; ok {
		if _, err := ssh.ParsePrivateKey(b); err != nil {
			return fmt.Errorf("%s: %w", SSHHostKeyFile, err)
		}
	}
	if b, ok := files[WebRTCCertificateFile]; ok {
		if _, err := rtc.DecodeCertificate(b); err != nil {
			return fmt.Errorf("%s: %w", WebRTCCertificateFile, err)
		}
	}
	for i, in := range f.Inbounds {
		if !in.certificateOfFile() {
			continue
		}
		cert, ok := inside(s.dir, in.Certificate)
		key, _ := inside(s.dir, in.CertificateKey)
		if !ok {
			continue // elsewhere on this machine, where it was read (fitFiles)
		}
		if _, err := tls.X509KeyPair(files[cert], files[key]); err != nil {
			return fmt.Errorf("the certificate of way %d, %s: %w", i+1, cert, err)
		}
	}
	return nil
}

// checkLists sees that the routing of f can be read with the lists it will have here: those of
// files, those that are here already, and else those of their addresses, which are downloaded and
// added to files.
func (s *Server) checkLists(ctx context.Context, f *File, files map[string][]byte) error {
	if f.Routing.Plain() {
		return nil
	}
	dir, err := os.MkdirTemp(s.dir, ".lists.*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	lists := GeoLists{}
	if f.Geo != nil {
		lists = *f.Geo
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client, into := &http.Client{}, geo.Files{Dir: dir}
	have := func(name string, download func() error) error {
		to := filepath.Join(dir, name)
		if b, ok := files[name]; ok {
			return os.WriteFile(to, b, 0o600)
		}
		if _, err := os.Stat(filepath.Join(s.dir, name)); err == nil {
			return os.Symlink(filepath.Join(s.dir, name), to)
		}
		if download == nil {
			return nil
		}
		if err := download(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		b, err := os.ReadFile(to)
		files[name] = b
		return err
	}
	for _, l := range []struct {
		kind geo.Kind
		from string
	}{{geo.KindSite, lists.SiteURL}, {geo.KindIP, lists.IPURL}} {
		var download func() error
		if l.from != "" {
			download = func() error { _, err := into.Update(ctx, client, l.kind, l.from); return err }
		}
		if err := have(string(l.kind)+".dat", download); err != nil {
			return err
		}
	}
	for _, l := range lists.Files {
		if err := have(l.Name, func() error { _, err := into.UpdateExt(ctx, client, l.Name, l.URL); return err }); err != nil {
			return err
		}
	}
	for _, name := range extNamed(f.Routing) {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			if err := have(name, nil); err != nil {
				return err
			}
		}
	}
	_, err = newRoutes(f.Routing, dir, nil)
	return err
}

// writeSynced writes a new file, and the directories it is in, so that it is there after the
// machine stops short.
func writeSynced(name string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	syncDir(filepath.Dir(name))
	return err
}

// syncDir has what was renamed in a directory be so after the machine stops short, where the
// system can.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// finishRestore puts in place the backup that waits beside the configuration at path, if one does,
// and returns what of it is the state's: to be called before anything there is read. It can end at
// any step and be called again: what is in place already is no longer waiting.
func finishRestore(path string) (*waiting, error) {
	dir := filepath.Dir(path)
	os.RemoveAll(filepath.Join(dir, restoreDir+restoring)) // one that was never taken
	from := filepath.Join(dir, restoreDir)
	raw, err := os.ReadFile(filepath.Join(from, "state.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var w waiting
	if err == nil {
		err = json.Unmarshal(raw, &w)
	}
	if err == nil {
		err = place(filepath.Join(from, "files"), dir)
	}
	if err != nil {
		return nil, fmt.Errorf("the backup that waits in %s could not be put in place: %w", from, err)
	}
	return &w, nil
}

// place moves what is in from into to, over what is there, which keeps its mode.
func place(from, to string) error {
	entries, err := os.ReadDir(from)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		src, dst := filepath.Join(from, e.Name()), filepath.Join(to, e.Name())
		there, err := os.Stat(dst)
		switch {
		case e.IsDir() && err == nil && there.IsDir():
			if err := place(src, dst); err != nil {
				return err
			}
			continue
		case err == nil && !e.IsDir():
			os.Chmod(src, there.Mode().Perm())
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
	}
	syncDir(to)
	return nil
}

// took has the book know what a backup says that was put in place: of each user the larger of what
// they have used here and there.
func (b *book) took(w *waiting) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, u := range w.Users {
		if a := b.byName[name]; a != nil {
			if u.Up+u.Down > a.up.Load()+a.down.Load() {
				a.up.Store(u.Up)
				a.down.Store(u.Down)
			}
			if u.Last.After(a.last) {
				a.last = u.Last
			}
		} else if c := b.gone[name]; u.Up+u.Down > c.Up+c.Down {
			b.gone[name] = counts{u.Up, u.Down}
		}
	}
	b.given = w.rulesGiven
	b.changed.Store(true)
}

func (s *Server) apiBackup(w http.ResponseWriter, r *http.Request) {
	b, err := s.Backup(r.Context())
	if err != nil {
		reply(w, nil, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, b, nil)
}

func (s *Server) apiRestore(w http.ResponseWriter, r *http.Request) {
	var req RestoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		reply(w, nil, badRequest("the request is not as it should be: %v", err))
		return
	}
	res, err := s.Restore(r.Context(), req)
	if err != nil {
		reply(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(res)
	go func() {
		time.Sleep(300 * time.Millisecond)
		s.restart()
	}()
}
