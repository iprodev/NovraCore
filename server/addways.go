// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/iprodev/novracore/internal/rtc"
)

// Ways in are added, moved, turned on and off and taken away here: for
// the management API, and for a program that changes a server's file
// while the server is not running.

// WaySpec is a way in to add: its type, and what of it the operator
// chooses; the rest is chosen for them.
type WaySpec struct {
	Type string `json:"type"`
	// Port is where it listens; a free one of those usual for its type
	// if not given.
	Port int `json:"port,omitempty"`
	// Target is the real site of a reality way, host or host:port.
	Target string `json:"target,omitempty"`
	// SSHUser is who clients of an SSH way sign in as ("ubuntu" if not
	// given).
	SSHUser string `json:"ssh_user,omitempty"`
	// Host is the name a CDN serves the server under: for a CDN way, and
	// for an XHTTP way that is reached through a CDN.
	Host string `json:"host,omitempty"`
	// Clean are the clean addresses of the CDN of a way through one
	// (Inbound.Clean).
	Clean []string `json:"clean,omitempty"`
	// Plain has an XHTTP way reached over plain HTTP, without TLS (on
	// port 80, if free). HTTP3 has an XHTTP way over TLS offer HTTP/3 too
	// (its port free over UDP as well).
	Plain bool `json:"plain,omitempty"`
	HTTP3 bool `json:"http3,omitempty"`
	// Zone, Resolvers and Record are a DNS way's.
	Zone      string   `json:"zone,omitempty"`
	Resolvers []string `json:"resolvers,omitempty"`
	Record    string   `json:"record,omitempty"`
	// Ports are more UDP ports a QUIC way listens on ("first-last"), and
	// Obfs has its packets scrambled.
	Ports string `json:"ports,omitempty"`
	Obfs  bool   `json:"obfs,omitempty"`

	// For TURN: where else it may relay to (Peers), besides this
	// machine; Ports, as for QUIC, is the range its relays take ports
	// from. For WebRTC: the relays it can be reached through.
	Peers  []string `json:"peers,omitempty"`
	Relays []Relay  `json:"relays,omitempty"`

	// Settings are the rest of what a way can be changed in
	// (ChangeWayRequest, but for its port and whether it is off), given
	// it as it is added: one form can add a way and change it alike.
	Settings *ChangeWayRequest `json:"settings,omitempty"`
}

// WayTypes are the types of ways in, in the order they are offered.
var WayTypes = []string{InboundTLS, InboundReality, InboundXHTTP, InboundQUIC, InboundWebRTC, InboundSSH, InboundScrambled, InboundCDN, InboundDNS, InboundTURN}

// WebRTCPort is where a WebRTC way listens unless told: a media server's
// (LiveKit's) one UDP port.
const WebRTCPort = 7882

// The ports each type of way is put on, if free, before one at random. A
// scrambled way has none: it is no protocol that has a port.
var usualPorts = map[string][]int{
	InboundTLS:     {443, 8443, 2096, 2087},
	InboundReality: {443, 8443, 2087},
	InboundXHTTP:   {2053, 2083, 8443, 2096},
	InboundQUIC:    {443, 8443, 2053},
	InboundSSH:     {2222, 22222, 2022},
	// Media servers' UDP ports: LiveKit's, Jitsi's, and of a range.
	InboundWebRTC: {WebRTCPort, 10000, 50000},
	// TURN's own ports, and those of its other servers.
	InboundTURN: {TURNPort, 3479, 5349},
	// The ports a CDN such as Cloudflare speaks plain HTTP to.
	InboundCDN: {80, 8080, 8880, 2052, 2082, 2086, 2095},
}

// plainPorts are the ports a plain XHTTP way is put on: those of web
// sites without TLS.
var plainPorts = []int{80, 8080, 8880, 2052, 2082, 2086, 2095}

// Host is where clients reach this machine: the file's address, or else
// where its ways say; "" if nothing says.
func (f *File) Host() string {
	if f.Address != "" {
		return strings.Trim(f.Address, "[]")
	}
	for _, in := range f.Inbounds {
		if in.Name != "" && !in.viaCDN() && in.Type != InboundDNS {
			return in.Name
		}
	}
	for _, in := range f.Inbounds {
		if in.Address == "" || in.viaCDN() {
			continue
		}
		if host, _, err := net.SplitHostPort(in.Address); err == nil {
			if host != "" {
				return host
			}
		} else {
			return strings.Trim(in.Address, "[]")
		}
	}
	return ""
}

// serverNameFor is the name a new way's handshake asks for: that of the
// server's other ways, or its address where that is a name.
func (f *File) serverNameFor() string {
	for _, in := range f.Inbounds {
		if in.Name != "" && !in.viaCDN() && (in.Type == InboundTLS || in.Type == InboundQUIC || in.Type == InboundXHTTP) {
			return in.Name
		}
	}
	if h := f.Host(); h != "" && net.ParseIP(h) == nil {
		return h
	}
	return ""
}

// certificateFor gives a new way the certificate of the server's other
// ways, where they have one from files or from Let's Encrypt for the
// same name; a certificate of the server's own otherwise.
func (f *File) certificateFor(in *Inbound) {
	for _, o := range f.Inbounds {
		switch o.Certificate {
		case "", CertSelf:
			continue
		case CertACME:
			if o.Name == "" || o.Name != in.Name {
				continue
			}
		}
		if !o.hasCertificate() {
			continue
		}
		in.Certificate, in.CertificateKey = o.Certificate, o.CertificateKey
		return
	}
}

// PortFree reports whether a port, as "host:port", can be listened on
// over network ("tcp" or "udp") on this machine.
func PortFree(network, address string) bool {
	if network == "udp" {
		c, err := net.ListenPacket("udp", address)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// FreePort is the first of ports that is free on this machine over
// network, or one at random above 20000; 0 if none is found.
func FreePort(network string, ports ...int) int {
	return freePortBut(network, nil, ports...)
}

func freePortBut(network string, taken map[string]bool, ports ...int) int {
	ok := func(p int) bool {
		return !taken[network+" "+strconv.Itoa(p)] && PortFree(network, ":"+strconv.Itoa(p))
	}
	for _, p := range ports {
		if p > 0 && ok(p) {
			return p
		}
	}
	for range 200 {
		if p := 20000 + mrand.IntN(40000); ok(p) {
			return p
		}
	}
	return 0
}

// freeBothBut is freePortBut for a port free over TCP and UDP both.
func freeBothBut(taken map[string]bool, ports ...int) int {
	ok := func(p int) bool {
		s := strconv.Itoa(p)
		return !taken["tcp "+s] && !taken["udp "+s] && PortFree("tcp", ":"+s) && PortFree("udp", ":"+s)
	}
	for _, p := range ports {
		if p > 0 && ok(p) {
			return p
		}
	}
	for range 200 {
		if p := 20000 + mrand.IntN(40000); ok(p) {
			return p
		}
	}
	return 0
}

// portsOf are the ports f's ways, on or off, listen on, as "network
// port".
func (f *File) portsOf() map[string]bool {
	taken := map[string]bool{}
	for _, in := range f.Inbounds {
		for _, s := range in.sockets() {
			network, addr, _ := strings.Cut(s, " ")
			if _, p, err := net.SplitHostPort(addr); err == nil {
				taken[network+" "+p] = true
			}
		}
	}
	return taken
}

// network is what a way listens over.
func (in Inbound) network() string {
	if in.Type == InboundQUIC {
		return "udp"
	}
	return "tcp"
}

// NewWay is a way in as spec asks for, on a free port, reached where the
// server's other ways are, or at its address. It is not yet in f.
func NewWay(f *File, spec WaySpec) (Inbound, error) {
	kind := strings.ToLower(strings.TrimSpace(spec.Type))
	if !slices.Contains(WayTypes, kind) {
		return Inbound{}, badRequest("there is no way in of type %q (%s)", spec.Type, strings.Join(WayTypes, ", "))
	}
	if spec.Port < 0 || spec.Port > 65535 {
		return Inbound{}, badRequest("%d is not a port", spec.Port)
	}
	if spec.Plain && (kind != InboundXHTTP || spec.Host != "") {
		return Inbound{}, badRequest("plain is for an XHTTP way to the server itself (clients reach a CDN over TLS)")
	}
	if spec.HTTP3 && (kind != InboundXHTTP || spec.Plain) {
		return Inbound{}, badRequest("http3 is for an XHTTP way over TLS")
	}
	host := f.Host()
	needsHost := kind != InboundDNS && kind != InboundCDN && !(kind == InboundXHTTP && spec.Host != "")
	if needsHost && host == "" {
		return Inbound{}, badRequest("the file does not say where clients reach this machine: give it its address (address)")
	}
	taken := f.portsOf()
	pick := func(network string) (int, error) {
		if spec.Port != 0 {
			networks := []string{network}
			if kind == InboundXHTTP && spec.HTTP3 && spec.Host == "" {
				networks = append(networks, "udp")
			}
			for _, network := range networks {
				if taken[network+" "+strconv.Itoa(spec.Port)] {
					return 0, &apiError{http.StatusConflict, fmt.Sprintf("another way of the server is on %s port %d", strings.ToUpper(network), spec.Port), ErrConfig}
				}
				if !PortFree(network, ":"+strconv.Itoa(spec.Port)) {
					return 0, &apiError{http.StatusConflict, fmt.Sprintf("%s port %d is taken on this machine", strings.ToUpper(network), spec.Port), ErrConfig}
				}
			}
			return spec.Port, nil
		}
		ports := usualPorts[kind]
		switch {
		case kind == InboundXHTTP && spec.Host != "":
			ports = usualPorts[InboundCDN]
		case spec.Plain:
			ports = plainPorts
		}
		var p int
		if kind == InboundXHTTP && spec.HTTP3 && spec.Host == "" {
			p = freeBothBut(taken, ports...)
		} else {
			p = freePortBut(network, taken, ports...)
		}
		if p == 0 {
			return 0, &apiError{http.StatusConflict, "no free port was found", ErrConfig}
		}
		return p, nil
	}
	at := func(p int) string { return net.JoinHostPort(host, strconv.Itoa(p)) }
	name := f.serverNameFor()
	var in Inbound
	switch kind {
	case InboundTLS:
		p, err := pick("tcp")
		if err != nil {
			return Inbound{}, err
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Name: name, Address: at(p)}
	case InboundXHTTP:
		p, err := pick("tcp")
		if err != nil {
			return Inbound{}, err
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Path: "/" + randomHex(8), HTTP3: spec.HTTP3}
		switch {
		case spec.Plain:
			in.Plain, in.Address = true, at(p)
		case spec.Host != "":
			in.Host, in.Clean = strings.TrimSpace(spec.Host), cleaned(spec.Clean)
		default:
			in.Name, in.Address = name, at(p)
		}
	case InboundCDN:
		if spec.Host == "" {
			return Inbound{}, badRequest("a CDN way needs the name the CDN serves the server under (host)")
		}
		p, err := pick("tcp")
		if err != nil {
			return Inbound{}, err
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Host: strings.TrimSpace(spec.Host), Clean: cleaned(spec.Clean), Path: "/" + randomHex(8)}
	case InboundSSH:
		p, err := pick("tcp")
		if err != nil {
			return Inbound{}, err
		}
		user := spec.SSHUser
		if user == "" {
			user = "ubuntu"
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Address: at(p), User: user, Secret: randomHex(16)}
	case InboundScrambled:
		p, err := pick("tcp")
		if err != nil {
			return Inbound{}, err
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Address: at(p), Secret: randomHex(16)}
	case InboundWebRTC:
		p, err := pick("udp")
		if err != nil {
			return Inbound{}, err
		}
		c := rtc.NewCredentials()
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Address: at(p), User: c.Ufrag, Secret: c.Pwd, Relays: spec.Relays}
	case InboundTURN:
		p, err := pick("udp")
		if err != nil {
			return Inbound{}, err
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Address: at(p), Secret: randomHex(16), Ports: spec.Ports, Peers: spec.Peers}
	case InboundQUIC:
		p, err := pick("udp")
		if err != nil {
			return Inbound{}, err
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Name: name, Address: at(p), Ports: spec.Ports}
		if spec.Obfs {
			in.Obfs = randomHex(16)
		}
	case InboundReality:
		target := strings.TrimSpace(spec.Target)
		if target == "" {
			return Inbound{}, badRequest("a reality way needs the real site (target), as www.example.org")
		}
		if _, _, err := net.SplitHostPort(target); err != nil {
			target = net.JoinHostPort(target, "443")
		}
		p, err := pick("tcp")
		if err != nil {
			return Inbound{}, err
		}
		in = Inbound{Type: kind, Listen: ":" + strconv.Itoa(p), Address: at(p), Target: target}
	case InboundDNS:
		if spec.Zone == "" {
			return Inbound{}, badRequest("a DNS way needs its zone, the name whose queries come to this machine")
		}
		if spec.Port != 0 && spec.Port != 53 {
			return Inbound{}, badRequest("the DNS way answers on port 53, where resolvers ask")
		}
		if taken["udp 53"] {
			return Inbound{}, &apiError{http.StatusConflict, "another way of the server answers on port 53", ErrConfig}
		}
		in = Inbound{Type: kind, Zone: strings.TrimSpace(spec.Zone), Resolvers: spec.Resolvers, Record: spec.Record}
		if !PortFree("udp", ":53") || !PortFree("tcp", ":53") {
			// A resolver of the machine's own has the port on the
			// loopback (systemd-resolved, on 127.0.0.53): the way
			// answers on the machine's own address, which that leaves
			// free, and the machine goes on looking names up as before.
			own := ownAddress()
			at := net.JoinHostPort(own, "53")
			if own == "" || !PortFree("udp", at) || !PortFree("tcp", at) {
				return Inbound{}, &apiError{http.StatusConflict, "port 53 is taken on this machine, on its own address too: something else answers DNS here", ErrConfig}
			}
			in.Listen = at
		}
	}
	if in.Type == InboundQUIC && in.Ports != "" {
		for _, s := range in.sockets()[1:] {
			if taken[s] || !PortFree("udp", strings.TrimPrefix(s, "udp ")) {
				return Inbound{}, &apiError{http.StatusConflict, fmt.Sprintf("%s is taken", strings.ToUpper(s)), ErrConfig}
			}
		}
	}
	if in.hasCertificate() {
		f.certificateFor(&in)
	}
	if err := in.validate(); err != nil {
		return Inbound{}, badRequest("%v", err)
	}
	return in, nil
}

// MovePort has a way listen on port, and its links say so where they
// said the old one; it refuses a port something else has.
func MovePort(f *File, in *Inbound, port int) error {
	if port < 1 || port > 65535 {
		return badRequest("%d is not a port", port)
	}
	host, old, err := net.SplitHostPort(in.listen())
	if err != nil {
		return err
	}
	if strconv.Itoa(port) == old {
		return nil
	}
	if in.Type == InboundDNS {
		return badRequest("the DNS way answers on port 53, where resolvers ask")
	}
	network := in.network()
	for j := range f.Inbounds {
		if &f.Inbounds[j] == in {
			continue // the way itself
		}
		for _, s := range f.Inbounds[j].sockets() {
			net_, addr, _ := strings.Cut(s, " ")
			if _, p, err := net.SplitHostPort(addr); err == nil && net_ == network && p == strconv.Itoa(port) {
				return &apiError{http.StatusConflict, fmt.Sprintf("another way of the server is on %s port %d", strings.ToUpper(network), port), ErrConfig}
			}
		}
	}
	if !PortFree(network, net.JoinHostPort(host, strconv.Itoa(port))) {
		return &apiError{http.StatusConflict, fmt.Sprintf("%s port %d is taken on this machine", strings.ToUpper(network), port), ErrConfig}
	}
	in.Listen = net.JoinHostPort(host, strconv.Itoa(port))
	if in.Address != "" && !in.viaCDN() {
		if h, p, err := net.SplitHostPort(in.Address); err == nil && p == old {
			in.Address = net.JoinHostPort(h, strconv.Itoa(port))
		}
	}
	return nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// WayView is a way in, as the API shows it: no secrets.
type WayView struct {
	// N is its number, from 1, as the API and links take them.
	N      int    `json:"n"`
	Type   string `json:"type"`
	Listen string `json:"listen"`
	// Sockets are what it listens on, as "network address".
	Sockets []string `json:"sockets"`
	Port    int      `json:"port"`
	// Reach is where clients reach it.
	Reach string `json:"reach,omitempty"`
	Name  string `json:"name,omitempty"`
	Zone  string `json:"zone,omitempty"`
	Host  string `json:"host,omitempty"`
	// Clean are the clean addresses of the CDN of a way through one, and
	// ECH, whether the CDN takes the names asked for encrypted, by name.
	Clean []string    `json:"clean,omitempty"`
	ECH   []ECHStatus `json:"ech,omitempty"`
	// Hosts are more ways to reach the way (Inbound.Hosts).
	Hosts []WayHost `json:"hosts,omitempty"`
	// Spares and Watch are a reality way's spare targets and whether it
	// moves to one on its own.
	Spares []string `json:"spares,omitempty"`
	Watch  bool     `json:"watch,omitempty"`
	// Target is a reality way's real site.
	Target   string `json:"target,omitempty"`
	Disabled bool   `json:"disabled"`
	// What else the way is made with, as it can be changed (no secrets:
	// an SSH way's password, a scrambled way's secret and a QUIC way's
	// scrambling password are not shown).
	Address     string   `json:"address,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
	Path        string   `json:"path,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Plain       bool     `json:"plain,omitempty"`
	HTTP3       bool     `json:"http3,omitempty"`
	// HTTP3First is what goes first over HTTP/3, for an XHTTP way over TLS, also
	// while it does not go over that: what holds if nothing was named.
	HTTP3First []string `json:"http3_first,omitempty"`
	// Cert is what the way's certificate is, where it has one.
	Cert        *WayCert `json:"cert,omitempty"`
	Decoy       string   `json:"decoy,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Forms       []string `json:"forms,omitempty"`
	Resolvers   []string `json:"resolvers,omitempty"`
	Record      string   `json:"record,omitempty"`
	Stealth     bool     `json:"stealth,omitempty"`
	// Direct is whether links have clients ask the server itself on a DNS
	// way, and where.
	Direct  *WayDirect `json:"direct,omitempty"`
	Ports   string     `json:"ports,omitempty"`
	Obfs    bool       `json:"obfs,omitempty"`
	SSHUser string     `json:"ssh_user,omitempty"`
	Banner  string     `json:"banner,omitempty"`
	// Blocking is how an SSH way stands with those who guess its password.
	Blocking *WayBlocking `json:"blocking,omitempty"`
	// DeviceConnections is how many connections a device may have over the way at once; 0,
	// any number.
	DeviceConnections int `json:"device_connections,omitempty"`
	// Peers and Secret are a TURN way's: where it may relay to besides
	// this machine, and what its users' credentials are made with (for
	// another server's WebRTC way to name it). Relays are a WebRTC way's.
	Peers  []string `json:"peers,omitempty"`
	Secret string   `json:"secret,omitempty"`
	Relays []Relay  `json:"relays,omitempty"`
	// Certificate is "self", "acme" or "file", for the ways that have one.
	Certificate string `json:"certificate,omitempty"`
	// State is "serving", "failed" (Error says why) or "off"; "" where the
	// server is not running.
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
}

// WayDirect is how it stands with asking the server itself on its DNS way.
type WayDirect struct {
	On bool `json:"on"`
	// Address is where it is asked, on port 53: "" where no address of the
	// machine's is known, and links cannot say one.
	Address string `json:"address,omitempty"`
}

// reach is where clients reach a way, as people read it.
func (in Inbound) reach() string {
	switch {
	case in.Type == InboundDNS:
		return in.Zone
	case in.viaCDN():
		return in.Host
	}
	if a, err := in.address(); err == nil {
		return a.String()
	}
	return ""
}

// cleaned is a list of addresses without the empty ones.
func cleaned(list []string) []string {
	var out []string
	for _, a := range list {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// wayView shows the way at index i of f.
func (s *Server) wayView(f *File, i int) WayView {
	in := f.Inbounds[i]
	v := WayView{N: i + 1, Type: in.Type, Listen: in.listen(), Sockets: in.sockets(), Reach: in.reach(),
		Name: in.Name, Zone: in.Zone, Host: in.Host, Clean: in.Clean, Hosts: in.Hosts, Spares: in.Spares, Watch: in.Watch, Target: in.Target, Disabled: in.Disabled,
		Address: in.Address, ServerNames: in.ServerNames, Path: in.Path, Mode: in.Mode, Plain: in.Plain, HTTP3: in.HTTP3, Decoy: in.Decoy,
		Fingerprint: in.Fingerprint, Forms: in.Forms, Resolvers: in.Resolvers, Record: in.Record,
		Stealth: in.Stealth, Ports: in.Ports, Obfs: in.Obfs != "", Banner: in.Banner, DeviceConnections: in.DeviceConnections}
	switch in.Type {
	case InboundXHTTP:
		if !in.Plain {
			v.HTTP3First = in.http3First()
		}
	case InboundSSH:
		v.SSHUser = in.User
		blocking := in.blocking()
		if g := s.guessersOf(in); g != nil {
			blocking = g.view(in)
		}
		v.Blocking = &blocking
	case InboundTURN:
		v.Peers, v.Secret = in.Peers, in.Secret
	case InboundWebRTC:
		v.Relays = in.Relays
	case InboundDNS:
		v.Direct = &WayDirect{On: f.asksItself(in)}
		if at := s.located(f).itselfAt(in); v.Direct.On && at.IsValid() {
			v.Direct.Address = at.String()
		}
	}
	if in.viaCDN() {
		names := []string{in.Host}
		for _, h := range in.Hosts {
			if h.Name != "" && !h.Off && !slices.Contains(names, h.Name) {
				names = append(names, h.Name)
			}
		}
		v.ECH = s.ech.status(names)
	}
	if in.hasCertificate() {
		switch in.Certificate {
		case "", CertSelf:
			v.Certificate = CertSelf
		case CertACME:
			v.Certificate = CertACME
		default:
			v.Certificate = "file"
		}
	}
	v.Port = in.port()
	v.State, v.Error = s.wayState(in)
	v.Cert = s.wayCert(in)
	return v
}

// port is the port the way listens on.
func (in Inbound) port() int {
	_, p, _ := net.SplitHostPort(in.listen())
	n, _ := strconv.Atoi(p)
	return n
}

// Ways returns the server's ways in, with how each fares.
func (s *Server) Ways() []WayView {
	f := s.File()
	views := make([]WayView, 0, len(f.Inbounds))
	for i := range f.Inbounds {
		views = append(views, s.wayView(f, i))
	}
	return views
}

// ErrNoWay is returned for a way that is not there.
var ErrNoWay = errors.New("server: there is no such way in")

func (s *Server) wayAt(f *File, n int) (int, error) {
	if n < 1 || n > len(f.Inbounds) {
		return 0, &apiError{http.StatusNotFound, fmt.Sprintf("there is no way %d", n), ErrNoWay}
	}
	return n - 1, nil
}

// failedToStart is the error of a way that the server could not start,
// once the change that made it is undone.
func (s *Server) failedToStart(in Inbound) error {
	if state, why := s.wayState(in); state == "failed" {
		return &apiError{http.StatusConflict, "the way could not start, and is left as it was: " + why, ErrConfig}
	}
	return nil
}

// AddWay adds a way in as spec asks for, writes the file and starts it;
// one that cannot start is taken out again.
func (s *Server) AddWay(spec WaySpec) (WayView, error) {
	var added Inbound
	f, err := s.change(func(f *File) error {
		in, err := NewWay(f, spec)
		if err != nil {
			return err
		}
		if spec.Settings != nil {
			req := *spec.Settings
			req.Port, req.Disabled = 0, nil
			req.edit(&in)
			if err := in.validate(); err != nil {
				return badRequest("%v", err)
			}
		}
		added = in
		f.Inbounds = append(f.Inbounds, in)
		return nil
	})
	if err != nil {
		return WayView{}, err
	}
	if err := s.failedToStart(added); err != nil {
		s.change(func(f *File) error {
			if i := slices.IndexFunc(f.Inbounds, func(o Inbound) bool { return wayKey(o) == wayKey(added) }); i >= 0 {
				f.Inbounds = slices.Delete(f.Inbounds, i, i+1)
			}
			return nil
		})
		return WayView{}, err
	}
	s.log.Info("way in added", "way", added.Type, "listen", added.listen())
	return s.wayView(f, len(f.Inbounds)-1), nil
}

// ChangeWayRequest changes a way in; what is left out stays as it is,
// and "" takes a setting back to its default. A change the way cannot
// have is refused; one it cannot start with is undone.
type ChangeWayRequest struct {
	Port     int   `json:"port,omitempty"`
	Disabled *bool `json:"disabled,omitempty"`

	Address *string   `json:"address,omitempty"`
	Name    *string   `json:"name,omitempty"`
	Host    *string   `json:"host,omitempty"`
	Clean   *[]string `json:"clean,omitempty"`
	// Hosts replaces the way's hosts; [] takes them away.
	Hosts *[]WayHost `json:"hosts,omitempty"`
	// Spares replaces a reality way's spare targets (host or host:port);
	// Watch turns its moving on its own on or off.
	Spares      *[]string `json:"spares,omitempty"`
	Watch       *bool     `json:"watch,omitempty"`
	Path        *string   `json:"path,omitempty"`
	Mode        *string   `json:"mode,omitempty"`
	Target      *string   `json:"target,omitempty"`
	ServerNames *[]string `json:"server_names,omitempty"`
	Decoy       *string   `json:"decoy,omitempty"`
	Fingerprint *string   `json:"fingerprint,omitempty"`
	Forms       *[]string `json:"forms,omitempty"`
	Zone        *string   `json:"zone,omitempty"`
	Resolvers   *[]string `json:"resolvers,omitempty"`
	Record      *string   `json:"record,omitempty"`
	Stealth     *bool     `json:"stealth,omitempty"`
	// Direct has links say where clients ask the server itself on a DNS way,
	// or not (Inbound.Direct).
	Direct *bool   `json:"direct,omitempty"`
	Ports  *string `json:"ports,omitempty"`
	// Obfs true scrambles a QUIC way's packets (with a new password if
	// it had none), false stops it.
	Obfs *bool `json:"obfs,omitempty"`
	// HTTP3 has an XHTTP way over TLS offer HTTP/3 as well, or not; HTTP3First
	// replaces what goes first there (none: the usual).
	HTTP3      *bool     `json:"http3,omitempty"`
	HTTP3First *[]string `json:"http3_first,omitempty"`
	SSHUser    *string   `json:"ssh_user,omitempty"`
	Banner     *string   `json:"banner,omitempty"`
	// BlockAfter and BlockFor are an SSH way's (Inbound.BlockAfter); 0 for the usual.
	BlockAfter *int `json:"block_after,omitempty"`
	BlockFor   *int `json:"block_for,omitempty"`
	// DeviceConnections is how many connections a device may have over the way at once; 0
	// for any number.
	DeviceConnections *int `json:"device_connections,omitempty"`
	// Peers are where a TURN way may relay to besides this machine;
	// Relays, the relays a WebRTC way is reached through (all of them).
	Peers  *[]string `json:"peers,omitempty"`
	Relays *[]Relay  `json:"relays,omitempty"`
	// NewSecret gives an SSH way a new password, a scrambled way a new
	// secret, a WebRTC way a new ICE
	// name and password, a TURN way a new secret (its users'
	// credentials change), a scrambled QUIC way a new scrambling password.
	NewSecret bool `json:"new_secret,omitempty"`
}

// edit applies the request's settings to in.
func (req ChangeWayRequest) edit(in *Inbound) {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	list := func(dst *[]string, v *[]string) {
		if v != nil {
			var out []string
			for _, x := range *v {
				if x = strings.TrimSpace(x); x != "" {
					out = append(out, x)
				}
			}
			*dst = out
		}
	}
	set(&in.Address, req.Address)
	set(&in.Name, req.Name)
	set(&in.Host, req.Host)
	set(&in.Path, req.Path)
	set(&in.Mode, req.Mode)
	set(&in.Decoy, req.Decoy)
	set(&in.Fingerprint, req.Fingerprint)
	set(&in.Zone, req.Zone)
	set(&in.Record, req.Record)
	set(&in.Ports, req.Ports)
	set(&in.User, req.SSHUser)
	set(&in.Banner, req.Banner)
	list(&in.ServerNames, req.ServerNames)
	list(&in.Forms, req.Forms)
	list(&in.HTTP3First, req.HTTP3First)
	list(&in.Resolvers, req.Resolvers)
	list(&in.Peers, req.Peers)
	list(&in.Clean, req.Clean)
	if req.Spares != nil {
		in.Spares = nil
		for _, sp := range *req.Spares {
			if n, err := normalTarget(sp); err == nil {
				sp = n
			}
			if !slices.Contains(in.Spares, sp) {
				in.Spares = append(in.Spares, sp)
			}
		}
	}
	if req.Watch != nil {
		in.Watch = *req.Watch
	}
	if req.Hosts != nil {
		in.Hosts = nil
		for _, h := range *req.Hosts {
			h.Address, h.Name, h.Note = strings.TrimSpace(h.Address), strings.TrimSpace(h.Name), strings.TrimSpace(h.Note)
			in.Hosts = append(in.Hosts, h)
		}
	}
	if req.Relays != nil {
		in.Relays = append([]Relay(nil), (*req.Relays)...)
	}
	if req.Target != nil {
		in.Target = strings.TrimSpace(*req.Target)
		if _, _, err := net.SplitHostPort(in.Target); err != nil && in.Target != "" {
			in.Target = net.JoinHostPort(in.Target, "443")
		}
	}
	if req.Stealth != nil {
		in.Stealth = *req.Stealth
	}
	if req.BlockAfter != nil {
		in.BlockAfter = *req.BlockAfter
	}
	if req.BlockFor != nil {
		in.BlockFor = *req.BlockFor
	}
	if req.DeviceConnections != nil {
		in.DeviceConnections = *req.DeviceConnections
	}
	if req.Direct != nil {
		direct := *req.Direct
		in.Direct = &direct
	}
	if req.HTTP3 != nil {
		in.HTTP3 = *req.HTTP3
	}
	if req.Obfs != nil {
		switch {
		case !*req.Obfs:
			in.Obfs = ""
		case in.Obfs == "":
			in.Obfs = randomHex(16)
		}
	}
	if req.NewSecret {
		switch {
		case in.Type == InboundSSH, in.Type == InboundScrambled:
			in.Secret = randomHex(16)
		case in.Type == InboundWebRTC:
			c := rtc.NewCredentials()
			in.User, in.Secret = c.Ufrag, c.Pwd
		case in.Type == InboundTURN:
			in.Secret = randomHex(16)
		case in.Obfs != "":
			in.Obfs = randomHex(16)
		}
	}
	if in.Type == InboundCDN || in.Type == InboundXHTTP {
		if in.Path != "" && !strings.HasPrefix(in.Path, "/") {
			in.Path = "/" + in.Path
		}
	}
}

// ChangeWay changes way n (from 1), writes the file and starts the way
// as it is now; a change it cannot start with is undone.
func (s *Server) ChangeWay(n int, req ChangeWayRequest) (WayView, error) {
	var before, after Inbound
	f, err := s.change(func(f *File) error {
		i, err := s.wayAt(f, n)
		if err != nil {
			return err
		}
		in := &f.Inbounds[i]
		before = *in
		req.edit(in)
		if err := in.validate(); err != nil {
			return badRequest("%v", err)
		}
		if req.Port != 0 {
			if err := MovePort(f, in, req.Port); err != nil {
				return err
			}
		}
		if req.Disabled != nil {
			in.Disabled = *req.Disabled
		}
		after = *in
		return nil
	})
	if err != nil {
		return WayView{}, err
	}
	if err := s.failedToStart(after); err != nil {
		s.change(func(f *File) error {
			if i := n - 1; i < len(f.Inbounds) && wayKey(f.Inbounds[i]) == wayKey(after) {
				f.Inbounds[i] = before
			}
			return nil
		})
		return WayView{}, err
	}
	s.log.Info("way in changed", "way", after.Type, "listen", after.listen(), "off", after.Disabled)
	return s.wayView(f, n-1), nil
}

// OrderWays puts the ways in another order, writes the file and gives
// the ways as they are numbered now. order names every way once, by its
// number now (from 1): the first named is the first way. The links list
// the ways in this order, and the apps try them first to last. Nothing
// stops or starts: a way runs as long as it is the same way.
func (s *Server) OrderWays(order []int) ([]WayView, error) {
	_, err := s.change(func(f *File) error {
		if len(order) != len(f.Inbounds) {
			return badRequest("the order names %d ways; there are %d", len(order), len(f.Inbounds))
		}
		seen := make([]bool, len(f.Inbounds))
		next := make([]Inbound, 0, len(order))
		for _, n := range order {
			if n < 1 || n > len(f.Inbounds) || seen[n-1] {
				return badRequest("the order names every way once, by its number from 1 to %d", len(f.Inbounds))
			}
			seen[n-1] = true
			next = append(next, f.Inbounds[n-1])
		}
		f.Inbounds = next
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log.Info("the ways were put in another order")
	return s.Ways(), nil
}

// DeleteWay takes way n (from 1) away, writes the file and stops it.
func (s *Server) DeleteWay(n int) error {
	var gone Inbound
	_, err := s.change(func(f *File) error {
		i, err := s.wayAt(f, n)
		if err != nil {
			return err
		}
		gone = f.Inbounds[i]
		f.Inbounds = slices.Delete(f.Inbounds, i, i+1)
		return nil
	})
	if err == nil {
		s.log.Info("way in removed", "way", gone.Type, "listen", gone.listen())
	}
	return err
}

// wayNumber is the {n} of a request.
func wayNumber(r *http.Request) (int, error) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil {
		return 0, &apiError{http.StatusNotFound, fmt.Sprintf("there is no way %q", r.PathValue("n")), ErrNoWay}
	}
	return n, nil
}

// SetAddress sets where clients reach the machine, and writes the file:
// a name (that may point to IPv4 and IPv6 addresses both, and to another
// address later) or an address. With ways, the ways there are are reached
// there too, each on its port; else they keep the addresses they have.
// The ways through a CDN, and DNS ways, are reached as they were.
func (s *Server) SetAddress(address string, ways bool) error {
	address = strings.Trim(strings.TrimSpace(address), "[]")
	_, err := s.change(func(f *File) error {
		f.Address = address
		if ways && address != "" {
			for i := range f.Inbounds {
				readdress(&f.Inbounds[i], address)
			}
		}
		return nil
	})
	return err
}

// readdress has clients reach a way at host, on the port they reach it on
// now.
func readdress(in *Inbound, host string) {
	if in.Type == InboundDNS || in.viaCDN() {
		return
	}
	port := ""
	if in.Address != "" {
		if _, p, err := net.SplitHostPort(in.Address); err == nil {
			port = p
		}
	}
	if port == "" {
		if _, p, err := net.SplitHostPort(in.listen()); err == nil && p != "0" {
			port = p
		}
	}
	in.Address = net.JoinHostPort(host, port)
}

// ownAddress is the address this machine reaches the world from, as the
// routing table says; nothing is sent.
func ownAddress() string {
	c, err := net.Dial("udp4", "1.1.1.1:53")
	if err != nil {
		return ""
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}
