// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/session"
)

// defaultResolvers are those a DNS inbound's links name when it names none.
var defaultResolvers = []string{"8.8.8.8", "1.1.1.1"}

// LinkOptions describe the profile of a server with a DNS way in alone,
// as the older way of running one gives out.
type LinkOptions struct {
	Name      string
	Zone      string
	PublicKey []byte
	// UserKey is the user's private key; without it the link is for a
	// server that lets clients without keys in.
	UserKey []byte
	// Exit is ExitRelay (the default) or ExitSOCKS5.
	Exit string
	// Resolvers are given in any form carrier.ParseResolver reads.
	Resolvers []string
	// Stealth makes the client's query names shorter and less regular,
	// at the cost of most of its upstream capacity.
	Stealth bool
	// Record is the type of record answers come in: "txt" (the default),
	// "aaaa" or "a".
	Record string
}

// ClientProfile returns the profile a client needs to reach a server with
// a DNS way in alone.
func ClientProfile(o LinkOptions) (config.Profile, error) {
	zone, err := dnswire.ParseZone(o.Zone)
	if err != nil {
		return config.Profile{}, err
	}
	if len(o.Resolvers) == 0 {
		return config.Profile{}, errors.New("server: at least one resolver is needed")
	}
	c, err := dnsChain(o.Exit, Inbound{Zone: o.Zone, Resolvers: o.Resolvers, Stealth: o.Stealth, Record: o.Record}, "", o.PublicKey, o.UserKey)
	if err != nil {
		return config.Profile{}, err
	}
	name := o.Name
	if name == "" {
		name = zone.String()
	}
	p := config.Profile{Schema: config.SchemaVersion, ID: profileID(zone.String()), Name: name, Chains: []config.Chain{c}}
	return p, p.Validate()
}

// profileID derives a valid profile ID from a name: dots become hyphens
// and the result is cut to the 64 characters an ID may hold.
func profileID(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	id := strings.Trim(b.String(), "-")
	if len(id) > 64 {
		id = strings.TrimRight(id[:64], "-")
	}
	if id == "" {
		id = "novra"
	}
	return id
}

func stage(v map[string]any) (config.Stage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return config.Stage{}, err
	}
	var s config.Stage
	err = json.Unmarshal(raw, &s)
	return s, err
}

func keyOptions(o map[string]any, public, user []byte) error {
	if len(public) != noise.KeySize {
		return noise.ErrBadKey
	}
	o["server_key"] = noise.FormatKey(public)
	if user != nil {
		if _, err := noise.PublicKey(user); err != nil {
			return err
		}
		o["user_key"] = noise.FormatKey(user)
	}
	return nil
}

// dnsChain is the chain of a DNS way in; itself is where the server is asked itself
// (File.itselfKey), "" for nowhere.
func dnsChain(exit string, in Inbound, itself string, public, user []byte) (config.Chain, error) {
	zone, err := dnswire.ParseZone(in.Zone)
	if err != nil {
		return config.Chain{}, err
	}
	list := in.Resolvers
	if len(list) == 0 {
		list = defaultResolvers
	}
	resolvers := make([]string, len(list))
	for i, r := range list {
		e, err := carrier.ParseResolver(r)
		if err != nil {
			return config.Chain{}, err
		}
		resolvers[i] = e.String()
	}
	if exit == "" {
		exit = ExitRelay
	}
	exitStage, err := stage(map[string]any{"type": exit})
	if err != nil {
		return config.Chain{}, err
	}
	so := map[string]any{"type": session.NoiseKCPName}
	if err := keyOptions(so, public, user); err != nil {
		return config.Chain{}, err
	}
	sessionStage, err := stage(so)
	if err != nil {
		return config.Chain{}, err
	}
	wire := map[string]any{"type": "dns", "zone": zone.String()}
	if in.Stealth {
		wire["stealth"] = true
	}
	record, err := dnswire.RecordByName(in.Record)
	if err != nil {
		return config.Chain{}, err
	}
	if record != dnswire.RecordTXT {
		wire["record"] = record.String()
	}
	wireStage, err := stage(wire)
	if err != nil {
		return config.Chain{}, err
	}
	co := map[string]any{"type": carrier.DNSName, "resolvers": resolvers}
	if itself != "" {
		co["records"] = map[string]string{itself: "txt"}
	}
	carrierStage, err := stage(co)
	if err != nil {
		return config.Chain{}, err
	}
	return config.Chain{Exit: exitStage, Session: &sessionStage, Wire: &wireStage, Carrier: carrierStage}, nil
}

// tlsChain is the chain of a TLS way in.
func tlsChain(exit string, in Inbound, pin, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	if exit == "" {
		exit = ExitRelay
	}
	exitStage, err := stage(map[string]any{"type": exit})
	if err != nil {
		return config.Chain{}, err
	}
	so := map[string]any{"type": session.TLSName, "server": addr.String()}
	if in.Name != "" {
		so["name"] = in.Name
	}
	if pin != nil {
		so["pins"] = []string{hex.EncodeToString(pin)}
	}
	if in.Fingerprint != "" {
		so["fingerprint"] = in.Fingerprint
	}
	if err := keyOptions(so, public, user); err != nil {
		return config.Chain{}, err
	}
	sessionStage, err := stage(so)
	if err != nil {
		return config.Chain{}, err
	}
	carrierStage, err := stage(map[string]any{"type": carrier.DirectName})
	if err != nil {
		return config.Chain{}, err
	}
	return config.Chain{Exit: exitStage, Session: &sessionStage, Carrier: carrierStage}, nil
}

// directChain is a chain of a session on the network itself, with the
// session's options and the keys.
func directChain(exit string, so map[string]any, public, user []byte) (config.Chain, error) {
	if exit == "" {
		exit = ExitRelay
	}
	exitStage, err := stage(map[string]any{"type": exit})
	if err != nil {
		return config.Chain{}, err
	}
	if err := keyOptions(so, public, user); err != nil {
		return config.Chain{}, err
	}
	sessionStage, err := stage(so)
	if err != nil {
		return config.Chain{}, err
	}
	carrierStage, err := stage(map[string]any{"type": carrier.DirectName})
	if err != nil {
		return config.Chain{}, err
	}
	return config.Chain{Exit: exitStage, Session: &sessionStage, Carrier: carrierStage}, nil
}

// realityChain is the chain of a reality way in.
func realityChain(exit string, in Inbound, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	so := map[string]any{"type": session.RealityName, "server": addr.String(), "name": in.realityNames()[0]}
	if in.Fingerprint != "" {
		so["fingerprint"] = in.Fingerprint
	}
	return directChain(exit, so, public, user)
}

// cdnChain is the chain of a way in through a CDN.
func cdnChain(exit string, in Inbound, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	so := map[string]any{"type": session.CDNName, "server": addr.String(), "host": in.Host, "path": in.Path}
	if len(in.Clean) > 0 {
		so["servers"] = in.Clean
	}
	if in.Fingerprint != "" {
		so["fingerprint"] = in.Fingerprint
	}
	return directChain(exit, so, public, user)
}

// xhttpChain is the chain of an XHTTP way in: to the server itself, its
// certificate pinned unless it is from an authority, or over plain HTTP
// (the server known by its key alone), or through a CDN.
func xhttpChain(exit string, in Inbound, pin, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	so := map[string]any{"type": session.XHTTPName, "server": addr.String(), "path": in.Path}
	if in.viaCDN() && len(in.Clean) > 0 {
		so["servers"] = in.Clean
	}
	if in.Plain {
		so["plain"] = true
		if in.Mode != "" {
			so["mode"] = in.Mode
		}
		return directChain(exit, so, public, user)
	}
	if in.Host != "" {
		so["host"] = in.Host
	} else {
		if in.Name != "" {
			so["name"] = in.Name
		}
		if pin != nil {
			so["pins"] = []string{hex.EncodeToString(pin)}
		}
	}
	if in.Mode != "" {
		so["mode"] = in.Mode
	}
	if in.Fingerprint != "" {
		so["fingerprint"] = in.Fingerprint
	}
	return directChain(exit, so, public, user)
}

// sshChain is the chain of an SSH way in, its host key pinned.
func sshChain(exit string, in Inbound, pin, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	if pin == nil {
		return config.Chain{}, errors.New("the SSH host key is not known")
	}
	so := map[string]any{"type": session.SSHName, "server": addr.String(), "user": in.User, "password": in.Secret, "host_key": hex.EncodeToString(pin)}
	return directChain(exit, so, public, user)
}

// scrambledChain is the chain of a scrambled way in.
func scrambledChain(exit string, in Inbound, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	return directChain(exit, map[string]any{"type": session.ScrambledName, "server": addr.String(), "secret": in.Secret}, public, user)
}

// scrambledLater puts the chains over scrambled TCP behind the others that
// are not over DNS: an experiment, it is not what is tried first where
// nothing is known.
func scrambledLater(chains []config.Chain) []config.Chain {
	var out, scrambled []config.Chain
	at := 0 // after the last that is not over DNS
	for _, c := range chains {
		if c.Session != nil && c.Session.Type == session.ScrambledName {
			scrambled = append(scrambled, c)
			continue
		}
		if out = append(out, c); !c.OverDNS() {
			at = len(out)
		}
	}
	return slices.Insert(out, at, scrambled...)
}

// webrtcChain is the chain of a WebRTC way in, its DTLS certificate's
// fingerprint named.
func webrtcChain(exit string, in Inbound, pin, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	if pin == nil {
		return config.Chain{}, errors.New("the WebRTC certificate is not known")
	}
	so := map[string]any{"type": session.WebRTCName, "server": addr.String(), "ufrag": in.User, "pwd": in.Secret, "dtls": hex.EncodeToString(pin)}
	return directChain(exit, so, public, user)
}

// quicChain is the chain of a QUIC way in.
func quicChain(exit string, in Inbound, pin, public, user []byte) (config.Chain, error) {
	addr, err := in.address()
	if err != nil {
		return config.Chain{}, err
	}
	so := map[string]any{"type": session.QUICName, "server": addr.String()}
	if in.Name != "" {
		so["name"] = in.Name
	}
	if pin != nil {
		so["pins"] = []string{hex.EncodeToString(pin)}
	}
	if in.Ports != "" {
		so["ports"] = in.Ports
	}
	if in.Obfs != "" {
		so["obfs"] = in.Obfs
	}
	return directChain(exit, so, public, user)
}

// tinyPieces is the form "sni": pieces of one to four bytes, over the
// server's name alone.
var tinyPieces = map[string]any{"size": []int{1, 4}, "delay_ms": []int{5, 15}, "name_only": true}

// withForm is chain c whose session sends its ClientHello, or what goes
// first, in form; ech is the "ech" option of the forms whose name goes
// encrypted.
func withForm(c config.Chain, form string, ech map[string]string) (config.Chain, error) {
	var so map[string]any
	if err := json.Unmarshal(c.Session.Options, &so); err != nil {
		return config.Chain{}, err
	}
	if c.Session.Type == session.QUICName || c.Session.Type == session.ScrambledName {
		// What goes first: before QUIC, nothing for whole; of a scrambled
		// way, the first packet, random as the rest for whole.
		delete(so, "first")
		if form == config.FormSTUN || form == config.FormDNS || form == config.FormUneven {
			so["first"] = form
		}
		st, err := stage(so)
		if err != nil {
			return config.Chain{}, err
		}
		c.Session = &st
		return c, nil
	}
	switch form {
	case config.FormWhole:
		so["fragment"] = false
	case config.FormPieces:
		so["fragment"] = true
	case config.FormSNI:
		so["fragment"] = tinyPieces
	case config.FormH3, config.FormH3STUN:
		// QUIC's ClientHello goes whole, in QUIC's own packets.
		so["http3"] = true
		if form == config.FormH3STUN {
			so["first"] = config.FormSTUN
		}
		delete(so, "fragment")
	case config.FormDecoy, config.FormOOB, config.FormSplit, config.FormDisorder, config.FormRecords:
		so["hello"] = hellos.Option{As: form}
		delete(so, "fragment")
		if so["host"] == nil && c.Session.Type != session.RealityName {
			// Straight to the server. A client that does not know when it is to try
			// such a way leaves it alone: core v0.86 would in its place, always.
			so["waits"] = true
		}
	case config.FormECH:
		so["ech"], so["fragment"] = ech, false
	case config.FormH3ECH:
		so["ech"], so["http3"] = ech, true
		delete(so, "fragment")
	}
	if so["ech"] != nil && so["fingerprint"] == string(carrier.FingerprintSafari) {
		// Safari's hello has no place for it: the usual browser's.
		delete(so, "fingerprint")
	}
	st, err := stage(so)
	if err != nil {
		return config.Chain{}, err
	}
	c.Session = &st
	return c, nil
}

// withGiven puts what the server gives for how its ways begin (File.CDN) in the
// first of chains whose form has a place for it: it holds for them all. One through a
// CDN goes before one straight to the server, in which cores before v0.86 do not look
// for it; of those one in a form that core v0.85 knows before the others; and of
// those one over a WebSocket before XHTTP's, in which core v0.83 does not look.
func withGiven(chains []config.Chain, given hellos.Given) error {
	if given.Empty() {
		return nil
	}
	at, best := -1, 0
	for i, c := range chains {
		if c.Session == nil || !hellos.Hides(c.Session.Form()) {
			continue
		}
		place := 1
		if toCDN(c.Session) {
			place += 4
		}
		if !hellos.InTwo(c.Session.Form()) {
			place += 2
		}
		if c.Session.Type == session.CDNName {
			place++
		}
		if place > best {
			at, best = i, place
		}
	}
	if at < 0 {
		return nil
	}
	s := chains[at].Session
	var so map[string]any
	if err := json.Unmarshal(s.Options, &so); err != nil {
		return err
	}
	so["hello"] = hellos.Option{As: s.Form(), Given: given.Clients()}
	st, err := stage(so)
	if err != nil {
		return err
	}
	chains[at].Session = &st
	return nil
}

// toCDN reports whether a session of stage s goes through a CDN.
func toCDN(s *config.Stage) bool {
	var o struct {
		Host string `json:"host"`
	}
	return s.Type == session.CDNName || s.Type == session.XHTTPName && json.Unmarshal(s.Options, &o) == nil && o.Host != ""
}

// withRelays is chain c whose WebRTC session goes through relays alone.
func withRelays(c config.Chain, relays []session.Relay) (config.Chain, error) {
	var so map[string]any
	if err := json.Unmarshal(c.Session.Options, &so); err != nil {
		return config.Chain{}, err
	}
	so["relays"] = relays
	st, err := stage(so)
	if err != nil {
		return config.Chain{}, err
	}
	c.Session = &st
	return c, nil
}

// serverName is what a server is called in its links: its address,
// where the file gives one, so that it stays the same as ways come and
// go; else its TLS name or address, or its zone.
func serverName(f *File) string {
	if f.Address != "" {
		return strings.Trim(f.Address, "[]")
	}
	for _, in := range f.Inbounds {
		if in.Disabled {
			continue
		}
		if in.Type == InboundTLS {
			if in.Name != "" {
				return in.Name
			}
			if a, err := in.address(); err == nil {
				return a.Host()
			}
		}
	}
	for _, in := range f.Inbounds {
		if in.Disabled {
			continue
		}
		switch in.Type {
		case InboundQUIC:
			if in.Name != "" {
				return in.Name
			}
			if a, err := in.address(); err == nil {
				return a.Host()
			}
		case InboundCDN:
			return in.Host
		case InboundReality:
			if a, err := in.address(); err == nil {
				return a.Host()
			}
		}
	}
	for _, in := range f.Inbounds {
		if !in.Disabled && in.Type == InboundDNS {
			return strings.TrimSuffix(strings.ToLower(in.Zone), ".")
		}
	}
	return "novra"
}

// UserProfile returns the profile of a user: one chain for each way in,
// in the file's order, each with the server's key and the user's. pins are
// the TLS inbounds' pins, by their index in f.Inbounds; ech, by name, the
// ECH configurations of the names CDNs serve the server under, those that
// have one; a user nil gives the profile of keyless clients.
func UserProfile(f *File, public []byte, pins map[int][]byte, ech map[string][]byte, u *User) (config.Profile, error) {
	var userKey []byte
	if u != nil {
		k, err := noise.ParseKey(u.Key)
		if err != nil {
			return config.Profile{}, fmt.Errorf("user %q: %w", u.Name, err)
		}
		userKey = k
	}
	exit := ExitRelay
	if f.Exit.Mode == ModePipe {
		exit = ExitSOCKS5
	}
	var chains []config.Chain
	for i, way := range f.Inbounds {
		// A TURN way is not a way to the server: the WebRTC ways that
		// name it go through it.
		if way.Disabled || way.Type == InboundTURN {
			continue
		}
		// The way itself, then each of its hosts.
		reaches := []Inbound{way}
		for _, h := range way.Hosts {
			if !h.Off {
				reaches = append(reaches, way.asHost(h))
			}
		}
		for _, in := range reaches {
			cs, err := wayChains(f, i, in, exit, pins[i], public, userKey, ech, u)
			if err != nil {
				return config.Profile{}, fmt.Errorf("inbounds[%d]: %w", i, err)
			}
			chains = append(chains, cs...)
		}
	}
	chains = scrambledLater(chains)
	if err := withGiven(chains, f.CDN); err != nil {
		return config.Profile{}, err
	}
	host := serverName(f)
	name := host
	if u != nil {
		name = host + " (" + u.Name + ")"
	}
	p := config.Profile{Schema: config.SchemaVersion, ID: profileID(host), Name: name, Chains: chains}
	return p, p.Validate()
}

// wayChains are the chains of way in i, as in reaches it: one for each of
// its forms, and through each of its relays. One over HTTP/3 that begins as a
// call does goes before one that does not.
func wayChains(f *File, i int, in Inbound, exit string, pin, public, userKey []byte, ech map[string][]byte, u *User) ([]config.Chain, error) {
	var c config.Chain
	var err error
	var echFor map[string]string
	if config := ech[strings.ToLower(in.Host)]; config != nil && in.viaCDN() {
		echFor = echOption(in.Host, config)
	}
	forms := in.forms(echFor != nil)
	if len(forms) == 0 && len(in.Forms) > 0 {
		// Encrypted alone was asked for, and the CDN does not take the
		// name so: it does not go in the clear instead.
		return nil, nil
	}
	switch in.Type {
	case InboundTLS:
		c, err = tlsChain(exit, in, pin, public, userKey)
	case InboundReality:
		c, err = realityChain(exit, in, public, userKey)
	case InboundCDN:
		c, err = cdnChain(exit, in, public, userKey)
	case InboundXHTTP:
		c, err = xhttpChain(exit, in, pin, public, userKey)
	case InboundSSH:
		c, err = sshChain(exit, in, pin, public, userKey)
	case InboundScrambled:
		c, err = scrambledChain(exit, in, public, userKey)
	case InboundWebRTC:
		c, err = webrtcChain(exit, in, pin, public, userKey)
	case InboundQUIC:
		c, err = quicChain(exit, in, pin, public, userKey)
	case InboundDNS:
		c, err = dnsChain(exit, in, f.itselfKey(in), public, userKey)
	}
	if err != nil {
		return nil, err
	}
	var chains []config.Chain
	if len(forms) == 0 {
		chains = append(chains, c)
		if in.Type == InboundWebRTC {
			// And a way through each relay.
			for _, rs := range relaysOf(f, f.Inbounds[i], u, nil) {
				rc, err := withRelays(c, rs)
				if err != nil {
					return nil, err
				}
				chains = append(chains, rc)
			}
		}
		return chains, nil
	}
	for _, form := range forms {
		fc, err := withForm(c, form, echFor)
		if err != nil {
			return nil, err
		}
		chains = append(chains, fc)
	}
	if in.Type == InboundXHTTP && in.HTTP3 {
		over3 := []string{config.FormH3STUN, config.FormH3}
		if slices.Contains(forms, config.FormECH) {
			over3 = slices.Insert(over3, 0, config.FormH3ECH)
			if len(in.Forms) == 1 {
				over3 = over3[:1] // encrypted, or not at all
			}
		}
		for _, form := range over3 {
			fc, err := withForm(c, form, echFor)
			if err != nil {
				return nil, err
			}
			chains = append(chains, fc)
		}
	}
	return chains, nil
}

// pins are the pins of the certificates of the server's ways in, of the
// host key of its SSH ways and of its WebRTC certificate, by the ways'
// places in f.
func (s *Server) pins(f *File) map[int][]byte {
	p := map[int][]byte{}
	for i, in := range f.Inbounds {
		switch {
		case in.Disabled:
		case in.Type == InboundSSH:
			if key, err := s.sshHostKey(); err == nil {
				p[i], _ = hex.DecodeString(session.SSHHostKeyPin(key.PublicKey()))
			}
		case in.Type == InboundWebRTC:
			if c, err := s.webrtcCertificate(); err == nil {
				p[i], _ = hex.DecodeString(rtc.Fingerprint(c.Certificate[0]))
			}
		case in.hasCertificate():
			// A certificate an authority signed for the way is checked
			// as a browser checks it, not pinned.
			if c, err := s.certFor(in); err == nil && c.pin != nil &&
				(c.self || c.chain == nil || !trustedFor(c.chain(), in.certCheckedFor(), time.Now())) {
				p[i] = c.pin
			}
		}
	}
	return p
}

// UserLink returns the novra:// link of a user.
func (s *Server) UserLink(name string) (string, error) {
	p, err := s.userProfile(name)
	if err != nil {
		return "", err
	}
	return config.EncodeLink(p)
}

// userProfile is the profile a user's link holds.
func (s *Server) userProfile(name string) (config.Profile, error) {
	f := s.File()
	u, ok := f.User(name)
	if !ok {
		return config.Profile{}, fmt.Errorf("%w: there is no user %q", ErrConfig, name)
	}
	if !f.hasWays() {
		return config.Profile{}, errNoWays
	}
	return UserProfile(s.located(f), s.public, s.pins(f), s.ech.configs(), &u)
}

// errNoWays is why a server with no way in on gives no links.
var errNoWays = &apiError{http.StatusConflict, "the server has no way in that is on: add one, and the users' links are made", ErrNoWay}

// hasWays reports whether f has a way in that is on.
func (f *File) hasWays() bool {
	return slices.ContainsFunc(f.Inbounds, func(in Inbound) bool { return !in.Disabled })
}

// KeylessLink returns the link of clients without keys, for a server that
// lets them in.
func (s *Server) KeylessLink() (string, error) {
	f := s.File()
	if !f.hasWays() {
		return "", errNoWays
	}
	p, err := UserProfile(s.located(f), s.public, s.pins(f), s.ech.configs(), nil)
	if err != nil {
		return "", err
	}
	return config.EncodeLink(p)
}

// PageLink makes one link of those a page gives, which says too that they
// are fetched again from page, and what the page calls them: opened, it
// gives their profiles at once, and the client keeps them fresh from there.
func PageLink(page, name string, links []string) (string, error) {
	if len(links) == 0 {
		return "", errors.New("server: no links for the page's")
	}
	return config.EncodePageLink(page, name, links)
}

// JoinLinks makes one link of several: the ways of each, in the order the
// links are given, under one name, its ID made from it. For a user who
// has the same key on several servers (a panel's customer): one link
// reaches every server, and the client chooses among all their ways.
func JoinLinks(name string, links ...string) (string, error) {
	if len(links) == 0 {
		return "", errors.New("server: no links to join")
	}
	var all config.Profile
	for i, l := range links {
		p, err := config.DecodeLink(l)
		if err != nil {
			return "", fmt.Errorf("server: link %d: %w", i+1, err)
		}
		if i == 0 {
			all = p
			all.Chains = nil
		}
		all.Chains = append(all.Chains, p.Chains...)
	}
	all.Name = name
	all.ID = profileID(name)
	if err := all.Validate(); err != nil {
		return "", err
	}
	return config.EncodeLink(all)
}
