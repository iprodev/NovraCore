// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config defines the profile schema shared by every frontend, the
// engine and share links. See docs/ARCHITECTURE.md, section 12.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
)

// SchemaVersion is the profile schema this build reads and writes.
const SchemaVersion = 1

// ErrInvalid is wrapped by every validation error.
var ErrInvalid = errors.New("config: invalid profile")

// idPattern restricts profile IDs to short, URL- and file-safe slugs.
var idPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

// Profile is one named way of reaching the internet. Chains are tried in
// order of preference, a little apart: the engine keeps the first that
// connects.
type Profile struct {
	Schema int     `json:"schema"`
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Chains []Chain `json:"chains"`
}

// Chain names the stages of one outbound chain, from the top down.
// Session and Wire are optional; Wire requires Session. Via lists further
// exits that Exit runs through, from the top down: a WireGuard exit via
// the relay exit sends its packets through the relay.
type Chain struct {
	Exit    Stage   `json:"exit"`
	Via     []Stage `json:"via,omitempty"`
	Session *Stage  `json:"session,omitempty"`
	Wire    *Stage  `json:"wire,omitempty"`
	Carrier Stage   `json:"carrier"`
	// Off is a way the user turned off: it is kept, and not tried.
	Off bool `json:"off,omitempty"`
	// Old is a way its server no longer gives, kept until one that it
	// gives now connects, and tried after those (Profile.Renewed).
	Old bool `json:"old,omitempty"`
}

// Peer names whom the chain's session reaches: its server's key and the
// user's, from the session stage's options. Chains with the same peer can
// carry one session together. Empty for a chain without both.
func (c Chain) Peer() string {
	if c.Session == nil {
		return ""
	}
	var keys struct {
		Server string `json:"server_key"`
		User   string `json:"user_key"`
	}
	if json.Unmarshal(c.Session.Options, &keys) != nil || keys.Server == "" || keys.User == "" {
		return ""
	}
	return keys.Server + "/" + keys.User
}

// Server is where the chain reaches its server, as a person knows it: the
// host (without its port) its session stage connects to, the name of the
// CDN it goes through, or the zone of a way over DNS; "" for a chain that
// names none (a WARP exit).
func (c Chain) Server() string {
	var o struct {
		Server string `json:"server"`
		Host   string `json:"host"`
		Zone   string `json:"zone"`
	}
	if c.Session != nil && json.Unmarshal(c.Session.Options, &o) == nil {
		if c.Session.Type == "cdn" && o.Host != "" {
			return o.Host
		}
		if o.Server != "" {
			return hostOf(o.Server)
		}
	}
	for _, s := range []*Stage{c.Wire, &c.Carrier} {
		if s == nil {
			continue
		}
		o = struct {
			Server string `json:"server"`
			Host   string `json:"host"`
			Zone   string `json:"zone"`
		}{}
		if json.Unmarshal(s.Options, &o) == nil && o.Zone != "" {
			return strings.TrimSuffix(o.Zone, ".")
		}
	}
	return ""
}

// hostOf is an address without its port.
func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return strings.Trim(addr, "[]")
}

// Servers are the servers the profile's chains reach (Chain.Server), each
// once, in order.
func (p Profile) Servers() []string {
	var out []string
	for _, c := range p.Chains {
		if s := c.Server(); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// OverDNS reports whether the chain is carried over DNS: the DNS
// carrier, or noise-kcp, the session a Novra server speaks over DNS. Such
// a way answers soon, its queries being small, and carries little; it is
// taken only while no other way works.
func (c Chain) OverDNS() bool {
	return c.Carrier.Type == carrier.DNSName || c.Session != nil && c.Session.Type == noiseKCP
}

// noiseKCP is the session stage of a way over DNS.
const noiseKCP = "noise-kcp"

// DNSLast returns order, chain indexes of chains, with the chains over DNS
// moved to its end, the order among the others and among those kept.
func DNSLast(chains []Chain, order []int) []int {
	out := make([]int, 0, len(order))
	var dns []int
	for _, i := range order {
		if i >= 0 && i < len(chains) && chains[i].OverDNS() {
			dns = append(dns, i)
		} else {
			out = append(out, i)
		}
	}
	return append(out, dns...)
}

// Stage is one stage's configuration: its registered type name plus the
// options that type understands. The options are kept as raw JSON and are
// decoded by the stage implementation, so this package never needs to know
// every protocol.
type Stage struct {
	Type    string
	Options json.RawMessage
}

// The forms a TLS ClientHello is sent in, as a stage's "fragment" option
// says: whole, cut into pieces, or cut into tiny pieces over the server's
// name alone.
const (
	FormWhole  = "whole"
	FormPieces = "pieces"
	FormSNI    = "sni"
	// FormSTUN and FormDNS are the forms of a way over QUIC whose first
	// packet to each port looks like a STUN binding request or a DNS
	// query (the session's option "first").
	FormSTUN = "stun"
	FormDNS  = "dns"
	// FormUneven is the second form of a way over scrambled TCP, whose
	// first packet has few of its bits set, or many, where what is random
	// has half (the session's option "first").
	FormUneven = "uneven"
	// FormOwn is the form of a way over QUIC whose first packets are those written for
	// the network the device is on (package firsts), which a link says nothing of: where
	// none were, it is no way.
	FormOwn = "own"
)

// FormPlain is the form of a session that speaks plain HTTP, without TLS
// ("plain": true): there is no ClientHello, what it carries being sealed
// by the session's own encryption.
const FormPlain = "plain"

// FormH3 is the form of a session over HTTP/3 ("http3": true): QUIC over
// UDP, whose ClientHello goes in QUIC's own packets. FormH3STUN is the same,
// begun as a call is, with STUN ("first"), FormH3DNS with a DNS query, and FormH3Own with
// what was written for the network, as FormOwn.
const (
	FormH3     = "h3"
	FormH3STUN = "h3-stun"
	FormH3DNS  = "h3-dns"
	FormH3Own  = "h3-own"
)

// FormECH is the form of a session through a CDN whose name goes encrypted
// ("ech", Encrypted ClientHello): on the way only the CDN's own name is
// seen. FormH3ECH is the same over HTTP/3.
const (
	FormECH   = "ech"
	FormH3ECH = "h3-ech"
)

// FormDecoy and FormOOB are the forms of a session over TLS, but for REALITY, whose
// ClientHello goes whole behind another that shows another name, or with an
// urgent byte in its name ("hello", hellos.Option); FormSplit, FormDisorder and
// FormRecords those of any over TLS whose ClientHello goes in two pieces: cut in
// the stream of TCP after its first bytes, cut in the name and the second piece
// ahead of the first, or in two records of TLS.
const (
	FormDecoy    = hellos.Decoy
	FormOOB      = hellos.Urgent
	FormSplit    = hellos.Split
	FormDisorder = hellos.Disorder
	FormRecords  = hellos.Records
)

// FormRelay is the form of a WebRTC session through TURN relays alone
// ("relays").
const FormRelay = "relay"

// FormDirect is, in what a server is told of a way over DNS, that it was asked itself, on
// port 53, without a resolver between.
const FormDirect = "direct"

// Form is the form the stage sends its TLS ClientHello in, where its
// options say: FormWhole for "fragment": false, FormSNI for pieces over
// the name alone, FormPieces for other pieces; FormPlain where it has no
// TLS at all, FormH3 where it goes over HTTP/3, FormH3STUN, FormH3DNS and FormH3Own where
// STUN, a DNS query or what was written for the network goes ahead of that, FormECH and FormH3ECH where its name goes encrypted, FormDecoy,
// FormOOB, FormSplit, FormDisorder and FormRecords where a filter is not to read
// its name ("hello"), FormRelay where it goes through relays; "" where they say
// nothing.
func (s Stage) Form() string {
	var o struct {
		Fragment json.RawMessage   `json:"fragment"`
		Plain    bool              `json:"plain"`
		HTTP3    bool              `json:"http3"`
		ECH      map[string]string `json:"ech"`
		Relays   []json.RawMessage `json:"relays"`
		First    string            `json:"first"`
		Hello    struct {
			As string `json:"as"`
		} `json:"hello"`
	}
	if json.Unmarshal(s.Options, &o) != nil {
		return ""
	}
	switch {
	case o.HTTP3 && o.First == FormSTUN:
		return FormH3STUN
	case o.HTTP3 && o.First == FormDNS:
		return FormH3DNS
	case o.HTTP3 && o.First == FormOwn:
		return FormH3Own
	}
	if o.First != "" {
		return o.First
	}
	if o.Hello.As != "" {
		return o.Hello.As
	}
	if len(o.Relays) > 0 {
		return FormRelay
	}
	if o.Plain {
		return FormPlain
	}
	switch {
	case o.HTTP3 && len(o.ECH) > 0:
		return FormH3ECH
	case o.HTTP3:
		return FormH3
	case len(o.ECH) > 0 && s.Type != "dns":
		return FormECH
	}
	raw := bytes.TrimSpace(o.Fragment)
	switch string(raw) {
	case "", "null":
		return ""
	case "false":
		return FormWhole
	case "true":
		return FormPieces
	}
	var f struct {
		NameOnly bool `json:"name_only"`
	}
	if json.Unmarshal(raw, &f) == nil && f.NameOnly {
		return FormSNI
	}
	return FormPieces
}

// BeginsWithOwn reports whether the way begins with what was written for the network
// (FormOwn, FormH3Own).
func (c Chain) BeginsWithOwn() bool {
	if c.Session == nil {
		return false
	}
	f := c.Session.Form()
	return f == FormOwn || f == FormH3Own
}

// withoutKeys is the stage without what is given anew while the way stays
// the same: its ECH configurations, the names they are for kept, the
// credentials for its relays, the further addresses of a CDN, what its
// server gives for how it begins, the form kept, and that it waits for its turn,
// which is said to older clients.
func (s Stage) withoutKeys() *Stage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(s.Options, &fields) != nil {
		return &s
	}
	var ech map[string]string
	if json.Unmarshal(fields["ech"], &ech) == nil {
		for name := range ech {
			ech[name] = ""
		}
		fields["ech"], _ = json.Marshal(ech)
	}
	var relays []map[string]json.RawMessage
	if json.Unmarshal(fields["relays"], &relays) == nil {
		for _, r := range relays {
			delete(r, "username")
			delete(r, "credential")
		}
		fields["relays"], _ = json.Marshal(relays)
	}
	var hello struct {
		As string `json:"as"`
	}
	if raw := fields["hello"]; raw != nil && json.Unmarshal(raw, &hello) == nil {
		fields["hello"], _ = json.Marshal(hello)
	}
	delete(fields, "servers")
	delete(fields, "waits")
	s.Options, _ = json.Marshal(fields)
	return &s
}

// withoutRecords is the stage, a DNS carrier, without what it says of resolvers' record
// types, among which a link says where the tunnel's server is asked itself.
func (s Stage) withoutRecords() Stage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(s.Options, &fields) == nil {
		delete(fields, "records")
		s.Options, _ = json.Marshal(fields)
	}
	return s
}

// UnmarshalJSON reads a stage object such as {"type":"dns","zone":"t.x"}.
// The whole object, including "type", is kept as Options. A JSON null
// leaves the zero Stage.
func (s *Stage) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		*s = Stage{}
		return nil
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return err
	}
	s.Type = head.Type
	s.Options = append(json.RawMessage(nil), data...)
	return nil
}

// MarshalJSON writes the stage object back out. If Options is empty, only
// the type is written; otherwise Options is written as-is with its "type"
// field forced to match Type.
func (s Stage) MarshalJSON() ([]byte, error) {
	if len(bytes.TrimSpace(s.Options)) == 0 {
		return json.Marshal(struct {
			Type string `json:"type"`
		}{s.Type})
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(s.Options, &fields); err != nil {
		return nil, fmt.Errorf("config: stage %q options: %w", s.Type, err)
	}
	if fields == nil {
		fields = make(map[string]json.RawMessage, 1)
	}
	typ, err := json.Marshal(s.Type)
	if err != nil {
		return nil, err
	}
	fields["type"] = typ
	return json.Marshal(fields)
}

// Validate checks the parts of a profile that do not depend on which stage
// implementations exist. Whether the named stages exist and fit together is
// checked by the engine against its registry.
func (p *Profile) Validate() error {
	if p.Schema != SchemaVersion {
		return fmt.Errorf("%w: schema %d, this build supports %d", ErrInvalid, p.Schema, SchemaVersion)
	}
	if !idPattern.MatchString(p.ID) {
		return fmt.Errorf("%w: id %q must be 1–64 lowercase letters, digits or inner hyphens", ErrInvalid, p.ID)
	}
	if p.Name == "" {
		return fmt.Errorf("%w: name is empty", ErrInvalid)
	}
	if len(p.Chains) == 0 {
		return fmt.Errorf("%w: no chains", ErrInvalid)
	}
	on := 0
	for i, c := range p.Chains {
		if err := c.validate(); err != nil {
			return fmt.Errorf("%w: chain %d: %v", ErrInvalid, i, err)
		}
		if !c.Off {
			on++
		}
	}
	if on == 0 {
		return fmt.Errorf("%w: every chain is turned off", ErrInvalid)
	}
	return nil
}

func (c *Chain) validate() error {
	if c.Exit.Type == "" {
		return errors.New("exit type is empty")
	}
	for i, v := range c.Via {
		if v.Type == "" {
			return fmt.Errorf("type of via %d is empty", i)
		}
	}
	if c.Carrier.Type == "" {
		return errors.New("carrier type is empty")
	}
	if c.Session != nil && c.Session.Type == "" {
		return errors.New("session type is empty")
	}
	if c.Wire != nil {
		if c.Wire.Type == "" {
			return errors.New("wire type is empty")
		}
		if c.Session == nil {
			return errors.New("a wire needs a session above it")
		}
	}
	return nil
}

// Stages names the chain's stages from the top down, as "warp-wg >
// direct": what a built chain is called in the log and the status. A
// session that says how it sends its TLS ClientHello is named with that
// form, as "tls:whole" (see Stage.Form).
func (c Chain) Stages() string {
	names := []string{c.Exit.Type}
	for _, via := range c.Via {
		names = append(names, via.Type)
	}
	if c.Session != nil {
		name := c.Session.Type
		if form := c.Session.Form(); form != "" {
			name += ":" + form
		}
		names = append(names, name)
	}
	if c.Wire != nil {
		names = append(names, c.Wire.Type)
	}
	return strings.Join(append(names, c.Carrier.Type), " > ")
}

// Digest returns a short name for a chain that depends on nothing but its
// configuration: the same chain has the same digest wherever it stands in
// a profile, and a chain that was changed has another. It is what the
// engine files its memory of a chain under. Whether it is turned off, or
// no longer given, is not part of it, nor what ECH configuration a session's
// name goes encrypted with, nor its credentials for relays, nor the addresses of
// a CDN it is tried at first, nor what its server gives for how it begins: a CDN
// changes its keys every few hours, a link made another day has other
// credentials, a panel gives other addresses and names, and the way is the same. Nor is
// where a way over DNS says that its server is asked itself.
func (c Chain) Digest() string {
	c.Off, c.Old = false, false // the same way, on or off, given still or not
	if c.Session != nil && slices.ContainsFunc([]string{`"ech"`, `"relays"`, `"hello"`, `"servers"`}, func(key string) bool {
		return bytes.Contains(c.Session.Options, []byte(key))
	}) {
		c.Session = c.Session.withoutKeys()
	}
	if c.Wire != nil && bytes.Contains(c.Carrier.Options, []byte(`"records"`)) {
		c.Carrier = c.Carrier.withoutRecords()
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}
