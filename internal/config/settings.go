// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/warp/places"
)

// SettingsVersion is the settings schema this build reads and writes.
const SettingsVersion = 1

// Settings is what the engine runs with besides the profile it connects:
// where it listens for applications, and how it watches the connection.
// They are the same whichever profile is connected.
type Settings struct {
	Schema int `json:"schema"`
	// SOCKS5 is the proxy applications reach the tunnel through.
	SOCKS5 SOCKS5Settings `json:"socks5"`
	// HTTP is an HTTP proxy beside it, off unless asked for.
	HTTP HTTPSettings `json:"http,omitzero"`
	// ConnectOnStart is the ID of the profile the service connects when
	// it starts, and keeps trying to; empty for none.
	ConnectOnStart string `json:"connect_on_start,omitempty"`
	// Health is how a connection is told from a tunnel that is up and
	// carries nothing.
	Health HealthSettings `json:"health"`
	// Reconnect is what happens when a connection is lost.
	Reconnect ReconnectSettings `json:"reconnect"`
	// Routing says which destinations go through the tunnel, which are
	// reached directly and which are refused. Empty, everything goes
	// through the tunnel.
	Routing router.Config `json:"routing"`
	// TUN is the tunnel device, which takes the whole system's traffic.
	TUN TUNSettings `json:"tun"`
	// SystemProxy points the system's proxy settings at the engine's
	// proxies while it is connected (macOS and Windows): the HTTP proxy
	// if there is one, else SOCKS5. Browsers and the other programs that
	// follow the system's settings go through the tunnel, the rest of the
	// system around it; nothing needs a tunnel device. The settings are
	// put back when the connection ends.
	SystemProxy bool `json:"system_proxy,omitempty"`
	// Discovery is the search for resolvers that carry a chain's DNS
	// tunnel when none of its own reaches the tunnel's server.
	Discovery DiscoverySettings `json:"discovery"`
	// DNSTunnel is how every chain over DNS is carried, whatever its
	// profile: resolvers of the user's own, those left out, and the type
	// of record the tunnel's answers come in.
	DNSTunnel DNSTunnelSettings `json:"dns_tunnel,omitzero"`
	// Ways is how many of a Novra server's ways carry a session at once,
	// and how.
	Ways WaysSettings `json:"ways,omitzero"`
	// Experimental is what is being tried out, each off unless set.
	Experimental ExperimentalSettings `json:"experimental,omitzero"`
	// NoReport keeps the engine from telling a Novra server how its ways
	// did each time it connects: which were tried, which connected and
	// how soon, why the others did not, and the mobile network it was
	// on. Nothing else is told, the device's address included.
	NoReport bool `json:"no_report,omitempty"`
	// Subscriptions is how the pages profiles come from are fetched.
	Subscriptions SubscriptionSettings `json:"subscriptions"`
	// Log is how much the engine says of what it does.
	Log LogSettings `json:"log,omitzero"`
	// CDN is how ways through a CDN reach it, and how those over TLS begin.
	CDN CDNSettings `json:"cdn,omitzero"`
	// WARP is where WARP is looked for: the user's own lists, each in the place of
	// the one that comes with Novra. No server gives any of it.
	WARP places.Lists `json:"warp,omitzero"`
}

// CDNSettings are how ways through a CDN reach it, and how they and those straight to
// a server over TLS begin. What the user leaves out, but for Addresses, is what the
// way's server gives, else what comes with Novra (hellos.On).
type CDNSettings struct {
	// Addresses are the user's own addresses of the CDN that work on
	// their network (clean IPs): a way through a CDN tries them first,
	// sending the name it is for as before. An address alone, port 443,
	// or with its port. At most MaxCDNAddresses.
	Addresses []string `json:"addresses,omitempty"`
	// Names are those that are shown in the place of the server's own, by the
	// form decoy, in the order they are tried in.
	Names []string `json:"names,omitempty"`
	// TTL is how many routers what shows them goes through on the way to the CDN,
	// not to arrive; 0, as many as is measured, as it always is to a server itself.
	TTL int `json:"ttl,omitempty"`
	// Split is after how many bytes the form split cuts, and Record how many
	// bytes the first of the two records has in the form records.
	Split  int `json:"split,omitempty"`
	Record int `json:"record,omitempty"`
	// Forms are the forms such a way begins in, in the order they are tried in; one
	// that is not among them is not used.
	Forms []string `json:"forms,omitempty"`
}

// Hellos are the settings as package hellos has them.
func (c CDNSettings) Hellos() hellos.Settings {
	return hellos.Settings{Names: c.Names, Clean: c.Addresses, TTL: c.TTL, Split: c.Split, Record: c.Record, Forms: c.Forms}
}

// MaxCDNAddresses is how many addresses of the CDN may be given.
const MaxCDNAddresses = hellos.MostClean

// CheckCDNAddress says what is wrong with a for an address of the CDN.
func CheckCDNAddress(a string) error { return hellos.CheckAddress(a) }

// LogSettings are how much the engine logs.
type LogSettings struct {
	// Level is the least a line must weigh to be logged: "debug" (all
	// there is, for finding out why), "info" (what happens; the
	// default, also for ""), "warn" (what goes wrong), "error" (what
	// fails) or "none". Addresses are hidden at every level.
	Level string `json:"level,omitempty"`
}

// The levels a log may be kept at.
const (
	LogDebug = "debug"
	LogInfo  = "info"
	LogWarn  = "warn"
	LogError = "error"
	LogNone  = "none"
)

// LogLevels are the levels LogSettings.Level may name, "" aside.
var LogLevels = []string{LogDebug, LogInfo, LogWarn, LogError, LogNone}

// SubscriptionSettings are how subscriptions' pages are fetched.
type SubscriptionSettings struct {
	// UserAgent is what the engine calls itself to them; "" Novra. Some
	// pages give what they give by who asks.
	UserAgent string `json:"user_agent,omitempty"`
	// OnOpen asks an app to fetch every subscription again when it is
	// opened, as it does unless told not to; the engine itself does not read it.
	OnOpen bool `json:"on_open"`
}

// DNSTunnelSettings shape every chain over DNS.
type DNSTunnelSettings struct {
	// Resolvers are the user's own, written as in a link: 8.8.8.8,
	// tcp://8.8.8.8, tls://1.1.1.1 or https://dns.google/dns-query.
	Resolvers []string `json:"resolvers,omitempty"`
	// Mode: "add" (the default): they are asked beside a chain's own,
	// and go before them; "replace": they alone are asked, with what
	// searches find.
	Mode string `json:"mode,omitempty"`
	// Record is the type of record the tunnel's answers come in: "auto"
	// (the default): each resolver is asked in the roomiest of TXT, AAAA
	// and A that it lets through, which is learned and remembered for
	// each network; or "txt", "aaaa" or "a" for every resolver.
	Record string `json:"record,omitempty"`
	// Off are resolvers left out, whichever list they come from.
	Off []string `json:"off,omitempty"`
}

// The modes and record types of DNSTunnelSettings.
const (
	DNSAdd     = "add"
	DNSReplace = "replace"
	RecordAuto = "auto"
)

// DNSRecords are the values DNSTunnelSettings.Record may have.
var DNSRecords = []string{RecordAuto, "txt", "aaaa", "a"}

// Most resolvers and resolvers left out the settings may name.
const (
	MaxDNSResolvers = 64
	MaxDNSOff       = 256
)

// RecordType is the record setting, the default spelled out.
func (d DNSTunnelSettings) RecordType() string {
	if d.Record == "" {
		return RecordAuto
	}
	return d.Record
}

// Replaces reports whether the user's resolvers take the place of a
// chain's own.
func (d DNSTunnelSettings) Replaces() bool {
	return d.Mode == DNSReplace && len(d.Resolvers) > 0
}

// WaysSettings say how a session with a Novra server is carried when its
// server can carry it over several ways at once.
type WaysSettings struct {
	// Mode: "standby" (the default): the session's bytes go on its best
	// way, the others kept up and taking over at once when it stops;
	// "split": they go on all its ways; "one": one way at a time.
	Mode string `json:"mode,omitempty"`
	// Most is how many ways carry a session at once, 2 to MaxWays;
	// 0 is 2. With "one" it is 1.
	Most int `json:"most,omitempty"`
	// Renew: "" (the default), a way's connection is made anew now and
	// then, without a break (transport.Renewal); "off", it lasts as long
	// as it works.
	Renew string `json:"renew,omitempty"`
	// Lanes is how many sessions, each over a connection of its own, a
	// way not over DNS carries to a server that keeps sessions that can
	// move, a new stream going on the least busy (transport.Env.Lanes):
	// 1 to MaxLanes; 0 is DefaultLanes.
	Lanes int `json:"lanes,omitempty"`
	// Browser: "" (the default), the WebRTC ways open their channels with the
	// device's own browser where the app has one (transport.Env.RTC: the
	// WebView's, on Android), so that what they send is a browser's in every
	// byte; "off", always the engine's own.
	Browser string `json:"browser,omitempty"`
	// Check: "" (the default), while connected and calm, another way or
	// two is tried now and then, for a moment and a few kilobytes, so that
	// what the engine knows of the ways here is fresh when the one in use
	// is lost (not in a battery or data saver); "off", never.
	Check string `json:"check,omitempty"`
	// Learn: LearnAuto, how much a network lets a connection carry before it stops it
	// without a word is learned, by network and kind of way, and each goes on over another
	// before that; LearnOff, never; "", as each server's owner says, which is LearnAuto
	// where they say nothing.
	Learn string `json:"learn,omitempty"`
	// Firsts are packets of the user's own to go ahead of the ways over UDP that begin with
	// what is written for the network (FormOwn, FormH3Own), on every network, in the place
	// of what a server's owner wrote.
	Firsts []firsts.Beginning `json:"firsts,omitempty"`
}

// What WaysSettings.Learn may be, "" aside.
const (
	LearnAuto = "auto"
	LearnOff  = "off"
)

// CheckOff is WaysSettings.Check for no checks of the other ways.
const CheckOff = "off"

// Checks reports whether the other ways are checked now and then.
func (w WaysSettings) Checks() bool { return w.Check != CheckOff }

// BrowserOff is WaysSettings.Browser for ways that never use the
// device's browser.
const BrowserOff = "off"

// MaxLanes is the most ways.lanes may be; DefaultLanes, what 0 is.
const (
	MaxLanes     = 4
	DefaultLanes = 2
)

// LaneCount is how many lanes a way carries.
func (w WaysSettings) LaneCount() int {
	if w.Lanes == 0 {
		return DefaultLanes
	}
	return w.Lanes
}

// RenewOff is WaysSettings.Renew for ways' connections that are never
// renewed.
const RenewOff = "off"

// Renews reports whether ways' connections are renewed now and then.
func (w WaysSettings) Renews() bool { return w.Renew != RenewOff }

// The modes of WaysSettings.
const (
	WaysStandby = "standby"
	WaysSplit   = "split"
	WaysOne     = "one"
)

// MaxWays is the most ways.most may be.
const MaxWays = 4

// Kind is the mode, the default spelled out.
func (w WaysSettings) Kind() string {
	if w.Mode == "" {
		return WaysStandby
	}
	return w.Mode
}

// Count is how many ways carry a session at once.
func (w WaysSettings) Count() int {
	switch {
	case w.Kind() == WaysOne:
		return 1
	case w.Most == 0:
		return 2
	}
	return w.Most
}

// ExperimentalSettings are what is being tried out.
type ExperimentalSettings struct {
	// MASQUEConnections is how many TCP connections WARP over MASQUE over
	// HTTP/2 spreads its packets over, those of a flow all in one: 0 or 1
	// for one, up to MaxMASQUEConnections. It is given to the chains of
	// that kind that do not say for themselves.
	MASQUEConnections int `json:"masque_connections,omitempty"`
}

// MaxMASQUEConnections is the most experimental.masque_connections may be.
const MaxMASQUEConnections = 8

// DiscoverySettings shape the search for resolvers (internal/discover).
type DiscoverySettings struct {
	// Enabled searches when none of a DNS chain's own resolvers reaches
	// the tunnel's server. The search sends the tunnel's queries to the
	// resolvers of the lists, so that each of them sees the tunnel's zone.
	Enabled bool `json:"enabled"`
	// Lists are where the candidates come from, in order: "system" (the
	// resolvers of the network the device is on), "iran" and "global"
	// (lists that come with Novra).
	Lists []string `json:"lists"`
}

// DiscoveryLists are the lists a search can take its candidates from.
var DiscoveryLists = []string{"system", "iran", "global"}

// TUNSettings describe the tunnel device. Opening one needs root, and is
// so far done on Linux only.
type TUNSettings struct {
	// Enabled opens the device with a connection and closes it with it.
	Enabled bool `json:"enabled"`
	// Name is the device's name; empty means novra0.
	Name string `json:"name,omitempty"`
	// MTU is the size of its largest packet; zero means 1500.
	MTU int `json:"mtu,omitempty"`
	// DNS are the resolvers the names applications ask for are looked up
	// at, through the tunnel, written as in a link: https://1.1.1.1/dns-query,
	// tls://1.1.1.1, tcp://1.1.1.1, or udp://1.1.1.1 (or the address
	// alone), asked over the way's datagrams, and over TCP where the way
	// carries none. They are asked in order.
	DNS []string `json:"dns"`
	// IPv4Only answers no question for an IPv6 address and refuses IPv6
	// destinations, so that applications use IPv4: for servers without
	// IPv6, and applications that do not do well with it. The device
	// still takes IPv6, so that IPv6 does not go around the tunnel.
	IPv4Only bool `json:"ipv4_only,omitempty"`
	// CloseOnSwitch closes the device when another profile is connected
	// while one is, and opens it again, as disconnecting and connecting
	// would. By default it stays, so that nothing goes around the tunnel
	// while the other connects.
	CloseOnSwitch bool `json:"close_on_switch,omitempty"`
}

// SOCKS5Settings configure the SOCKS5 proxy.
type SOCKS5Settings struct {
	// Listen is the address the proxy listens on, 127.0.0.1:1080 unless
	// said otherwise; "off" for no proxy. An address other devices can
	// reach needs a username and password, or Open.
	Listen   string `json:"listen"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Open says that other devices use the proxy without a username and a
	// password. It has to be said: leaving those out opens nothing.
	Open bool `json:"open,omitempty"`
}

// HTTPSettings configure the HTTP proxy the engine offers beside SOCKS5,
// for devices and programs that know only HTTP proxies.
type HTTPSettings struct {
	// Listen is the address it listens on; "" or "off" for none (the
	// default). An address other devices can reach needs a username and
	// password, or Open.
	Listen   string `json:"listen,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Open is as SOCKS5Settings'.
	Open bool `json:"open,omitempty"`
}

// On reports whether there is an HTTP proxy.
func (h HTTPSettings) On() bool { return h.Listen != "" && h.Listen != SOCKS5Off }

// HealthSettings configure the check that a chain carries traffic to the
// internet: a stream opened through it to one of Targets.
type HealthSettings struct {
	// Targets are tried in order until a stream to one opens. With none,
	// a chain that could be built counts as connected, and nothing
	// watches it afterwards.
	Targets []string `json:"targets"`
	// IntervalS is how long the tunnel may go without a stream opening
	// through it before the check is made again, in seconds.
	IntervalS int `json:"interval_s"`
}

// ReconnectSettings configure reconnecting.
type ReconnectSettings struct {
	// GiveUpAfterS is how long a lost connection is tried again for, in
	// seconds; 0 means for as long as it takes.
	GiveUpAfterS int `json:"give_up_after_s"`
}

// SOCKS5Off is the listen address that turns the SOCKS5 proxy off.
const SOCKS5Off = "off"

// DefaultSettings returns the settings of a fresh installation.
func DefaultSettings() Settings {
	return Settings{
		Schema: SettingsVersion,
		SOCKS5: SOCKS5Settings{Listen: "127.0.0.1:1080"},
		Health: HealthSettings{
			// Two addresses that answer on port 443 from anywhere and
			// are unlikely to go away. Nothing is sent to them: the
			// connection is closed as soon as it is open.
			Targets:   []string{"1.1.1.1:443", "8.8.8.8:443"},
			IntervalS: 60,
		},
		// DNS over HTTPS: port 443 is the one every exit lets through.
		TUN: TUNSettings{DNS: []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}},
		// The network's own resolvers first: in a shutdown they are what
		// still reaches the outside.
		Discovery: DiscoverySettings{Enabled: true, Lists: append([]string(nil), DiscoveryLists...)},
		// What a server gives changes with what its networks let through.
		Subscriptions: SubscriptionSettings{OnOpen: true},
	}
}

// settingsError is ErrInvalid in the words that fit settings.
type settingsError struct{ what string }

func (e *settingsError) Error() string        { return "invalid settings: " + e.what }
func (e *settingsError) Is(target error) bool { return target == ErrInvalid }

// InvalidSettings returns the error for settings that cannot be used. It
// is ErrInvalid to errors.Is.
func InvalidSettings(format string, args ...any) error {
	return &settingsError{what: fmt.Sprintf(format, args...)}
}

// DecodeSettings reads settings, refusing fields this build does not know,
// and validates them.
func DecodeSettings(raw []byte) (Settings, error) {
	s := DefaultSettings()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, InvalidSettings("%v", err)
	}
	return s, s.Validate()
}

// Validate checks the settings.
func (s *Settings) Validate() error {
	bad := InvalidSettings
	if s.Schema != SettingsVersion {
		return bad("schema %d, this build supports %d", s.Schema, SettingsVersion)
	}
	if len(s.CDN.Addresses) > MaxCDNAddresses {
		return bad("cdn.addresses: at most %d", MaxCDNAddresses)
	}
	for _, a := range s.CDN.Addresses {
		if err := CheckCDNAddress(a); err != nil {
			return bad("cdn.addresses: %v", err)
		}
	}
	if err := (hellos.Settings{Names: s.CDN.Names, TTL: s.CDN.TTL, Split: s.CDN.Split, Record: s.CDN.Record, Forms: s.CDN.Forms}).Validate(); err != nil {
		return bad("cdn.%v", err)
	}
	if err := s.WARP.Validate(); err != nil {
		return bad("warp.%v", err)
	}
	if s.SOCKS5.Listen != SOCKS5Off {
		host, _, err := splitHostPort(s.SOCKS5.Listen)
		if err != nil {
			return bad("socks5.listen: %v", err)
		}
		if (s.SOCKS5.Username == "") != (s.SOCKS5.Password == "") {
			return bad("socks5: a username and a password go together")
		}
		if len(s.SOCKS5.Username) > 255 || len(s.SOCKS5.Password) > 255 {
			return bad("socks5: a username and a password have at most 255 bytes")
		}
		if s.SOCKS5.Username != "" && s.SOCKS5.Open {
			return bad("socks5: open to every device, and asking for a password: one of the two")
		}
		if s.SOCKS5.Username == "" && !s.SOCKS5.Open && !loopback(host) {
			return bad("socks5.listen %s: an address other devices can reach needs a username and a password, or \"open\"", s.SOCKS5.Listen)
		}
	}
	if s.Log.Level != "" && !slices.Contains(LogLevels, s.Log.Level) {
		return bad("log.level: %q: want debug, info, warn, error or none", s.Log.Level)
	}
	if len(s.Subscriptions.UserAgent) > 200 || strings.ContainsAny(s.Subscriptions.UserAgent, "\r\n") {
		return bad("subscriptions.user_agent: one line of at most 200 bytes")
	}
	if s.HTTP.On() {
		host, _, err := splitHostPort(s.HTTP.Listen)
		if err != nil {
			return bad("http.listen: %v", err)
		}
		if (s.HTTP.Username == "") != (s.HTTP.Password == "") {
			return bad("http: a username and a password go together")
		}
		if len(s.HTTP.Username) > 255 || len(s.HTTP.Password) > 255 || strings.Contains(s.HTTP.Username, ":") {
			return bad("http: a username has no colon, and both have at most 255 bytes")
		}
		if s.HTTP.Username != "" && s.HTTP.Open {
			return bad("http: open to every device, and asking for a password: one of the two")
		}
		if s.HTTP.Username == "" && !s.HTTP.Open && !loopback(host) {
			return bad("http.listen %s: an address other devices can reach needs a username and a password, or \"open\"", s.HTTP.Listen)
		}
	}
	if s.ConnectOnStart != "" && !idPattern.MatchString(s.ConnectOnStart) {
		return bad("connect_on_start: %q is not a profile ID", s.ConnectOnStart)
	}
	for _, target := range s.Health.Targets {
		if host, _, err := splitHostPort(target); err != nil || host == "" {
			return bad("health.targets: %q: want host:port", target)
		}
	}
	if s.Health.IntervalS < 5 || s.Health.IntervalS > 3600 {
		return bad("health.interval_s: want 5 to 3600 seconds")
	}
	if s.Reconnect.GiveUpAfterS < 0 {
		return bad("reconnect.give_up_after_s: want 0 or more")
	}
	if err := s.Routing.Validate(); err != nil {
		return bad("routing.%v", err)
	}
	if name := s.TUN.Name; name != "" {
		if len(name) > 15 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return bad("tun.name: want at most 15 characters of a-z, 0-9, - and _")
		}
	}
	if mtu := s.TUN.MTU; mtu != 0 && (mtu < 576 || mtu > 65535) {
		return bad("tun.mtu: want 576 to 65535, or 0 for the usual")
	}
	if s.SystemProxy {
		switch {
		case s.HTTP.On():
			if s.HTTP.Username != "" {
				return bad("system_proxy: the system's programs are not given the HTTP proxy's password: leave it without one")
			}
		case s.SOCKS5.Listen != SOCKS5Off:
			if s.SOCKS5.Username != "" {
				return bad("system_proxy: the system's programs are not given the SOCKS5 proxy's password: leave it without one")
			}
		default:
			return bad("system_proxy: there is no proxy to point the system at: turn the HTTP or the SOCKS5 proxy on")
		}
	}
	if s.TUN.Enabled && len(s.TUN.DNS) == 0 {
		return bad("tun.dns: a tunnel device needs a resolver for the names applications ask for")
	}
	if len(s.TUN.DNS) > 8 {
		return bad("tun.dns: more than 8")
	}
	seen := map[string]bool{}
	for _, name := range s.Discovery.Lists {
		if !slices.Contains(DiscoveryLists, name) {
			return bad("discovery.lists: there is no list %q; there are %s", name, strings.Join(DiscoveryLists, ", "))
		}
		if seen[name] {
			return bad("discovery.lists: %q twice", name)
		}
		seen[name] = true
	}
	if s.Discovery.Enabled && len(s.Discovery.Lists) == 0 {
		return bad("discovery.lists: a search needs a list to take resolvers from")
	}
	if err := s.DNSTunnel.validate(); err != nil {
		return bad("dns_tunnel.%v", err)
	}
	switch s.Ways.Mode {
	case "", WaysStandby, WaysSplit, WaysOne:
	default:
		return bad("ways.mode: %q: want standby, split or one", s.Ways.Mode)
	}
	if n := s.Ways.Most; n != 0 && (n < 2 || n > MaxWays) {
		return bad("ways.most: want 2 to %d", MaxWays)
	}
	if n := s.Ways.Lanes; n < 0 || n > MaxLanes {
		return bad("ways.lanes: want 1 to %d", MaxLanes)
	}
	switch s.Ways.Renew {
	case "", RenewOff:
	default:
		return bad("ways.renew: %q: want \"\" (renewed now and then) or off", s.Ways.Renew)
	}
	switch s.Ways.Browser {
	case "", BrowserOff:
	default:
		return bad("ways.browser: %q: want \"\" (the browser's WebRTC where there is one) or off", s.Ways.Browser)
	}
	switch s.Ways.Learn {
	case "", LearnAuto, LearnOff:
	default:
		return bad("ways.learn: %q: want auto or off", s.Ways.Learn)
	}
	if err := firsts.Check(s.Ways.Firsts); err != nil {
		return bad("ways.firsts: %v", err)
	}
	switch s.Ways.Check {
	case "", CheckOff:
	default:
		return bad("ways.check: %q: want \"\" (now and then) or off", s.Ways.Check)
	}
	if n := s.Experimental.MASQUEConnections; n < 0 || n > MaxMASQUEConnections {
		return bad("experimental.masque_connections: want 0 to %d", MaxMASQUEConnections)
	}
	for i, text := range s.TUN.DNS {
		if _, err := carrier.ParseResolver(text); err != nil {
			return bad("tun.dns[%d]: %v", i, err)
		}
	}
	return nil
}

// splitHostPort splits "host:port" and checks the port.
func splitHostPort(s string) (host string, port uint16, err error) {
	host, text, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("port %q", text)
	}
	return host, uint16(n), nil
}

// loopback reports whether host is this device and nothing else.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func (d DNSTunnelSettings) validate() error {
	if len(d.Resolvers) > MaxDNSResolvers {
		return fmt.Errorf("resolvers: more than %d", MaxDNSResolvers)
	}
	for i, text := range d.Resolvers {
		if _, err := carrier.ParseResolver(text); err != nil {
			return fmt.Errorf("resolvers[%d]: %v", i, err)
		}
	}
	switch d.Mode {
	case "", DNSAdd:
	case DNSReplace:
		if len(d.Resolvers) == 0 {
			return fmt.Errorf("mode: replace needs resolvers to take the place of a chain's own")
		}
	default:
		return fmt.Errorf("mode: %q: want add or replace", d.Mode)
	}
	if d.Record != "" && !slices.Contains(DNSRecords, d.Record) {
		return fmt.Errorf("record: %q: want %s", d.Record, strings.Join(DNSRecords, ", "))
	}
	if len(d.Off) > MaxDNSOff {
		return fmt.Errorf("off: more than %d", MaxDNSOff)
	}
	for i, text := range d.Off {
		if _, err := carrier.ParseResolver(text); err != nil {
			return fmt.Errorf("off[%d]: %v", i, err)
		}
	}
	return nil
}
