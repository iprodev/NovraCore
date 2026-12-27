// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// DefaultFile is where a server's configuration is kept.
const DefaultFile = "/etc/novra-server/config.json"

// File is a server's configuration, as it is kept in a JSON file. People
// write it, and the server writes it back when its users are changed
// through the management API; what the users have used is kept apart, in
// the state file.
type File struct {
	// KeyFile holds the server's private key, in hexadecimal; relative to
	// the file's directory. Default "server.key".
	KeyFile string `json:"key_file,omitempty"`
	// Keyless lets in clients without a user key: links made before users
	// existed. Their traffic is counted under the name "keyless".
	Keyless bool `json:"keyless,omitempty"`
	// Exit says what is done with each stream.
	Exit Exit `json:"exit,omitzero"`
	// Routing says where destinations are reached from: all from the
	// server's own network if not given.
	Routing *Routing `json:"routing,omitempty"`
	// Geo is where the routing's lists of sites and addresses come from,
	// and how often they are downloaded again; none, those that come
	// with Novra.
	Geo *GeoLists `json:"geo,omitempty"`
	// LightWarp is how the LightWarp on this machine is reached, for the
	// routing to send sites to its pool of WARP tunnels.
	LightWarp *LightWarp `json:"lightwarp,omitempty"`
	// Cover is what the ways that speak HTTP show whoever is not a user,
	// when they have no decoy of their own: other web sites, shown as the
	// server's own; a page of the server's own if none.
	Cover *Cover `json:"cover,omitempty"`
	// Address is where clients reach this machine, its public address
	// or name: where the ways added later are reached. The ways' own
	// addresses say it if not given.
	Address string `json:"address,omitempty"`
	// CDN is what links give their clients of how the ways through a CDN, and
	// those straight to the server over TLS, begin, for all networks and for a
	// mobile network, a provider or a country alone: the names shown in the place
	// of the server's own, the CDN's addresses tried first, and which forms are
	// used, in what order. How far a decoy goes (TTL) is to the CDN alone.
	// It goes with a form in which a filter is not to read the name, "decoy" and
	// those after it (Inbound.Forms). What it leaves out is what comes with the
	// client; and what a client's user set goes before it. Its DNS are the names
	// the DNS way is asked itself under (Inbound.Direct).
	CDN hellos.Given `json:"cdn,omitzero"`
	// Learn is "off" for clients to learn nothing of how much a network lets a connection
	// carry before it stops it, and to make none anew before that; "", or "auto", for them
	// to. What the user of an app set goes before it.
	Learn string `json:"learn,omitempty"`
	// Firsts is what clients send ahead of the ways over UDP, QUIC's and those over
	// HTTP/3, that are to begin so (each has one in links, "own"): packets written as text,
	// in the language of Xray and AmneziaWG (package firsts), for all networks and for a
	// mobile network, a provider or a country alone. A client is told it after it
	// connected, and tries such a way where something was written for the network it is on.
	// What its user wrote goes before it.
	Firsts *firsts.Given `json:"firsts,omitempty"`
	// Panel is the NovraPanel that manages the server's users, as the
	// panel named itself when it took the server on: the command line
	// says so before it changes a user. Empty for none.
	Panel string `json:"panel,omitempty"`
	// Inbounds are the ways in, in the order links list them.
	Inbounds []Inbound `json:"inbounds"`
	Users    []User    `json:"users"`
	// API is the management API; none if not given.
	API *API `json:"api,omitempty"`
	// State is the file where what each user has used is kept. Default
	// "/var/lib/novra-server/state.json".
	State string `json:"state,omitempty"`
	// self is the machine's own public address, where the file says none
	// (Server.located).
	self netip.Addr
	// Log is how much to log: "debug", "info" (the default), "warn" or
	// "error".
	Log string `json:"log,omitempty"`
	// LogMax is how many MB the log's files beside the state file may
	// hold together (1 to 1000); 20 if not given.
	LogMax int `json:"log_max_mb,omitempty"`
	// Limits bound what one device holds of the server.
	Limits Limits `json:"limits,omitzero"`
	// UDPFragmentation is "never" for no UDP datagram to leave the server in
	// fragments, its clients' or its ways' own: one that is larger than the line
	// takes is then not sent at all. "", or "allow", leaves it to the system, which
	// sends it in fragments.
	UDPFragmentation string `json:"udp_fragmentation,omitempty"`
	// ISPList is where the list of networks and their providers is
	// downloaded from, that tells the provider of a client's network in
	// its reports: IPtoASN's if empty; "off", none.
	ISPList string `json:"isp_list,omitempty"`
}

// Exit says what a server does with each stream.
type Exit struct {
	// Mode is ModeRelay (the default) or ModePipe.
	Mode string `json:"mode,omitempty"`
	// Upstream is where every stream goes in pipe mode, as host:port.
	Upstream string `json:"upstream,omitempty"`
	// AllowPorts, if not empty, are the only ports a relay connects to.
	AllowPorts []uint16 `json:"allow_ports,omitempty"`
	// AllowPrivate lets a relay connect to private and loopback
	// addresses: the server's own network.
	AllowPrivate bool `json:"allow_private,omitempty"`
	// PlainNames passes a client's plain DNS to 1.1.1.1, 1.0.0.1,
	// 8.8.8.8 and 8.8.4.4 on as it comes. By default a relay asks it there
	// over HTTPS itself: a client on a way over DNS asks names plain
	// through the tunnel, and they are encrypted again from here.
	PlainNames bool `json:"plain_names,omitempty"`
}

// maxTwinMemoryMB is the most a DNS inbound's twin_memory may be.
const maxTwinMemoryMB = 4096

// twinMemory is what a DNS inbound's kept answers may take, in bytes, in
// all and for one client; zero for the defaults.
func (in Inbound) twinMemory() (all, client int64) {
	return int64(in.TwinMemoryMB) << 20, int64(in.TwinMemoryClientMB) << 20
}

// The kinds of inbound.
const (
	InboundTLS     = "tls"
	InboundDNS     = "dns"
	InboundReality = "reality"
	InboundCDN     = "cdn"
	InboundQUIC    = "quic"
	InboundXHTTP   = "xhttp"
	InboundSSH     = "ssh"
	InboundWebRTC  = "webrtc"
	InboundTURN    = "turn"
	// InboundScrambled is TCP scrambled as a quic way's packets are.
	InboundScrambled = "scrambled"
)

// maxHopPorts bounds the ports a QUIC inbound hops over.
const maxHopPorts = 1000

// Certificates a TLS inbound can have.
const (
	CertSelf = "self" // made by the server and kept; links pin its key
	CertACME = "acme" // from Let's Encrypt, for the inbound's name
)

// How many connections over a way a device may be bound to (Inbound.DeviceConnections).
const (
	leastDeviceConnections = 2
	mostDeviceConnections  = 1000
)

// Inbound is one way in.
type Inbound struct {
	Type string `json:"type"`
	// Listen is where to listen unless given: ":443" for TLS, reality and
	// QUIC (UDP), ":53" for DNS, ":80" for CDN (where a CDN that takes
	// HTTPS from its clients speaks plain HTTP to the server, as
	// Cloudflare does in its "flexible" mode).
	Listen string `json:"listen,omitempty"`
	// Disabled leaves the inbound out, of the server and of links.
	Disabled bool `json:"disabled,omitempty"`

	// For TLS. Address is where clients connect, as host or host:port
	// (port 443 if not given); the inbound's name if not given. Name is
	// the name clients ask for in the handshake and the certificate is
	// for.
	Address string `json:"address,omitempty"`
	Name    string `json:"name,omitempty"`
	// Certificate is CertSelf (the default), CertACME, or the file of a
	// certificate chain in PEM, with its key in CertificateKey.
	Certificate    string `json:"certificate,omitempty"`
	CertificateKey string `json:"certificate_key,omitempty"`
	// Decoy is the web server, as host:port, that gets every connection
	// that is not a handshake of a user's; a page of the server's own if
	// not given.
	Decoy string `json:"decoy,omitempty"`
	// Fingerprint is the browser whose handshake links tell clients to
	// imitate (chrome by default).
	Fingerprint string `json:"fingerprint,omitempty"`

	// For DNS. Zone is the tunnel's zone; Resolvers are those links name
	// (8.8.8.8 and 1.1.1.1 if none); Record is the record type answers
	// come in, for links ("txt", "aaaa" or "a"); Stealth asks clients for
	// shorter, less regular names.
	Zone      string   `json:"zone,omitempty"`
	Resolvers []string `json:"resolvers,omitempty"`
	Record    string   `json:"record,omitempty"`
	Stealth   bool     `json:"stealth,omitempty"`
	// Direct has links say the server's own address, for clients to ask it
	// itself on port 53 too, beside the resolvers: without them where they
	// are closed or let little through, and where a network lets a query go
	// straight to it. It goes under names of other sites' (File.CDN's DNS),
	// under which the server answers the tunnel's queries alone. If not given,
	// that is so where another way in reaches the server straight too: one that
	// is behind a CDN alone does not give its address away.
	Direct *bool `json:"direct,omitempty"`
	// TwinMemoryMB caps, in megabytes, what the answers kept for clients'
	// twin queries take (a client on a lossy line sends some queries
	// twice, through two resolvers; the second gets the first's answer):
	// 64 if not set. TwinMemoryClientMB caps one client's: 4 if not set.
	// When either is full, the oldest answers go; a twin whose answer is
	// gone is answered as any query.
	TwinMemoryMB       int `json:"twin_memory_mb,omitempty"`
	TwinMemoryClientMB int `json:"twin_memory_client_mb,omitempty"`

	// For reality. Target is the real site, as host:port, that gets every
	// connection that is not a client's; ServerNames are the names of it
	// clients may ask for (the target's host if none), the first of which
	// links name. Address is where clients connect, as for TLS.
	Target      string   `json:"target,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
	// Spares are other sites, as host:port, the way may move to; with
	// Watch, it moves to the first that answers well once its target has
	// failed three checks in a row (every ten minutes).
	Spares []string `json:"spares,omitempty"`
	Watch  bool     `json:"watch,omitempty"`

	// For CDN. Host is the name the CDN serves the server under: clients
	// ask the CDN for it, in the handshake and in the request. Path is
	// the path of the WebSocket clients open; everything else gets the
	// decoy or a page of the server's own. Address is where clients reach
	// the CDN (Host, port 443, if not given: the CDN's own address for it,
	// or one of its addresses that is not blocked). The server speaks
	// plain HTTP to the CDN unless Certificate is given ("self" for a
	// certificate of its own, as a CDN's "full" mode takes).
	//
	// For XHTTP, Path is the secret path the requests go to, and Host,
	// if given, the name a CDN serves the server under, as for CDN;
	// without it clients reach the server itself over TLS, as for TLS
	// (Name, Address, Certificate). Mode is how links have clients send
	// what goes up: "packet-up" (POSTs, through any CDN) or "stream-up"
	// (one POST that stays open, over HTTP/2); chosen by the client if
	// not given. Plain has clients reach the server itself over plain
	// HTTP/1.1, without TLS (Address; no Name, Certificate, Forms or
	// stream-up): a filter sees web requests, not a TLS handshake, and
	// what they carry is sealed all the same. It listens on port 80
	// unless Listen says otherwise. HTTP3 gives links a way over HTTP/3
	// as well, QUIC over UDP: to the server itself, which then listens
	// on Listen's UDP port too and says so to its TCP clients (Alt-Svc),
	// as a site that offers it does; or, through a CDN, to the CDN.
	// HTTP3First is what goes first there, each a way of its own in links:
	// a STUN request ("stun"), a DNS query ("dns"), or nothing but QUIC's
	// own packets ("whole"), as for a way over QUIC (Forms); the first and
	// the last if none are given.
	Host string `json:"host,omitempty"`
	// Clean, for a way through a CDN (CDN, or XHTTP with a Host), are
	// addresses of the CDN that work where its name does not (clean IPs):
	// links have clients try them before the name, sending the name as
	// before.
	Clean []string `json:"clean,omitempty"`
	// Hosts are more ways to reach the way: other addresses, or other
	// names the CDN serves it under. Each gives its own chains in links,
	// after the way's own.
	Hosts      []WayHost `json:"hosts,omitempty"`
	Path       string    `json:"path,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	Plain      bool      `json:"plain,omitempty"`
	HTTP3      bool      `json:"http3,omitempty"`
	HTTP3First []string  `json:"http3_first,omitempty"`

	// For QUIC. Name is the name clients ask for in the handshake;
	// Address is where they connect (port: Listen's). Ports, as "first-
	// last", are more UDP ports the server listens on too, which clients
	// move between. Obfs, if set, is a password every packet is scrambled
	// with, so that it is not seen to be QUIC at all.
	Ports string `json:"ports,omitempty"`
	Obfs  string `json:"obfs,omitempty"`

	// For SSH. User and Secret are the name and password clients sign in
	// with (who each user is, is checked inside, as on every way); Banner
	// is what the server says it is (Ubuntu's OpenSSH if not given). Its
	// host key, which links pin, is SSHHostKeyFile beside the file.
	// Address is where clients connect (port: Listen's).
	//
	// For WebRTC, User and Secret are the server's ICE name and password
	// (ice-ufrag, ice-pwd), which a browser learns from an answer and
	// clients from the link; its DTLS certificate, whose fingerprint links
	// carry, is WebRTCCertificateFile beside the file. Address is where
	// clients send to (UDP; port: Listen's).
	//
	// For a scrambled way, Secret is what it is scrambled with, which the
	// links carry. Address is where clients connect (port: Listen's).
	//
	// For TURN, Secret is what users' credentials are made with (TURN
	// REST); Ports, if given, the range the relay's own ports are taken
	// from; Peers, the addresses (or networks, or names) it may relay to
	// besides this machine's own: those of other servers whose WebRTC
	// ways name it. Address is where clients reach it (UDP and TCP; port:
	// Listen's).
	User   string `json:"user,omitempty"`
	Secret string `json:"secret,omitempty"`
	Banner string `json:"banner,omitempty"`
	// For SSH: the way is closed for BlockFor seconds (an hour, 3600, if not given) to an address
	// that gave BlockAfter wrong names, passwords or keys within an hour (3 if not given; -1 for
	// never), but not to one a client was connected from in the last day, by any way
	// (guessers.go).
	BlockAfter int      `json:"block_after,omitempty"`
	BlockFor   int      `json:"block_for,omitempty"`
	Peers      []string `json:"peers,omitempty"`

	// DeviceConnections is how many connections a device may have over the way at once, all
	// of its sessions' together, from 2 up; any number if not given. An app holds two of
	// them where nothing is wrong. Where the network stops each after a few packets it goes
	// over many short ones, which fewer than 8 at once make slow: 16 and more leave them
	// as they are.
	DeviceConnections int `json:"device_connections,omitempty"`

	// Relays, for WebRTC, are TURN relays it can be reached through:
	// links give a way through each beside the way straight to it.
	Relays []Relay `json:"relays,omitempty"`

	// Forms are the forms of the TLS ClientHello that links have clients
	// try, each as a way of its own: "whole", "pieces" (cut into pieces,
	// a filter that reads names in one piece does not see the name) and
	// "sni" (tiny pieces over the name alone); and, through a CDN, "ech":
	// the name encrypted, only the CDN's own seen, where the name's DNS
	// record says that the CDN takes it so. All if none are given. For the ways
	// over TLS: tls, reality, cdn and xhttp.
	//
	// In five more a filter is not to read the name of a ClientHello that the
	// far end has whole: "decoy", another that shows another name (File.CDN)
	// going ahead of it, not to arrive; "oob", with a byte of the name marked
	// urgent, which the far end leaves out; and in two pieces, one after the
	// other, "split", cut in the stream of TCP after its first bytes, "disorder",
	// cut in the name, the first piece coming after the second, and "records", in
	// two records of TLS, the first a few bytes. A way of the server's own name,
	// through a CDN or straight to the server, has them all if none are given,
	// whole the first there and those five after it; clients try them only where
	// the network stopped one that showed its name. One over REALITY, whose name is
	// another site's, has those in two pieces where they are named. A way known by
	// its address alone has none that is about a name.
	//
	// For QUIC and scrambled ways they are what goes first, "whole" for
	// nothing but the way's own packets, which it is if none are given: for
	// QUIC a STUN request ("stun") or a DNS query ("dns") to each port; for
	// a scrambled way "uneven", its second form, whose first packet has few
	// of its bits set or many, for a filter that stops what looks random.
	// The server reads any of them, whichever links have.
	Forms []string `json:"forms,omitempty"`
}

// overTLS reports whether clients reach the inbound with a TLS handshake
// of their own, whose ClientHello can be cut into pieces.
func (in Inbound) overTLS() bool {
	switch in.Type {
	case InboundTLS, InboundReality, InboundCDN:
		return true
	case InboundXHTTP:
		return !in.Plain
	}
	return false
}

// http3First is what goes first on the inbound's way over HTTP/3: what it names, or
// a STUN request and nothing.
func (in Inbound) http3First() []string {
	if len(in.HTTP3First) > 0 {
		return in.HTTP3First
	}
	return []string{config.FormSTUN, config.FormWhole}
}

// over3 are the forms links give for the inbound over HTTP/3, those that begin as
// something else before the one that does not.
func (in Inbound) over3() []string {
	var forms []string
	for _, o := range []struct{ first, form string }{
		{config.FormSTUN, config.FormH3STUN}, {config.FormDNS, config.FormH3DNS}, {config.FormWhole, config.FormH3},
	} {
		if slices.Contains(in.http3First(), o.first) {
			forms = append(forms, o.form)
		}
	}
	return forms
}

// viaCDN reports whether clients reach the inbound through a CDN.
func (in Inbound) viaCDN() bool {
	return in.Type == InboundCDN || in.Type == InboundXHTTP && in.Host != ""
}

// forms are the forms links give for the inbound: those it names, or all
// for a way over TLS; for a way over QUIC or a scrambled one, those it
// names, or none (one chain, which sends nothing of the kind first). Ech is
// that it goes through a CDN that takes the name encrypted: that form is left
// out where it does not.
func (in Inbound) forms(ech bool) []string {
	if in.Type == InboundQUIC || in.Type == InboundScrambled {
		return in.Forms
	}
	if !in.overTLS() {
		return nil
	}
	forms := in.Forms
	if len(forms) == 0 {
		switch {
		case in.viaCDN():
			forms = hellos.Forms
		case in.Type == InboundReality:
			forms = []string{config.FormWhole, config.FormPieces, config.FormSNI}
		default:
			forms = hellos.Straight
		}
	}
	if !ech {
		forms = slices.DeleteFunc(slices.Clone(forms), func(f string) bool { return f == config.FormECH })
	}
	if !in.sendsName() {
		// There is none to show another in the place of, or to cut in.
		forms = slices.DeleteFunc(slices.Clone(forms), hellos.OfName)
	}
	return forms
}

// User is one of a server's users.
type User struct {
	Name string `json:"name"`
	// Key is the user's private key, in hexadecimal. The link carries it;
	// the server keeps it so that it can give the link out again.
	Key string `json:"key"`
	// Quota is how much the user may move in all, up and down; none if 0.
	Quota Bytes `json:"quota,omitempty"`
	// Expires is when the user's access ends: a date (to the end of that
	// day, UTC) or a time in RFC 3339; never if empty.
	Expires  string `json:"expires,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	Note     string `json:"note,omitempty"`
	// Devices is how many of the user's devices may be connected at
	// once; any number if 0. One past it is turned away, told why.
	Devices int `json:"devices,omitempty"`
	// Hide is what the user's app is not shown of what is left of the
	// account: "volume" (what they may still move) and "days" (until
	// when). Neither is told it.
	Hide []string `json:"hide,omitempty"`
	// Blocked are devices of the user's that are turned away, by the short
	// names the server gives them (Online.Device); at most MaxBlocked.
	Blocked []string `json:"blocked,omitempty"`
}

// MaxBlocked is how many devices a user may have blocked.
const MaxBlocked = 64

// checkBlocked checks a user's blocked devices, and gives them in lower
// case, each once; nil for none.
func checkBlocked(list []string) ([]string, error) {
	if len(list) > MaxBlocked {
		return nil, fmt.Errorf("blocked: at most %d devices", MaxBlocked)
	}
	var out []string
	for _, d := range list {
		d = strings.ToLower(strings.TrimSpace(d))
		if len(d) != 8 || strings.Trim(d, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("blocked: %q is not a device's short name (8 hexadecimal digits)", d)
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

// checkHide checks what an account hides from its user's app, and gives
// it in order, each once; nil for nothing.
func checkHide(list []string) ([]string, error) {
	var out []string
	for _, h := range []string{relay.HideVolume, relay.HideDays} {
		if slices.Contains(list, h) {
			out = append(out, h)
		}
	}
	for _, h := range list {
		if h != relay.HideVolume && h != relay.HideDays {
			return nil, fmt.Errorf("hide: %q: want %q or %q", h, relay.HideVolume, relay.HideDays)
		}
	}
	return out, nil
}

// API is the management API.
type API struct {
	// Listen is where it listens: on the loopback unless the operator
	// means it to be reached from elsewhere.
	Listen string `json:"listen"`
	// Token is asked for as a bearer token.
	Token string `json:"token"`
	// TLS serves the API over HTTPS, with a certificate the server makes
	// for itself (APICertFile, APIKeyFile beside the configuration): for
	// a panel that reaches it from elsewhere, and checks the certificate
	// by the pin of its key.
	TLS bool `json:"tls,omitempty"`
	// Certificate and CertificateKey, if given, are the files of the
	// certificate it serves instead: one from Let's Encrypt, say. They
	// are read again as they change; the key is best kept across
	// renewals, as the server's own renewal does, for the panel's pin.
	Certificate    string `json:"certificate,omitempty"`
	CertificateKey string `json:"certificate_key,omitempty"`
}

// KeylessName is the name the traffic of clients without keys is counted
// under.
const KeylessName = "keyless"

// DefaultState is where what users have used is kept unless the file says
// otherwise.
const DefaultState = "/var/lib/novra-server/state.json"

// Bytes is an amount of bytes. In JSON it is a number or a text with a
// unit: "500MB", "50GB", "1.5TB" (powers of 1000) or "50GiB" (of 1024).
type Bytes int64

var units = []struct {
	name string
	n    float64
}{
	{"TIB", 1 << 40}, {"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10},
	{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"B", 1},
}

// ParseBytes reads an amount of bytes.
func ParseBytes(s string) (Bytes, error) {
	t := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	mult := 1.0
	for _, u := range units {
		if strings.HasSuffix(t, u.name) {
			t, mult = strings.TrimSuffix(t, u.name), u.n
			break
		}
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f < 0 || math.IsInf(f, 0) || f*mult > math.MaxInt64 {
		return 0, fmt.Errorf("%q is not an amount of bytes (write it as 50GB, for example)", s)
	}
	return Bytes(math.Round(f * mult)), nil
}

// String writes b with the largest unit of 1000 that divides it.
func (b Bytes) String() string {
	for _, u := range []struct {
		name string
		n    int64
	}{{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}} {
		if b != 0 && int64(b)%u.n == 0 {
			return strconv.FormatInt(int64(b)/u.n, 10) + u.name
		}
	}
	return strconv.FormatInt(int64(b), 10)
}

func (b Bytes) MarshalJSON() ([]byte, error) {
	if s := b.String(); strings.IndexFunc(s, unicode.IsLetter) >= 0 {
		return json.Marshal(s)
	}
	return []byte(strconv.FormatInt(int64(b), 10)), nil
}

func (b *Bytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		var n int64
		if err := json.Unmarshal(data, &n); err != nil || n < 0 {
			return fmt.Errorf("%s is not an amount of bytes", data)
		}
		*b = Bytes(n)
		return nil
	}
	v, err := ParseBytes(s)
	*b = v
	return err
}

// ParseExpires reads when a user's access ends: a date, which means the
// end of that day in UTC, or a time in RFC 3339. Empty is never (zero).
func ParseExpires(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if d, err := time.Parse(time.DateOnly, s); err == nil {
		return d.AddDate(0, 0, 1), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither a date (2027-01-31) nor a time in RFC 3339", s)
	}
	return t, nil
}

// expiresAfter returns the time days after the later of from and now, as
// User.Expires holds it.
func expiresAfter(from, now time.Time, days int) string {
	if from.Before(now) {
		from = now
	}
	return from.UTC().AddDate(0, 0, days).Truncate(time.Second).Format(time.RFC3339)
}

// ValidName reports whether a user's name can be used: 1 to 64 letters,
// digits, ".", "_", "-" or "@", and not the name of keyless clients.
func ValidName(name string) bool {
	if name == "" || len(name) > 64 || name == KeylessName {
		return false
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-@", r) {
			return false
		}
	}
	return true
}

// NewUser makes a user with a new key.
func NewUser(name string) (User, error) {
	if !ValidName(name) {
		return User{}, fmt.Errorf("%w: %q is not a name a user can have (letters, digits, . _ - @; at most 64)", ErrConfig, name)
	}
	priv, _, err := noise.GenerateKey()
	if err != nil {
		return User{}, err
	}
	return User{Name: name, Key: noise.FormatKey(priv)}, nil
}

// NewToken makes a token for the management API.
func NewToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ReadFile reads a configuration file and checks it.
func ReadFile(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f, err := ParseFile(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// ParseFile reads a configuration and checks it.
func ParseFile(b []byte) (*File, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConfig, err)
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Marshal writes the configuration as the file holds it.
func (f *File) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteFile writes the configuration to path in one step: a file written
// beside it and renamed over it, with the mode and owner of the one it
// replaces (0600 for a new one), so that a reader sees the old file or
// the new one, never part of either.
func (f *File) WriteFile(path string) error {
	if err := f.Validate(); err != nil {
		return err
	}
	b, err := f.Marshal()
	if err != nil {
		return err
	}
	return writeAtomic(path, b, 0o600)
}

// writeAtomic replaces path with b.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	uid, gid := -1, -1
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		uid, gid = ownerOf(fi)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if uid >= 0 {
		tmp.Chown(uid, gid) // where the writer may: as root
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Validate checks the configuration.
func (f *File) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrConfig, fmt.Sprintf(format, a...))
	}
	if l := f.ISPList; l != "" && l != ISPListOff {
		u, err := url.Parse(l)
		if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) || u.Host == "" {
			return bad("isp_list is an https address, or %q", ISPListOff)
		}
	}
	if err := f.Routing.Validate(); err != nil {
		return bad("%v", err)
	}
	if err := f.Geo.Validate(); err != nil {
		return bad("%v", err)
	}
	if err := f.LightWarp.Validate(); err != nil {
		return bad("%v", err)
	}
	if err := f.Cover.Validate(); err != nil {
		return bad("%v", err)
	}
	if f.Routing != nil && f.Exit.Mode == ModePipe {
		return bad("routing: in pipe mode every stream goes to the upstream; routing is for relay mode")
	}
	switch f.Exit.Mode {
	case "", ModeRelay:
		if f.Exit.Upstream != "" {
			return bad("exit: upstream is only used in pipe mode")
		}
	case ModePipe:
		if _, err := transport.ParseAddress(f.Exit.Upstream); err != nil {
			return bad("exit: pipe mode needs an upstream host:port: %v", err)
		}
	default:
		return bad("exit: unknown mode %q", f.Exit.Mode)
	}
	switch f.Log {
	case "", "debug", "info", "warn", "error":
	default:
		return bad("log: %q is not debug, info, warn or error", f.Log)
	}
	if f.LogMax < 0 || f.LogMax > 1000 {
		return bad("log_max_mb: %d is not from 1 to 1000", f.LogMax)
	}
	switch f.Learn {
	case "", config.LearnAuto, config.LearnOff:
	default:
		return fmt.Errorf("learn: %q: want auto or off", f.Learn)
	}
	if err := f.CDN.Validate(); err != nil {
		return bad("cdn: %v", err)
	}
	if err := f.Firsts.Validate(); err != nil {
		return bad("firsts: %v", err)
	}
	switch f.UDPFragmentation {
	case "", UDPFragmentsAllow, UDPFragmentsNever:
	default:
		return bad("udp_fragmentation: want %s or %s", UDPFragmentsAllow, UDPFragmentsNever)
	}
	if l := f.Limits.Streams; l < -1 || l > 0 && l < 16 || l > 65535 {
		return bad("limits: streams: %d is not -1 or from 16 to 65535", l)
	}
	if l := f.Limits.IdleS; l < -1 || l > 0 && l < 10 || l > 86400 {
		return bad("limits: idle_s: %d is not -1 or from 10 to 86400", l)
	}
	listening := map[string]string{}
	active := 0
	for i, in := range f.Inbounds {
		where := fmt.Sprintf("inbounds[%d] (%s)", i, in.Type)
		if err := in.validate(); err != nil {
			return bad("%s: %v", where, err)
		}
		if in.Disabled {
			continue
		}
		active++
		for _, key := range in.sockets() {
			if other, ok := listening[key]; ok {
				return bad("%s listens where %s does (%s)", where, other, key)
			}
			listening[key] = where
		}
	}
	if active == 0 && f.API == nil {
		// Without the API, a server with no way in serves nothing; with
		// it, the ways are added through it.
		return bad("no inbound: a server needs at least one way in, or the management API to add them through")
	}
	if f.Address != "" {
		if _, _, err := net.SplitHostPort(f.Address); err == nil {
			return bad("address: %q is a host, without a port", f.Address)
		}
		if strings.ContainsAny(f.Address, "/ \t@") {
			return bad("address: %q is not an address or a name", f.Address)
		}
	}
	names := map[string]bool{}
	keys := map[string]string{}
	for i, u := range f.Users {
		where := fmt.Sprintf("users[%d]", i)
		if !ValidName(u.Name) {
			return bad("%s: %q is not a name a user can have (letters, digits, . _ - @; at most 64; not %q)", where, u.Name, KeylessName)
		}
		where = fmt.Sprintf("user %q", u.Name)
		if names[u.Name] {
			return bad("%s is there twice", where)
		}
		names[u.Name] = true
		pub, err := publicKeyOf(u.Key)
		if err != nil {
			return bad("%s: key: %v", where, err)
		}
		if other, ok := keys[string(pub[:])]; ok {
			return bad("%s has the key of user %q", where, other)
		}
		keys[string(pub[:])] = u.Name
		if u.Quota < 0 {
			return bad("%s: quota below zero", where)
		}
		if _, err := ParseExpires(u.Expires); err != nil {
			return bad("%s: expires: %v", where, err)
		}
		if u.Devices < 0 {
			return bad("%s: devices below zero", where)
		}
		if _, err := checkHide(u.Hide); err != nil {
			return bad("%s: %v", where, err)
		}
	}
	if f.API != nil {
		if _, _, err := net.SplitHostPort(f.API.Listen); err != nil {
			return bad("api: listen: %v", err)
		}
		if len(f.API.Token) < 16 {
			return bad("api: the token must be at least 16 characters")
		}
		if (f.API.Certificate == "") != (f.API.CertificateKey == "") {
			return bad("api: certificate and certificate_key go together")
		}
		if f.API.Certificate != "" && !f.API.TLS {
			return bad("api: a certificate is for an API over HTTPS (tls)")
		}
	}
	return nil
}

func (in Inbound) listen() string {
	if in.Listen != "" {
		return in.Listen
	}
	switch in.Type {
	case InboundDNS:
		return ":53"
	case InboundCDN:
		return ":80"
	case InboundXHTTP:
		if in.Plain {
			return ":80"
		}
	case InboundSSH:
		return ":22"
	case InboundWebRTC:
		return ":" + strconv.Itoa(WebRTCPort)
	case InboundTURN:
		return ":" + strconv.Itoa(TURNPort)
	}
	return ":443"
}

// ListenAddress is where an inbound listens, its default filled in.
func (in Inbound) ListenAddress() string { return in.listen() }

// Sockets are what an inbound listens on, as "network address": "tcp :443",
// "udp :443".
func (in Inbound) Sockets() []string { return in.sockets() }

// sockets are what an inbound listens on, as "network address".
func (in Inbound) sockets() []string {
	switch in.Type {
	case InboundDNS:
		return []string{"udp " + in.listen(), "tcp " + in.listen()}
	case InboundWebRTC:
		return []string{"udp " + in.listen()}
	case InboundTURN:
		return in.turnSockets()
	case InboundQUIC:
		out := []string{"udp " + in.listen()}
		host, _, _ := net.SplitHostPort(in.listen())
		first, last, _ := parsePorts(in.Ports)
		for p := int(first); first != 0 && p <= int(last); p++ {
			out = append(out, "udp "+net.JoinHostPort(host, strconv.Itoa(p)))
		}
		return out
	}
	if in.servesH3() {
		return []string{"tcp " + in.listen(), "udp " + in.listen()}
	}
	return []string{"tcp " + in.listen()}
}

// servesH3 reports whether the inbound listens for HTTP/3 itself: an
// XHTTP way over HTTP/3 to the server itself, not through a CDN.
func (in Inbound) servesH3() bool {
	return in.Type == InboundXHTTP && in.HTTP3 && in.Host == "" && !in.Plain
}

// parsePorts reads a range of ports, "first-last" or one port; none if
// empty.
func parsePorts(s string) (first, last uint16, err error) {
	if s == "" {
		return 0, 0, nil
	}
	a, b, ranged := strings.Cut(s, "-")
	if !ranged {
		b = a
	}
	x, errA := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	y, errB := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	if errA != nil || errB != nil || x == 0 || x > y {
		return 0, 0, fmt.Errorf("%q is not a range of ports (20000-20100)", s)
	}
	if y-x+1 > maxHopPorts {
		return 0, 0, fmt.Errorf("%q: more than %d ports", s, maxHopPorts)
	}
	return uint16(x), uint16(y), nil
}

// hasCertificate reports whether an inbound needs a certificate of the
// server's: TLS and QUIC always, CDN where it speaks TLS to the CDN.
func (in Inbound) hasCertificate() bool {
	switch in.Type {
	case InboundTLS, InboundQUIC:
		return true
	case InboundCDN:
		return in.Certificate != ""
	case InboundXHTTP:
		return in.Host == "" && !in.Plain || in.Certificate != ""
	}
	return false
}

// realityNames are the names clients of a reality inbound may ask for.
func (in Inbound) realityNames() []string {
	if len(in.ServerNames) > 0 {
		return in.ServerNames
	}
	if t, err := transport.ParseAddress(in.Target); err == nil {
		if _, isIP := t.IP(); !isIP {
			return []string{t.Host()}
		}
	}
	return nil
}

func (in Inbound) validate() error {
	if err := in.checkHosts(); err != nil {
		return err
	}
	if err := in.checkSpares(); err != nil {
		return err
	}
	if in.Listen != "" {
		if _, _, err := net.SplitHostPort(in.Listen); err != nil {
			return fmt.Errorf("listen: %v", err)
		}
	}
	if in.Type != InboundDNS && (in.Zone != "" || len(in.Resolvers) > 0 || in.Record != "" || in.Stealth || in.TwinMemoryMB != 0 || in.TwinMemoryClientMB != 0 || in.Direct != nil) {
		return errors.New("zone, resolvers, record, stealth, direct and twin_memory are for DNS")
	}
	if in.TwinMemoryMB < 0 || in.TwinMemoryMB > maxTwinMemoryMB || in.TwinMemoryClientMB < 0 || in.TwinMemoryClientMB > maxTwinMemoryMB {
		return fmt.Errorf("twin_memory_mb and twin_memory_client_mb: from 1 to %d", maxTwinMemoryMB)
	}
	if in.TwinMemoryMB > 0 && in.TwinMemoryClientMB > in.TwinMemoryMB {
		return errors.New("twin_memory_client_mb: no more than twin_memory_mb")
	}
	if in.Type != InboundReality && (in.Target != "" || len(in.ServerNames) > 0) {
		return errors.New("target and server_names are for reality")
	}
	if in.Type != InboundCDN && in.Type != InboundXHTTP && (in.Host != "" || in.Path != "") {
		return errors.New("host and path are for CDN and XHTTP")
	}
	if in.Type != InboundXHTTP && (in.Mode != "" || in.Plain || in.HTTP3 || len(in.HTTP3First) > 0) {
		return errors.New("mode, plain, http3 and http3_first are for XHTTP")
	}
	for i, first := range in.HTTP3First {
		if first != config.FormWhole && first != config.FormSTUN && first != config.FormDNS {
			return fmt.Errorf("http3_first: %q is not whole, stun or dns", first)
		}
		if slices.Contains(in.HTTP3First[:i], first) {
			return fmt.Errorf("http3_first: %q twice", first)
		}
	}
	if in.Plain && in.HTTP3 {
		return errors.New("http3 goes over QUIC, which has TLS; plain has none")
	}
	if in.Type != InboundSSH && in.Type != InboundWebRTC && in.User != "" {
		return errors.New("user is for SSH and WebRTC")
	}
	if in.Type != InboundSSH && in.Type != InboundWebRTC && in.Type != InboundTURN && in.Type != InboundScrambled && in.Secret != "" {
		return errors.New("secret is for SSH, WebRTC, TURN and scrambled ways")
	}
	if in.Type != InboundTURN && len(in.Peers) > 0 {
		return errors.New("peers are for TURN")
	}
	if in.Type != InboundWebRTC && len(in.Relays) > 0 {
		return errors.New("relays are for WebRTC")
	}
	if in.Type != InboundSSH && in.Banner != "" {
		return errors.New("banner is for SSH")
	}
	if in.Type != InboundSSH && (in.BlockAfter != 0 || in.BlockFor != 0) {
		return errors.New("block_after and block_for are for SSH")
	}
	if in.BlockAfter < -1 || in.BlockAfter > mostBlockAfter {
		return fmt.Errorf("block_after: 1 to %d wrong passwords, or -1 for never", mostBlockAfter)
	}
	if in.BlockFor < 0 || in.BlockFor > int(mostBlockFor/time.Second) {
		return fmt.Errorf("block_for: 1 to %d seconds", int(mostBlockFor/time.Second))
	}
	if in.DeviceConnections != 0 {
		switch {
		case in.Type == InboundTURN:
			return errors.New("device_connections is not for TURN")
		case in.DeviceConnections < leastDeviceConnections || in.DeviceConnections > mostDeviceConnections:
			return fmt.Errorf("device_connections: %d to %d, or 0 for any number", leastDeviceConnections, mostDeviceConnections)
		}
	}
	if in.Type != InboundQUIC && in.Type != InboundTURN && in.Ports != "" {
		return errors.New("ports are for QUIC and TURN")
	}
	if in.Type != InboundQUIC && in.Obfs != "" {
		return errors.New("obfs is for QUIC")
	}
	if len(in.Forms) > 0 && !in.overTLS() && in.Type != InboundQUIC && in.Type != InboundScrambled {
		return errors.New("forms are for the ways over TLS and QUIC, and scrambled ways")
	}
	if len(in.Clean) > 0 && !in.viaCDN() {
		return errors.New("clean is for the ways through a CDN (host)")
	}
	if len(in.Clean) > config.MaxCDNAddresses {
		return fmt.Errorf("clean: at most %d addresses", config.MaxCDNAddresses)
	}
	for _, a := range in.Clean {
		if err := config.CheckCDNAddress(a); err != nil {
			return fmt.Errorf("clean: %v", err)
		}
	}
	seen := map[string]bool{}
	for _, form := range in.Forms {
		switch {
		case in.Type == InboundQUIC:
			// Nothing first (whole), or a STUN request or a DNS query.
			if form != config.FormWhole && form != config.FormSTUN && form != config.FormDNS {
				return fmt.Errorf("forms: %q is not whole, stun or dns", form)
			}
		case in.Type == InboundScrambled:
			// All of it random (whole), or the first packet uneven.
			if form != config.FormWhole && form != config.FormUneven {
				return fmt.Errorf("forms: %q is not whole or uneven", form)
			}
		case form == config.FormECH:
			// The name goes encrypted: where a CDN takes it so.
			if !in.viaCDN() {
				return errors.New("forms: ech is for the ways through a CDN")
			}
		case hellos.InTwo(form):
		case form == config.FormDecoy, form == config.FormOOB:
			if in.Type == InboundReality {
				return fmt.Errorf("forms: %s is not for REALITY, whose name is another site's", form)
			}
		case form != config.FormWhole && form != config.FormPieces && form != config.FormSNI:
			return fmt.Errorf("forms: %q is not %s", form, strings.Join(hellos.Forms, ", "))
		}
		if seen[form] {
			return fmt.Errorf("forms: %q twice", form)
		}
		seen[form] = true
	}
	switch in.Type {
	case InboundTLS:
		if in.Name == "" && in.Address == "" {
			return errors.New("needs a name or an address that clients connect to")
		}
		if in.Name != "" && net.ParseIP(in.Name) != nil {
			return errors.New("name is the name asked for in the handshake, not an address (put that in address)")
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		switch in.Certificate {
		case "", CertSelf:
		case CertACME:
			if in.Name == "" {
				return errors.New("a certificate from Let's Encrypt needs the server's name")
			}
		default:
			if in.CertificateKey == "" {
				return errors.New("a certificate from a file needs certificate_key")
			}
		}
		if in.Decoy != "" {
			if _, err := transport.ParseAddress(in.Decoy); err != nil {
				return fmt.Errorf("decoy: %v", err)
			}
		}
		if _, err := carrier.ParseFingerprint(in.Fingerprint); err != nil {
			return err
		}
	case InboundDNS:
		if in.Address != "" || in.Name != "" || in.Certificate != "" || in.CertificateKey != "" || in.Decoy != "" || in.Fingerprint != "" {
			return errors.New("address, name, certificate, decoy and fingerprint are for TLS")
		}
		if _, err := dnswire.ParseZone(in.Zone); err != nil {
			return err
		}
		for _, r := range in.Resolvers {
			if _, err := carrier.ParseResolver(r); err != nil {
				return fmt.Errorf("resolvers: %v", err)
			}
		}
		if _, err := dnswire.RecordByName(in.Record); err != nil {
			return err
		}
	case InboundReality:
		if in.Name != "" || in.Certificate != "" || in.CertificateKey != "" || in.Decoy != "" {
			return errors.New("name, certificate and decoy are not for reality: the target answers whoever is not a client, with its own certificate")
		}
		t, err := transport.ParseAddress(in.Target)
		if err != nil || t.Port() == 0 {
			return errors.New("target: the real site, as host:port")
		}
		names := in.realityNames()
		if len(names) == 0 {
			return errors.New("server_names: the target is an address; name the site's names")
		}
		for _, n := range names {
			if n == "" || net.ParseIP(n) != nil || strings.ContainsAny(n, " /:") {
				return fmt.Errorf("server_names: %q is not a name", n)
			}
		}
		if in.Address == "" {
			return errors.New("needs the address clients connect to")
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		fp, err := carrier.ParseFingerprint(in.Fingerprint)
		if err != nil {
			return err
		}
		if fp == carrier.FingerprintGo {
			return errors.New("fingerprint: the handshake has to be a browser's")
		}
	case InboundCDN:
		if in.Name != "" {
			return errors.New("name is not for CDN: clients ask for host")
		}
		if in.Host == "" || net.ParseIP(in.Host) != nil || strings.ContainsAny(in.Host, " /:") {
			return errors.New("host: the name the CDN serves the server under")
		}
		if !strings.HasPrefix(in.Path, "/") || strings.ContainsAny(in.Path, " ?#") {
			return errors.New("path: the WebSocket's path, beginning with /")
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		if err := otherCertificate(in); err != nil {
			return err
		}
		if in.Decoy != "" {
			if _, err := transport.ParseAddress(in.Decoy); err != nil {
				return fmt.Errorf("decoy: %v", err)
			}
		}
		if _, err := carrier.ParseFingerprint(in.Fingerprint); err != nil {
			return err
		}
	case InboundQUIC:
		if in.Decoy != "" || in.Fingerprint != "" {
			return errors.New("decoy and fingerprint are not for QUIC")
		}
		if in.Name == "" && in.Address == "" {
			return errors.New("needs a name or an address that clients connect to")
		}
		if in.Name != "" && net.ParseIP(in.Name) != nil {
			return errors.New("name is the name asked for in the handshake, not an address (put that in address)")
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		if _, _, err := parsePorts(in.Ports); err != nil {
			return fmt.Errorf("ports: %v", err)
		}
		if err := otherCertificate(in); err != nil {
			return err
		}
	case InboundXHTTP:
		if !strings.HasPrefix(in.Path, "/") || len(in.Path) < 2 || strings.HasSuffix(in.Path, "/") || strings.ContainsAny(in.Path, " ?#") {
			return errors.New("path: the secret path, beginning with / (and not ending with one)")
		}
		switch in.Mode {
		case "", session.XHTTPPacketUp, session.XHTTPStreamUp:
		default:
			return fmt.Errorf("mode: want %s or %s", session.XHTTPPacketUp, session.XHTTPStreamUp)
		}
		switch {
		case in.Plain && in.Host != "":
			return errors.New("plain is for XHTTP to the server itself: clients reach a CDN over TLS (host)")
		case in.Plain:
			if in.Address == "" {
				return errors.New("needs the address clients connect to")
			}
			if in.Name != "" || in.Certificate != "" || in.CertificateKey != "" || in.Fingerprint != "" {
				return errors.New("name, certificate and fingerprint are for TLS, and plain has none")
			}
			if in.Mode == session.XHTTPStreamUp {
				return fmt.Errorf("mode: %s needs HTTP/2, which goes over TLS; plain sends %s", session.XHTTPStreamUp, session.XHTTPPacketUp)
			}
		case in.Host != "":
			if in.Name != "" {
				return errors.New("name is not for XHTTP through a CDN: clients ask for host")
			}
			if net.ParseIP(in.Host) != nil || strings.ContainsAny(in.Host, " /:") {
				return errors.New("host: the name the CDN serves the server under")
			}
			if err := otherCertificate(in); err != nil {
				return err
			}
		default:
			if in.Name == "" && in.Address == "" {
				return errors.New("needs a name or an address that clients connect to (or host, through a CDN)")
			}
			if in.Name != "" && net.ParseIP(in.Name) != nil {
				return errors.New("name is the name asked for in the handshake, not an address (put that in address)")
			}
			if err := otherCertificate(in); err != nil {
				return err
			}
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		if in.Decoy != "" {
			if _, err := transport.ParseAddress(in.Decoy); err != nil {
				return fmt.Errorf("decoy: %v", err)
			}
		}
		if _, err := carrier.ParseFingerprint(in.Fingerprint); err != nil {
			return err
		}
	case InboundSSH:
		if in.Name != "" || in.Certificate != "" || in.CertificateKey != "" || in.Decoy != "" || in.Fingerprint != "" {
			return errors.New("name, certificate, decoy and fingerprint are not for SSH")
		}
		if in.Address == "" {
			return errors.New("needs the address clients connect to")
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		if in.User == "" || strings.ContainsAny(in.User, " :@/") {
			return errors.New("user: the name clients sign in with")
		}
		if len(in.Secret) < 16 {
			return errors.New("secret: the password clients sign in with, 16 characters at least")
		}
		if in.Banner != "" && (!strings.HasPrefix(in.Banner, "SSH-2.0-") || len(in.Banner) > 200 || strings.ContainsAny(in.Banner, "\r\n")) {
			return errors.New("banner: what the server says it is, as SSH-2.0-OpenSSH_9.6")
		}
	case InboundScrambled:
		if in.Name != "" || in.Certificate != "" || in.CertificateKey != "" || in.Decoy != "" || in.Fingerprint != "" {
			return errors.New("name, certificate, decoy and fingerprint are not for a scrambled way")
		}
		if in.Listen == "" {
			return errors.New("listen: the port, which has no usual one")
		}
		if in.Address == "" {
			return errors.New("needs the address clients connect to")
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		if len(in.Secret) < session.ScrambledSecretLeast {
			return fmt.Errorf("secret: what the way is scrambled with, %d characters at least", session.ScrambledSecretLeast)
		}
	case InboundWebRTC:
		if in.Name != "" || in.Certificate != "" || in.CertificateKey != "" || in.Decoy != "" || in.Fingerprint != "" {
			return errors.New("name, certificate, decoy and fingerprint are not for WebRTC")
		}
		if in.Address == "" {
			return errors.New("needs the address clients send to")
		}
		if _, err := in.address(); err != nil {
			return fmt.Errorf("address: %v", err)
		}
		if err := (rtc.Credentials{Ufrag: in.User, Pwd: in.Secret}).Check(); err != nil {
			return fmt.Errorf("user and secret: %v", err)
		}
		for i, r := range in.Relays {
			if err := r.check(); err != nil {
				return fmt.Errorf("relays[%d]: %v", i, err)
			}
		}
	case InboundTURN:
		return in.checkTURN()
	default:
		return fmt.Errorf("unknown type %q (want %s, %s, %s, %s, %s, %s, %s, %s, %s or %s)", in.Type, InboundTLS, InboundReality, InboundCDN, InboundXHTTP, InboundQUIC, InboundSSH, InboundWebRTC, InboundScrambled, InboundTURN, InboundDNS)
	}
	return nil
}

// otherCertificate checks the certificate of an inbound other than TLS:
// one of the server's own or from files, not from Let's Encrypt.
func otherCertificate(in Inbound) error {
	switch in.Certificate {
	case "", CertSelf:
	case CertACME:
		return errors.New("a certificate from Let's Encrypt is for the TLS inbound alone")
	default:
		if in.CertificateKey == "" {
			return errors.New("a certificate from a file needs certificate_key")
		}
	}
	return nil
}

// address is where clients reach an inbound: for TLS and QUIC its address
// or name, for CDN its address or host; port 443 if none is given (for
// QUIC the port it listens on).
func (in Inbound) address() (transport.Address, error) {
	a := in.Address
	if a == "" {
		a = in.Name
		if in.viaCDN() {
			a = in.Host
		}
	}
	if _, _, err := net.SplitHostPort(a); err != nil {
		// Clients reach a CDN on 443, and the server itself on the port
		// it listens on.
		port := "443"
		if !in.viaCDN() {
			if _, p, err := net.SplitHostPort(in.listen()); err == nil && p != "" && p != "0" {
				port = p
			}
		}
		a = net.JoinHostPort(strings.Trim(a, "[]"), port)
	}
	return transport.ParseAddress(a)
}

// resolve gives a path in the file relative to its directory.
func resolve(dir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}

// Limits bound what one device holds of the server: with many users, the
// sockets a server has open are mostly those of its users' applications,
// one towards each destination.
type Limits struct {
	// Streams is how many of its applications' connections one connection
	// of a device to the server (a device has 1 to 4) may have open at
	// once: more are refused at once. 1024 if not given; -1, any number.
	Streams int `json:"streams,omitempty"`
	// IdleS is how many seconds a connection may go unused, either way,
	// before it is ended, its sockets with it. 300 if not given; -1,
	// never.
	IdleS int `json:"idle_s,omitempty"`
}

// DefaultIdle is how long a connection may go unused where the file says
// nothing: as Xray's default (connIdle).
const DefaultIdle = 5 * time.Minute

// idle is how long a connection may go unused; 0, for ever.
func (l Limits) idle() time.Duration {
	switch {
	case l.IdleS == 0:
		return DefaultIdle
	case l.IdleS < 0:
		return 0
	}
	return time.Duration(l.IdleS) * time.Second
}

// keyFile is the file of the server's key.
func (f *File) keyFile(dir string) string {
	if f.KeyFile == "" {
		return filepath.Join(dir, "server.key")
	}
	return resolve(dir, f.KeyFile)
}

func (f *File) statePath(dir string) string {
	if f.State == "" {
		return DefaultState
	}
	return resolve(dir, f.State)
}

// User returns the user named name.
func (f *File) User(name string) (User, bool) {
	i := slices.IndexFunc(f.Users, func(u User) bool { return u.Name == name })
	if i < 0 {
		return User{}, false
	}
	return f.Users[i], true
}

// ReadKey reads a private key written by FormatKey from a file.
func ReadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := noise.ParseKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// WayHost is another way to reach a way in: another address, or another
// name. For a way through a CDN, Name is another name the CDN serves the
// server under (a second domain, another CDN's), with clean addresses of
// its own; for the others, the name a TLS client asks for.
type WayHost struct {
	// Address is where clients connect: a name or an address, with a
	// port or without (then the way's: 443 through a CDN).
	Address string `json:"address,omitempty"`
	// Name is the name asked for (SNI and Host); the way's own if empty.
	Name  string   `json:"name,omitempty"`
	Clean []string `json:"clean,omitempty"`
	// Note is the operator's word on it.
	Note string `json:"note,omitempty"`
	Off  bool   `json:"off,omitempty"`
}

// MaxHosts is how many hosts a way may have.
const MaxHosts = 16

// checkHosts checks a way's hosts.
func (in Inbound) checkHosts() error {
	if len(in.Hosts) == 0 {
		return nil
	}
	switch in.Type {
	case InboundTURN, InboundDNS:
		return fmt.Errorf("hosts: not for %s ways", in.Type)
	}
	if len(in.Hosts) > MaxHosts {
		return fmt.Errorf("hosts: at most %d", MaxHosts)
	}
	for i, h := range in.Hosts {
		bad := func(format string, a ...any) error {
			return fmt.Errorf("hosts[%d]: %s", i, fmt.Sprintf(format, a...))
		}
		if h.Address == "" && h.Name == "" {
			return bad("an address or a name")
		}
		if h.Address != "" {
			host := h.Address
			if hh, port, err := net.SplitHostPort(h.Address); err == nil {
				if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
					return bad("address: the port is from 1 to 65535")
				}
				host = hh
			}
			if host == "" || strings.ContainsAny(host, " /") {
				return bad("address: a name or an address, with a port or not")
			}
		}
		if h.Name != "" {
			if strings.ContainsAny(h.Name, " /:") {
				return bad("name: a name, without a port")
			}
			if in.viaCDN() && net.ParseIP(h.Name) != nil {
				return bad("name: the name the CDN serves the server under, not an address")
			}
			if in.Type == InboundSSH || in.Type == InboundWebRTC || in.Type == InboundScrambled || in.Plain {
				return bad("name: not for this way, which asks for no name")
			}
		}
		if len(h.Clean) > 0 && !in.viaCDN() {
			return bad("clean: for ways through a CDN")
		}
		if len(h.Clean) > config.MaxCDNAddresses {
			return bad("clean: at most %d addresses", config.MaxCDNAddresses)
		}
		for _, a := range h.Clean {
			if err := config.CheckCDNAddress(a); err != nil {
				return bad("clean: %v", err)
			}
		}
		if len(h.Note) > 200 {
			return bad("note: at most 200 characters")
		}
	}
	return nil
}

// asHost is the way as reached through host h: its address, its name,
// its clean addresses.
func (in Inbound) asHost(h WayHost) Inbound {
	out := in
	out.Hosts = nil
	if h.Address != "" {
		out.Address = h.Address
	}
	if h.Name != "" {
		if in.viaCDN() {
			out.Host = h.Name
			if h.Address == "" {
				out.Address = ""
			}
		} else {
			out.Name = h.Name
		}
	}
	if in.viaCDN() {
		out.Clean = h.Clean
	}
	return out
}
