// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v4"

	"github.com/iprodev/novracore/internal/session"
)

// TURNPort is where a TURN way listens unless told: TURN's own port.
const TURNPort = 3478

// Relay is a TURN relay a WebRTC way can be reached through: links give
// its users a way through it beside the way straight to the server. It is
// one of: this server's own TURN way (Own); URLs with credentials of
// their own (Username, Credential), as a TURN service gives them; URLs
// and a secret each user's credentials are made with (TURN REST, as
// coturn's static-auth-secret and another Novra server's TURN way take
// them); or a Cloudflare Realtime TURN key (CloudflareKey and
// CloudflareToken), with which each user's credentials are asked of
// Cloudflare.
type Relay struct {
	Own             bool     `json:"own,omitempty"`
	URLs            []string `json:"urls,omitempty"`
	Username        string   `json:"username,omitempty"`
	Credential      string   `json:"credential,omitempty"`
	Secret          string   `json:"secret,omitempty"`
	CloudflareKey   string   `json:"cloudflare_key,omitempty"`
	CloudflareToken string   `json:"cloudflare_token,omitempty"`
}

// check checks a relay's settings.
func (r Relay) check() error {
	kinds := 0
	for _, on := range []bool{r.Own, r.Username != "" || r.Credential != "", r.Secret != "", r.CloudflareKey != "" || r.CloudflareToken != ""} {
		if on {
			kinds++
		}
	}
	if kinds != 1 {
		return errors.New("a relay is this server's own TURN way (own), or URLs with a username and credential, or URLs with a secret, or a Cloudflare key and token")
	}
	switch {
	case r.Own:
		if len(r.URLs) > 0 {
			return errors.New("this server's own TURN way has its URLs already")
		}
	case r.CloudflareKey != "" || r.CloudflareToken != "":
		if r.CloudflareKey == "" || r.CloudflareToken == "" {
			return errors.New("a Cloudflare relay needs the TURN key's id and its API token")
		}
	default:
		if len(r.URLs) == 0 {
			return errors.New("a relay needs its URLs (turn:host:3478?transport=udp, turns:host:443?transport=tcp)")
		}
		if r.Username != "" && r.Credential == "" || r.Username == "" && r.Credential != "" {
			return errors.New("a relay's username and credential go together")
		}
	}
	for _, u := range r.URLs {
		if !strings.HasPrefix(u, "turn:") && !strings.HasPrefix(u, "turns:") {
			return fmt.Errorf("%q is not a TURN URL (turn: or turns:)", u)
		}
	}
	return nil
}

// turnSockets are a TURN way's sockets: UDP and TCP on one port.
func (in Inbound) turnSockets() []string {
	return []string{"udp " + in.listen(), "tcp " + in.listen()}
}

// relayURLs are the URLs of a TURN way, as clients reach it: over UDP,
// then over TCP.
func (in Inbound) relayURLs() ([]string, error) {
	a, err := in.address()
	if err != nil {
		return nil, err
	}
	return []string{"turn:" + a.String() + "?transport=udp", "turn:" + a.String() + "?transport=tcp"}, nil
}

// turnCredentials are a user's credentials for a relay with secret, as
// TURN REST makes them: the name is when they end and the user's name,
// the password its HMAC.
func turnCredentials(secret, user string, until time.Time) (string, string, error) {
	d := time.Until(until)
	if d < time.Hour {
		d = time.Hour
	}
	return turn.GenerateLongTermTURNRESTCredentials(secret, user, d)
}

// relayUntil is how long a user's credentials for a relay last: as long
// as the user, at most a year.
func relayUntil(u *User) time.Time {
	until := time.Now().Add(365 * 24 * time.Hour)
	if u != nil {
		if exp, err := ParseExpires(u.Expires); err == nil && !exp.IsZero() && exp.Before(until) {
			until = exp
		}
	}
	return until
}

// relaysOf are the relays of a WebRTC way, as its link gives them to
// user u (nil: a keyless link): with credentials of the user's own where
// they are made. A relay that cannot be had is left out, and said so.
func relaysOf(f *File, in Inbound, u *User, log *slog.Logger) [][]session.Relay {
	name := "novra"
	if u != nil {
		name = u.Name
	}
	until := relayUntil(u)
	var out [][]session.Relay
	for _, r := range in.Relays {
		switch {
		case r.Own:
			var own []session.Relay
			for _, t := range f.Inbounds {
				if t.Type != InboundTURN || t.Disabled {
					continue
				}
				urls, err := t.relayURLs()
				if err != nil {
					continue
				}
				user, pass, err := turnCredentials(t.Secret, name, until)
				if err != nil {
					continue
				}
				own = append(own, session.Relay{URLs: urls, Username: user, Credential: pass})
			}
			if len(own) > 0 {
				out = append(out, own)
			}
		case r.Secret != "":
			user, pass, err := turnCredentials(r.Secret, name, until)
			if err != nil {
				continue
			}
			out = append(out, []session.Relay{{URLs: r.URLs, Username: user, Credential: pass}})
		case r.CloudflareKey != "":
			rs, err := cloudflareRelays(r.CloudflareKey, r.CloudflareToken, name, until)
			if err != nil {
				if log != nil {
					log.Warn("Cloudflare gave no TURN credentials: the way through it is left out of the link", "err", err)
				}
				continue
			}
			out = append(out, rs)
		default:
			out = append(out, []session.Relay{{URLs: r.URLs, Username: r.Username, Credential: r.Credential}})
		}
	}
	return out
}

// cloudflareAPI is where Cloudflare's TURN credentials are asked for.
var cloudflareAPI = "https://rtc.live.cloudflare.com/v1/turn/keys/"

// cloudflareCache keeps the credentials Cloudflare gave, by key and user,
// for a day: a link asked for again gives the same.
var cloudflareCache = struct {
	sync.Mutex
	by map[string]cloudflareEntry
}{by: map[string]cloudflareEntry{}}

type cloudflareEntry struct {
	relays []session.Relay
	at     time.Time
	until  time.Time
}

// cloudflareRelays asks Cloudflare for a user's TURN credentials, lasting
// until until: its TURN URLs (not STUN's), UDP first, then TLS on 443.
func cloudflareRelays(key, token, user string, until time.Time) ([]session.Relay, error) {
	ck := key + "\x00" + user
	cloudflareCache.Lock()
	e, ok := cloudflareCache.by[ck]
	cloudflareCache.Unlock()
	if ok && time.Since(e.at) < 24*time.Hour && !e.until.Before(until.Add(-48*time.Hour)) {
		return e.relays, nil
	}
	ttl := int(time.Until(until) / time.Second)
	if ttl < 3600 {
		ttl = 3600
	}
	body, _ := json.Marshal(map[string]any{"ttl": ttl, "customIdentifier": user})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cloudflareAPI+key+"/credentials/generate-ice-servers", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Cloudflare answered %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var got struct {
		ICEServers json.RawMessage `json:"iceServers"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return nil, fmt.Errorf("Cloudflare's answer: %v", err)
	}
	// One server, or several.
	var servers []struct {
		URLs       json.RawMessage `json:"urls"`
		Username   string          `json:"username"`
		Credential string          `json:"credential"`
	}
	if json.Unmarshal(got.ICEServers, &servers) != nil {
		var one struct {
			URLs       json.RawMessage `json:"urls"`
			Username   string          `json:"username"`
			Credential string          `json:"credential"`
		}
		if err := json.Unmarshal(got.ICEServers, &one); err != nil {
			return nil, fmt.Errorf("Cloudflare's answer: %v", err)
		}
		servers = append(servers, one)
	}
	var relays []session.Relay
	for _, s := range servers {
		var urls []string
		if json.Unmarshal(s.URLs, &urls) != nil {
			var u string
			json.Unmarshal(s.URLs, &u)
			urls = []string{u}
		}
		var turns []string
		for _, u := range urls {
			if strings.HasPrefix(u, "turn:") || strings.HasPrefix(u, "turns:") {
				turns = append(turns, u)
			}
		}
		if len(turns) > 0 && s.Username != "" {
			relays = append(relays, session.Relay{URLs: orderRelayURLs(turns), Username: s.Username, Credential: s.Credential})
		}
	}
	if len(relays) == 0 {
		return nil, errors.New("Cloudflare gave no TURN server")
	}
	cloudflareCache.Lock()
	cloudflareCache.by[ck] = cloudflareEntry{relays: relays, at: time.Now(), until: until}
	cloudflareCache.Unlock()
	return relays, nil
}

// orderRelayURLs puts a relay's URLs in the order a client tries them:
// UDP, then TLS on 443 (as HTTPS goes), then the rest as they were.
func orderRelayURLs(urls []string) []string {
	rank := func(u string) int {
		switch {
		case strings.HasPrefix(u, "turn:") && !strings.Contains(u, "transport=tcp"):
			return 0
		case strings.HasPrefix(u, "turns:") && strings.Contains(u, ":443"):
			return 1
		}
		return 2
	}
	out := append([]string(nil), urls...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && rank(out[j]) < rank(out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// turnInbound is a TURN relay (pion's) on one port, over UDP and TCP, for
// the WebRTC ways that name it: this server's, or another's. It takes the
// credentials made with the way's secret, and relays only to this
// machine's own addresses and the peers the way names.
type turnInbound struct {
	server *turn.Server
}

func newTURNInbound(in Inbound, f *File, pc net.PacketConn, ln net.Listener, log *slog.Logger) (*turnInbound, error) {
	a, err := in.address()
	if err != nil {
		return nil, err
	}
	relayIP := net.IPv4zero
	if ip, ok := a.IP(); ok {
		relayIP = ip.AsSlice()
	} else if ips, err := net.LookupIP(a.Host()); err == nil && len(ips) > 0 {
		relayIP = ips[0]
	}
	allowed := peersOf(in, f)
	permit := func(_ net.Addr, peer net.IP) bool {
		ip, ok := netip.AddrFromSlice(peer)
		if !ok {
			return false
		}
		ip = ip.Unmap()
		for _, p := range allowed {
			if p.Contains(ip) {
				return true
			}
		}
		log.Debug("a relay to a peer not allowed", "peer", ip.String())
		return false
	}
	gen := func() turn.RelayAddressGenerator {
		first, last, _ := parseRelayPorts(in.Ports)
		if first != 0 {
			return &turn.RelayAddressGeneratorPortRange{RelayAddress: relayIP, Address: "0.0.0.0", MinPort: first, MaxPort: last}
		}
		return &turn.RelayAddressGeneratorStatic{RelayAddress: relayIP, Address: "0.0.0.0"}
	}
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelDisabled
	s, err := turn.NewServer(turn.ServerConfig{
		Realm:             a.Host(),
		AuthHandler:       turn.LongTermTURNRESTAuthHandler(in.Secret, nil),
		LoggerFactory:     lf,
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: pc, RelayAddressGenerator: gen(), PermissionHandler: permit}},
		ListenerConfigs:   []turn.ListenerConfig{{Listener: ln, RelayAddressGenerator: gen(), PermissionHandler: permit}},
	})
	if err != nil {
		return nil, err
	}
	return &turnInbound{server: s}, nil
}

// peersOf are where a TURN way may relay to: this machine's own public
// addresses, the addresses the file and its WebRTC ways are reached at,
// and the peers the way names.
func peersOf(in Inbound, f *File) []netip.Prefix {
	var out []netip.Prefix
	add := func(ip netip.Addr) {
		if ip.IsValid() {
			out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				ip := p.Addr().Unmap()
				// Not the loopback, nor a private network's: only what
				// the way names reaches there.
				if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
					add(ip)
				}
			}
		}
	}
	resolve := func(host string) {
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			add(ip)
			return
		}
		if ips, err := net.LookupIP(host); err == nil {
			for _, ip := range ips {
				if a, ok := netip.AddrFromSlice(ip); ok {
					add(a)
				}
			}
		}
	}
	if f.Address != "" {
		resolve(f.Address)
	}
	for _, w := range f.Inbounds {
		if w.Type == InboundWebRTC {
			if a, err := w.address(); err == nil {
				resolve(a.Host())
			}
		}
	}
	for _, p := range in.Peers {
		if pf, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pf.Masked())
		} else if ip, err := netip.ParseAddr(p); err == nil {
			add(ip)
		} else {
			resolve(p)
		}
	}
	return out
}

// parseRelayPorts reads a TURN way's range of relay ports, "first-last".
func parseRelayPorts(s string) (first, last uint16, err error) {
	if s == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("%q is not a range of ports (49152-65535)", s)
	}
	x, errA := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	y, errB := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	if errA != nil || errB != nil || x == 0 || x > y || y-x < 15 {
		return 0, 0, fmt.Errorf("%q is not a range of ports, 16 at least (49152-65535)", s)
	}
	return uint16(x), uint16(y), nil
}

// checkTURN checks a TURN way.
func (in Inbound) checkTURN() error {
	if in.Name != "" || in.Certificate != "" || in.CertificateKey != "" || in.Decoy != "" || in.Fingerprint != "" {
		return errors.New("name, certificate, decoy and fingerprint are not for TURN")
	}
	if in.Address == "" {
		return errors.New("needs the address clients reach the relay at")
	}
	if _, err := in.address(); err != nil {
		return fmt.Errorf("address: %v", err)
	}
	if len(in.Secret) < 16 {
		return errors.New("secret: what users' credentials are made with, 16 characters at least")
	}
	if _, _, err := parseRelayPorts(in.Ports); err != nil {
		return fmt.Errorf("ports: %v", err)
	}
	for _, p := range in.Peers {
		if _, err := netip.ParsePrefix(p); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(p); err == nil {
			continue
		}
		if strings.ContainsAny(p, " /:") || p == "" {
			return fmt.Errorf("peers: %q is not an address, a network or a name", p)
		}
	}
	return nil
}
