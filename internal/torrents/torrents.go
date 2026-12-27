// SPDX-License-Identifier: AGPL-3.0-or-later

// Package torrents recognizes BitTorrent as it goes through a server, for the rules
// of its routing that have it go nowhere.
//
// What an application sends first says what it speaks: a peer's handshake, a
// request to a tracker, a message of the DHT, the opening of a uTP connection
// (router.Torrent, router.DatagramProtocol). It is looked at as it goes by. A
// destination is reached as without this, nothing waits, and a connection that is
// something else is not touched; one that is BitTorrent's, and that the rules refuse
// as such, is broken off before any of it reached the far side.
//
// A torrent client that is broken off tries the same peer another way: over uTP,
// over TCP, and with a handshake that is encrypted (MSE) and looks like nothing.
// So an address and port that BitTorrent was spoken to is not reached at all for
// the same device, over TCP or UDP, for a while: whatever is there is a peer. And
// where a client learns of no peers it has nobody to try: trackers and the DHT
// are what it asks, and the public trackers that are asked over HTTPS are known by
// name.
//
// What gets through is a client that begins with the encrypted handshake, to a
// peer it heard of from a tracker over HTTPS that is not known.
package torrents

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// peersFor is how long an address that BitTorrent was spoken to is not reached.
	peersFor = 30 * time.Minute
	// most is how many such addresses are kept of one device, and mostOfAll of all
	// together: some 10 MB.
	most      = 4096
	mostOfAll = 65536
	// datagrams is how many of a flow's first datagrams are looked at.
	datagrams = 4
	// said is how often a line of the log says that a user's torrents are refused.
	said = 10 * time.Minute
)

// ErrRefused is why a connection of BitTorrent's was refused or broken off.
var ErrRefused = errors.New("the routing blocks BitTorrent")

// Blocks reports whether BitTorrent goes nowhere: to dst, over network ("tcp" or
// "udp"), where it asks for name there ("" where it gives none).
type Blocks func(ctx context.Context, network string, dst transport.Address, name string) bool

// A Guard recognizes BitTorrent, and refuses it where the rules of the day do (By).
type Guard struct {
	// Who names the user and the device a stream is of, "" for one that is not known.
	who func(ctx context.Context) (user, device string)
	// tracker reports whether a name is a public tracker's; nil for none known.
	tracker func(name string) bool
	log     *logsum.Folder
	now     func() time.Time

	mu    sync.Mutex
	peers map[string]map[netip.AddrPort]time.Time // by device; until when
	kept  int                                     // how many they are together
	// looked is when those that are over were dropped last.
	looked time.Time
}

// New returns a Guard. who names the user and the device a stream is of; tracker
// reports whether a name is a public tracker's.
func New(who func(ctx context.Context) (user, device string), tracker func(name string) bool, log *slog.Logger) *Guard {
	return &Guard{
		who: who, tracker: tracker, now: time.Now, peers: map[string]map[netip.AddrPort]time.Time{},
		log: logsum.New(log, slog.LevelInfo, "torrents were refused", said),
	}
}

// By returns the guard with the rules it goes by. What it knows of peers it has from
// the guard, and it outlives a change of the rules.
func (g *Guard) By(blocks Blocks) *Rules { return &Rules{g, blocks} }

// Rules is a Guard with the rules it goes by (relay.Guard).
type Rules struct {
	*Guard
	blocks Blocks
}

// Reach returns ErrRefused for a destination that is known to be BitTorrent's
// before anything is sent to it: a public tracker's name, or an address the same
// device spoke BitTorrent to a short while ago.
func (g *Rules) Reach(ctx context.Context, network string, dst transport.Address) error {
	at, isPeer := peerOf(dst)
	if !isPeer {
		if g.tracker != nil && g.tracker(dst.Host()) && g.blocks(ctx, network, dst, "") {
			return g.refuse(ctx, "a tracker, by its name")
		}
		return nil
	}
	if !g.knows(ctx, at) || !g.blocks(ctx, network, dst, "") {
		return nil
	}
	g.remember(ctx, dst)
	return g.refuse(ctx, "a peer, once more")
}

// knows reports whether the device ctx is of spoke BitTorrent to an address.
func (g *Guard) knows(ctx context.Context, at netip.AddrPort) bool {
	_, key := g.of(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	until, known := g.peers[key][at]
	if known && !g.now().Before(until) {
		g.drop(key, at)
		known = false
	}
	return known
}

// First returns what is shown the bytes an application sends first to dst, as they
// go by, and returns ErrRefused for those of BitTorrent. more reports that it wants
// to be shown the next as well. Over UDP it is shown a datagram at a time.
func (g *Rules) First(ctx context.Context, network string, dst transport.Address) func(p []byte) (more bool, err error) {
	if network == "udp" {
		seen := 0
		return func(d []byte) (bool, error) {
			seen++
			switch router.DatagramProtocol(d) {
			case "bittorrent":
				if !g.blocks(ctx, network, dst, "") {
					return false, nil
				}
				g.remember(ctx, dst)
				return false, g.refuse(ctx, "a peer, a tracker or the DHT, over UDP")
			case "quic":
				return false, nil
			}
			return seen < datagrams, nil
		}
	}
	var kept []byte
	return func(p []byte) (bool, error) {
		first := p
		if len(kept) > 0 {
			kept = append(kept, p...)
			first = kept
		}
		is, more := router.Torrent(first)
		if is {
			what, name := "a peer, over TCP", ""
			if first[0] == 'G' {
				what = "a tracker, over HTTP"
				name, _ = router.Name(first)
			}
			if !g.blocks(ctx, network, dst, name) {
				return false, nil
			}
			if first[0] != 'G' {
				g.remember(ctx, dst)
			}
			return false, g.refuse(ctx, what)
		}
		if g.tracker != nil && len(first) > 0 && first[0] == 22 {
			name, cut := router.Name(first)
			if name != "" && g.tracker(name) && g.blocks(ctx, network, dst, name) {
				return false, g.refuse(ctx, "a tracker, over HTTPS")
			}
			more = cut
		}
		if more && len(kept) == 0 {
			kept = append(kept, p...) // p is the caller's, and used again
		}
		return more, nil
	}
}

// refuse says in the log that a torrent was refused, and returns ErrRefused.
func (g *Guard) refuse(ctx context.Context, what string) error {
	user, _ := g.of(ctx)
	g.log.Add(user, "user", user, "what", what)
	return ErrRefused
}

// remember keeps that dst was spoken BitTorrent to by the device ctx is of.
func (g *Guard) remember(ctx context.Context, dst transport.Address) {
	at, ok := peerOf(dst)
	if !ok {
		return
	}
	_, key := g.of(ctx)
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, known := g.peers[key][at]; !known {
		g.forget(now, peersFor/3)
		if len(g.peers[key]) >= most || g.kept >= mostOfAll {
			g.forget(now, time.Minute)
		}
		if len(g.peers[key]) >= most || g.kept >= mostOfAll {
			for a := range g.peers[key] { // any of its own makes room
				g.drop(key, a)
				break
			}
		}
		if g.kept >= mostOfAll {
			return
		}
		if g.peers[key] == nil {
			g.peers[key] = map[netip.AddrPort]time.Time{}
		}
		g.kept++
	}
	g.peers[key][at] = now.Add(peersFor)
}

// drop forgets one address of a device's. Called with g.mu held.
func (g *Guard) drop(key string, at netip.AddrPort) {
	delete(g.peers[key], at)
	g.kept--
	if len(g.peers[key]) == 0 {
		delete(g.peers, key)
	}
}

// forget drops all that is over, if that was not done for so long. Called with g.mu
// held.
func (g *Guard) forget(now time.Time, after time.Duration) {
	if now.Before(g.looked.Add(after)) {
		return
	}
	g.looked = now
	for key, m := range g.peers {
		for a, until := range m {
			if !now.Before(until) {
				g.drop(key, a)
			}
		}
	}
}

// of returns the user ctx is of, and what their device is kept under.
func (g *Guard) of(ctx context.Context) (user, key string) {
	if g.who == nil {
		return "", ""
	}
	user, device := g.who(ctx)
	return user, user + "\x00" + device
}

// peerOf is dst as an address and a port, false where it is a name.
func peerOf(dst transport.Address) (netip.AddrPort, bool) {
	ip, ok := dst.IP()
	return netip.AddrPortFrom(ip.Unmap(), dst.Port()), ok
}
