// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/ingress"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

// zone answers as a resolver that knows a few names, and counts what it
// was asked.
type zone struct {
	names map[string][]netip.Addr
	fail  bool
	asked atomic.Int32
}

func (z *zone) Exchange(_ context.Context, query []byte) ([]byte, time.Duration, error) {
	z.asked.Add(1)
	if z.fail {
		return nil, 0, errors.New("no answer")
	}
	var q dnsmessage.Message
	if err := q.Unpack(query); err != nil {
		return nil, 0, err
	}
	question := q.Questions[0]
	r := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
	for _, a := range z.names[question.Name.String()] {
		h := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
		switch {
		case a.Is4() && question.Type == dnsmessage.TypeA:
			h.Type = dnsmessage.TypeA
			r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
		case a.Is6() && question.Type == dnsmessage.TypeAAAA:
			h.Type = dnsmessage.TypeAAAA
			r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	b, err := r.Pack()
	return b, time.Millisecond, err
}

func (z *zone) Close() error { return nil }

// A name is looked up through the resolvers, the next asked where one does
// not answer, and what was found is kept.
func TestLookups(t *testing.T) {
	broken := &zone{fail: true}
	good := &zone{names: map[string][]netip.Addr{"near.test.": {netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7")}}}
	l := &lookups{clients: []carrierClient{broken, good}}
	got, err := l.resolve(context.Background(), "near.test")
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, netip.Addr.Compare)
	if len(got) != 2 || got[0].String() != "198.51.100.7" || got[1].String() != "2001:db8::7" {
		t.Errorf("found %v", got)
	}
	asked := good.asked.Load()
	if _, err := l.resolve(context.Background(), "near.test"); err != nil || good.asked.Load() != asked {
		t.Errorf("what was found was not kept: %v, %d questions", err, good.asked.Load())
	}
	if got, err := l.resolve(context.Background(), "far.test"); err != nil || len(got) != 0 {
		t.Errorf("a name with no addresses: %v, %v", got, err)
	}
	if _, err := (&lookups{clients: []carrierClient{broken}}).resolve(context.Background(), "near.test"); err == nil {
		t.Error("nothing answered, and no error")
	}
}

// The tunnel device's dialer routes by what the application speaks, and
// a router with a domain strategy by the addresses a name has.
func TestRoutedBySniffAndLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rules, err := router.New(router.Config{
		DomainStrategy: router.IPIfNonMatch,
		Rules: []router.Rule{
			{Protocol: []string{"bittorrent"}, Action: router.Block},
			{IP: []string{"198.51.100.0/24"}, Action: router.Block},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	near := &zone{names: map[string][]netip.Addr{"near.test.": {netip.MustParseAddr("198.51.100.7")}}}
	l := &lookups{clients: []carrierClient{near}}
	var counted routeCounters
	dial := tunDialer{routed: &routed{router: rules.WithResolver(l.resolve), tunnel: newOutbound(), log: slog.New(slog.DiscardHandler), c: &counted}}
	if !dial.Sniffs() {
		t.Error("rules about protocols, and nothing is looked at")
	}
	peer, _ := transport.ParseAddress("203.0.113.5:6881")
	if _, err := dial.DialStream(ctx, peer, ingress.Seen{Protocol: "bittorrent"}); transport.CodeOf(err) != transport.DialNotAllowed {
		t.Errorf("bittorrent: %v", err)
	}
	if _, err := dial.DialPacket(ctx, peer, ingress.Seen{Protocol: "bittorrent"}); transport.CodeOf(err) != transport.DialNotAllowed {
		t.Errorf("bittorrent over UDP: %v", err)
	}
	if _, err := dial.DialStream(ctx, peer, ingress.Seen{Protocol: "tls"}); transport.CodeOf(err) != transport.DialNetworkUnreachable {
		t.Errorf("tls, left to the tunnel, without one: %v", err)
	}
	named, _ := transport.ParseAddress("near.test:443")
	if _, err := dial.routed.DialStream(ctx, named); transport.CodeOf(err) != transport.DialNotAllowed {
		t.Errorf("a name whose address the rules refuse: %v", err)
	}
	if counted.blocked.Load() != 3 {
		t.Errorf("blocked %d", counted.blocked.Load())
	}
}

// With IPv4 only, the device's dialer refuses IPv6 destinations, IPv4
// ones mapped into IPv6 aside, before the rules are asked.
func TestIPv4OnlyRefusesIPv6(t *testing.T) {
	var counted routeCounters
	dial := tunDialer{routed: &routed{tunnel: newOutbound(), log: slog.New(slog.DiscardHandler), c: &counted}, noIPv6: true}
	for dst, refused := range map[string]bool{
		"[2001:db8::1]:443":    true,
		"[::ffff:1.2.3.4]:443": false,
		"1.2.3.4:443":          false,
		"example.com:443":      false,
	} {
		a, err := transport.ParseAddress(dst)
		if err != nil {
			t.Fatal(err)
		}
		if got := dial.v6(a); got != refused {
			t.Errorf("%s: refused %v, want %v", dst, got, refused)
		}
	}
	v6, _ := transport.ParseAddress("[2001:db8::1]:443")
	if _, err := dial.DialStream(context.Background(), v6, ingress.Seen{}); !errors.Is(err, errNoIPv6) {
		t.Errorf("a stream: %v", err)
	}
	if _, err := dial.DialPacket(context.Background(), v6, ingress.Seen{}); !errors.Is(err, errNoIPv6) {
		t.Errorf("datagrams: %v", err)
	}
	dial.noIPv6 = false
	if dial.v6(v6) {
		t.Errorf("refused without IPv4 only")
	}
}
