// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"reflect"
	"testing"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
)

// hintMemory is a Memory that keeps hints, as the store does.
type hintMemory struct {
	hints  map[string]relay.Hints
	places map[string]relay.Place
}

func (m *hintMemory) Recall(profile, network string) string         { return "" }
func (m *hintMemory) Remember(profile, network, chain string) error { return nil }
func (m *hintMemory) RememberHints(peer string, h relay.Hints) error {
	m.hints[peer] = h
	return nil
}
func (m *hintMemory) RecallHints(peer string) (relay.Hints, bool) {
	h, ok := m.hints[peer]
	return h, ok
}
func (m *hintMemory) RememberPlace(network string, p relay.Place) error {
	m.places[network] = p
	return nil
}
func (m *hintMemory) RecallPlace(network string) (relay.Place, bool) {
	p, ok := m.places[network]
	return p, ok
}

// A server's ways are tried in the order they did on the network the
// device is on: on a mobile network by its codes, else by the provider and
// the country it is in; the chain remembered still first; ways nothing is
// known of in the link's order, before those that failed there.
func TestOrderByHints(t *testing.T) {
	chains := []config.Chain{
		novraChain(t, "tls", map[string]any{"server": "s.example.org:443"}),
		novraChain(t, "reality", map[string]any{"server": "s.example.org:8443", "name": "www.example.com"}),
		novraChain(t, "quic", map[string]any{"server": "s.example.org:443"}),
		novraChain(t, "xhttp", map[string]any{"server": "s.example.org:2053"}),
		novraChain(t, "noise-kcp", nil),
	}
	peer := chains[0].Peer()
	did := func(way string, port, ok, failed, ms int) relay.WayDid {
		return relay.WayDid{Way: way, Port: port, OK: ok, Failed: failed, MS: ms}
	}
	m := &hintMemory{hints: map[string]relay.Hints{peer: {
		You: relay.Place{Country: "IR"},
		Networks: map[string][]relay.WayDid{
			"432-35":  {did("quic", 443, 9, 1, 300), did("reality", 8443, 5, 0, 500), did("tls", 443, 0, 6, 0)},
			"AS58224": {did("xhttp", 2053, 4, 0, 700), did("quic", 443, 0, 2, 0)}, // quic: too few tries
			"IR":      {did("reality", 8443, 3, 1, 400), did("tls", 443, 1, 9, 0)},
		},
	}}, places: map[string]relay.Place{"net-home": {Country: "IR", ASN: 58224}}}
	e := &Engine{cfg: Config{Memory: m}}

	for _, c := range []struct {
		name, network, remembered string
		want                      []int
	}{
		// Irancell: quic 10/12, reality 6/7, tls 1/8; xhttp and dns unknown.
		{"on a mobile network", "mobile 432-35", "", []int{1, 2, 3, 4, 0}},
		{"remembered first", "mobile 432-35", chains[0].Digest(), []int{0, 1, 2, 3, 4}},
		// At home: xhttp by the provider; reality and tls by the country.
		{"at home", "net-home", "", []int{3, 1, 2, 4, 0}},
		// A network not seen: the country the server saw last.
		{"somewhere new", "net-new", "", []int{1, 2, 3, 4, 0}},
	} {
		got := orderWith(chains, c.remembered, e.hintsFor(chains, c.network))
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	// Without hints, the link's order.
	if got := orderWith(chains, "", (&Engine{cfg: Config{Memory: &hintMemory{hints: map[string]relay.Hints{}, places: map[string]relay.Place{}}}}).hintsFor(chains, "x")); !reflect.DeepEqual(got, []int{0, 1, 2, 3, 4}) {
		t.Errorf("without hints: %v", got)
	}
	// A way turned off stays out.
	off := append([]config.Chain(nil), chains...)
	off[2].Off = true
	if got := orderWith(off, "", e.hintsFor(off, "mobile 432-35")); !reflect.DeepEqual(got, []int{1, 3, 4, 0}) {
		t.Errorf("with quic off: %v", got)
	}
}
