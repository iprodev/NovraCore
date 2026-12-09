// SPDX-License-Identifier: AGPL-3.0-or-later

package warp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

// Probing does not get in the way of the tunnel that follows: the same
// device connects right after it was used to probe.
func TestTunnelAfterProbe(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	p := &warp.Prober{PrivateKey: private, PeerPublicKey: peer.Public}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := p.Probe(ctx, netip.MustParseAddrPort(peer.Endpoint)); err != nil {
		t.Fatal(err)
	}
	// Not within the 20 ms in which a responder ignores a second
	// handshake; a person takes longer between two commands.
	time.Sleep(2 * warp.ProbeInterval)

	options, _ := json.Marshal(map[string]any{
		"private_key":     base64.StdEncoding.EncodeToString(private),
		"peer_public_key": base64.StdEncoding.EncodeToString(peer.Public),
		"endpoint":        peer.Endpoint,
		"addresses":       []string{"10.9.0.2"},
	})
	st, err := exit.WarpWGSpec.New(ctx, transport.Env{}, carrier.Direct{}, options)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Well under the five seconds after which WireGuard tries again: the
	// first handshake of the tunnel must be the one accepted.
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		t.Fatalf("tunnel after a probe: %v", err)
	}
}
