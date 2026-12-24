// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp/places"
)

// filling is what the engine builds a chain with: the tunnel filled by server.
func filling(server string) transport.Env {
	lists := places.On(places.Lists{Fill: server}).Lists
	return transport.Env{Prove: true, WARP: func() transport.WARPWays { return transport.WARPWays{Lists: lists} }}
}

// Each exit to WARP has its tunnel filled as it comes up, by a server it asks
// through it, and says how much came. On one that carries nothing after the
// handshake nothing comes, though an answer is due; and of one that carries, but
// whose server does not fill it, nothing is said.
func TestATunnelToWARPIsFilled(t *testing.T) {
	key, encoded := masqueKey(t)
	private, public := testpeer.WireGuardKeys(t)
	overMASQUE := testpeer.StartMASQUE(t, &key.PublicKey)
	overWireGuard := testpeer.StartWireGuard(t, public, [3]byte{})
	for _, tc := range []struct {
		spec    transport.Spec
		options json.RawMessage
		silence func(bool)
	}{
		{WarpMASQUESpec, masqueOptionsFor(overMASQUE, encoded, nil), overMASQUE.Silence},
		{WarpMASQUEH2Spec, masqueOptionsFor(overMASQUE, encoded, overH2(overMASQUE, nil)), overMASQUE.Silence},
		{WarpWGSpec, wireGuardOptionsFor(overWireGuard, private, [3]byte{}), overWireGuard.Silence},
	} {
		t.Run(tc.spec.Name, func(t *testing.T) {
			// up brings the exit up, and returns how its filling stands once
			// done says that is enough, or two seconds later.
			up := func(server string, below transport.Stage, done func(p transport.Proof, ok bool) bool) (p transport.Proof, ok bool) {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				st, err := tc.spec.New(ctx, filling(server), below, tc.options)
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				if err := st.(transport.Warmer).Warm(ctx); err != nil {
					t.Fatal(err)
				}
				for began := time.Now(); time.Since(began) < 2*time.Second; time.Sleep(10 * time.Millisecond) {
					if p, ok = st.(transport.Prover).Proof(); done(p, ok) {
						break
					}
				}
				return p, ok
			}
			filled := func(p transport.Proof, ok bool) bool { return ok && p.Came >= p.Asked }
			p, ok := up(testpeer.FillInside, carrier.Direct{}, filled)
			if !filled(p, ok) || p.Asked != transport.ProofSize || p.RTT <= 0 || p.RTT > time.Second || p.Heard.Before(p.Made) || p.Gone {
				t.Errorf("filled: %+v, %v", p, ok)
			}
			// A server that is not there: not known.
			if p, ok := up("http://10.9.0.1:81", carrier.Direct{}, func(_ transport.Proof, ok bool) bool { return !ok }); ok {
				t.Errorf("with no server to fill it: %+v", p)
			}
			// Over a tunnel it is not filled.
			if p, ok := up(testpeer.FillInside, notTheNetwork{}, func(transport.Proof, bool) bool { return true }); ok {
				t.Errorf("over a tunnel: %+v", p)
			}
			tc.silence(true)
			defer tc.silence(false)
			p, ok = up(testpeer.FillInside, carrier.Direct{}, func(transport.Proof, bool) bool { return false })
			if !ok || p.Came != 0 || !p.Heard.Equal(p.Made) || !p.Due || p.Gone {
				t.Errorf("of a tunnel that carries nothing: %+v, %v", p, ok)
			}
		})
	}
}

// The server that fills a tunnel is asked where the resolvers inside say it is; the
// next tunnel asks it there at once, and elsewhere where it is no longer there.
func TestWhereTheServerIsIsRemembered(t *testing.T) {
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)
	const name = "fill.example.test"
	known := &names.Resolver{}
	env := filling(testpeer.FillNamed)
	env.Names = known
	fill := func() transport.Proof {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		st, err := WarpMASQUEH2Spec.New(ctx, env, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, nil)))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if err := st.(transport.Warmer).Warm(ctx); err != nil {
			t.Fatal(err)
		}
		for ; ; time.Sleep(10 * time.Millisecond) {
			p, ok := st.(transport.Prover).Proof()
			if ok && p.Came >= p.Asked {
				return p
			}
			if !ok || ctx.Err() != nil {
				t.Fatalf("not filled: %+v, %v", p, ok)
			}
		}
	}
	fill()
	if at := known.Last(name); !slices.Equal(at, []netip.Addr{testpeer.FillAt}) {
		t.Fatalf("it is remembered at %v", at)
	}
	fill()
	// Nothing is there: where it is now is asked.
	known.Learned(name, []netip.Addr{netip.MustParseAddr("162.159.36.1")})
	fill()
	if at := known.Last(name); !slices.Equal(at, []netip.Addr{testpeer.FillAt}) {
		t.Errorf("it is remembered at %v afterwards", at)
	}
}

// notTheNetwork is a stage that carries as the network does, and is a tunnel.
type notTheNetwork struct{ carrier.Direct }

func (notTheNetwork) Name() string { return "tunnel" }

// An endpoint whose tunnel is lost is opened a tunnel to again, until it is said
// that it is to be left: then the exit says that it is in trouble, and what is
// dialled through it fails at once.
func TestAnEndpointIsLeft(t *testing.T) {
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)
	lost := make(chan time.Duration, 8)
	env := filling(testpeer.FillInside)
	env.WARP = func() transport.WARPWays {
		n := 0
		return transport.WARPWays{Lists: places.Initial(), Lost: func(lived time.Duration) bool {
			n++
			lost <- lived
			return n == 2
		}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := WarpMASQUEH2Spec.New(ctx, env, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fetchInside(t, ctx, st)
	trouble := st.(transport.Troubler).Trouble()
	time.Sleep(100 * time.Millisecond)
	peer.DropConnections()
	if lived := <-lost; lived < 100*time.Millisecond || lived > 5*time.Second {
		t.Errorf("the first tunnel lived %v", lived)
	}
	for deadline := time.Now().Add(10 * time.Second); peer.OpenH2() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no tunnel was opened again")
		}
	}
	fetchInside(t, ctx, st)
	select {
	case <-trouble:
		t.Error("in trouble with the tunnel open again")
	default:
	}
	peer.DropConnections()
	select {
	case <-trouble:
	case <-ctx.Done():
		t.Fatal("not in trouble, the endpoint being left")
	}
	began := time.Now()
	if conn, err := st.(transport.StreamDialer).DialStream(ctx, mustAddress(t, "10.9.0.1:80")); err == nil {
		conn.Close()
		t.Error("a stream was opened through an endpoint that was left")
	} else if time.Since(began) > time.Second {
		t.Errorf("a stream failed after %v", time.Since(began))
	}
	time.Sleep(masqueRetry + 200*time.Millisecond)
	if n := peer.OpenH2(); n != 0 {
		t.Errorf("%d tunnels open to an endpoint that was left", n)
	}
}

func mustAddress(t *testing.T, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
