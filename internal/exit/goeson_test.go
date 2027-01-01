// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/warp"
)

// A network that lets most packets of a flow through, for no longer than lasts.
func stopsAfter(most int, lasts time.Duration) func(f *testpeer.Flow, up bool, b []byte) bool {
	return func(f *testpeer.Flow, _ bool, _ []byte) bool { return f.Packets < most && time.Since(f.Began) < lasts }
}

// found is the longest a tunnel is silent until it is found to be, and goes on: a
// question, and a port; and some for a machine that has much to do.
const found = silentFirst + silentAsked + silentPort + 500*time.Millisecond

// tunnels are the exits over UDP, each over a network with a rule.
var tunnels = []struct {
	name string
	// up makes the tunnel through a network with rule, and handshakes counts
	// those that the endpoint answered with a tunnel of its own.
	up func(t *testing.T, env transport.Env, rule func(*testpeer.Flow, bool, []byte) bool) (transport.Stage, *testpeer.Wire, func() int)
}{
	{"WireGuard", func(t *testing.T, env transport.Env, rule func(*testpeer.Flow, bool, []byte) bool) (transport.Stage, *testpeer.Wire, func() int) {
		return wireGuardOver(t, env, rule, "")
	}},
	{"WireGuard, the newer form", func(t *testing.T, env transport.Env, rule func(*testpeer.Flow, bool, []byte) bool) (transport.Stage, *testpeer.Wire, func() int) {
		return wireGuardOver(t, env, rule, warp.FormTagged)
	}},
	{"MASQUE", func(t *testing.T, env transport.Env, rule func(*testpeer.Flow, bool, []byte) bool) (transport.Stage, *testpeer.Wire, func() int) {
		key, encoded := masqueKey(t)
		peer := testpeer.StartMASQUE(t, &key.PublicKey)
		w := testpeer.Between(t, peer.Endpoint, rule)
		return stageOver(t, WarpMASQUESpec, env, masqueOptionsFor(peer, encoded, map[string]any{"endpoint": w.Addr})), w, peer.Tunnels
	}},
}

// answered counts the handshakes that an endpoint answered over w, in either form.
func answered(w *testpeer.Wire) (n int) {
	for _, p := range w.Packets() {
		if !p.Up && (p.B[0] == 2 || p.B[0] == 0xC2) {
			n++
		}
	}
	return n
}

func wireGuardOver(t *testing.T, env transport.Env, rule func(*testpeer.Flow, bool, []byte) bool, form string) (transport.Stage, *testpeer.Wire, func() int) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	w := testpeer.Between(t, peer.Endpoint, rule)
	options := withOption(withOption(wireGuardOptionsFor(peer, private, [3]byte{}), "endpoint", w.Addr), "dns", []string{"10.9.0.1"})
	if form != "" {
		options = withOption(options, "form", form)
	}
	return stageOver(t, WarpWGSpec, env, options), w, func() int { return answered(w) }
}

func stageOver(t *testing.T, spec transport.Spec, env transport.Env, options []byte) transport.Stage {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	st, err := spec.New(ctx, env, carrier.Direct{}, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		t.Fatal(err)
	}
	return st
}

// learning returns env with a log, which t tells where it fails, and what is learned of
// the ports.
func learning(t *testing.T) (transport.Env, *udpway.Limits, *lockedBuffer) {
	logged := &lockedBuffer{}
	log := slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the log:\n%s", logged.String())
		}
	})
	learned := udpway.NewLimits(udpway.Learned{}, log, nil).ManyTell().OwnFirst().OneAhead()
	return transport.Env{Logger: log, PortLimits: func() *udpway.Limits { return learned }}, learned, logged
}

// call sends so many words, one each every, to what answers inside, and returns how
// many were answered and for how long none was at the longest.
func call(t *testing.T, st transport.Stage, words int, every time.Duration) (answered int, silent time.Duration) {
	t.Helper()
	pc, err := st.(transport.PacketDialer).DialPacket(t.Context(), addressOf(t, "10.9.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	last := time.Now()
	wg.Go(func() {
		b := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(b); err != nil {
				silent = max(silent, time.Since(last))
				return
			}
			silent, last = max(silent, time.Since(last)), time.Now()
			answered++
		}
	})
	tick := time.NewTicker(every)
	defer tick.Stop()
	for i := range words {
		pc.WriteTo(fmt.Appendf(nil, "word %d", i), nil)
		<-tick.C
	}
	time.Sleep(100 * time.Millisecond)
	pc.Close()
	wg.Wait()
	return answered, silent
}

// Over a network that stops each flow without a word after some packets, or some
// seconds, the tunnel goes on: a call is silent for no longer than it takes to find that
// out, and what is downloaded arrives; and once that was learned each port is left before
// it is stopped.
func TestATunnelGoesOnFromAnotherPort(t *testing.T) {
	for _, net := range []struct {
		name  string
		most  int
		lasts time.Duration
		// words are the calls', one each 20 ms.
		words int
		// h3 is whether the tunnel over HTTP/3 is of any use there, which goes on from
		// one port to the next every two seconds at the most.
		h3 bool
	}{
		{"40 packets", 40, time.Hour, 200, false},
		{"4 seconds", 1 << 30, 4 * time.Second, 500, true},
	} {
		for _, tc := range tunnels {
			t.Run(net.name+", "+tc.name, func(t *testing.T) {
				t.Parallel()
				env, learned, _ := learning(t)
				st, w, handshakes := tc.up(t, env, stopsAfter(net.most, net.lasts))
				was := handshakes()

				answered, silent := call(t, st, net.words, 20*time.Millisecond)
				t.Logf("the first call: %d of %d words answered, silent for %v at the longest, over %d ports", answered, net.words, silent, w.Flows())
				if silent > found {
					t.Errorf("silent for %v at the longest", silent)
				}
				if l := learned.Learned(); l.After == 0 && l.Within == 0 {
					t.Errorf("nothing was learned: %+v", l)
				}
				if tc.name == "MASQUE" && !net.h3 {
					return
				}
				answered, silent = call(t, st, net.words, 20*time.Millisecond)
				t.Logf("the second: %d of %d words answered, silent for %v at the longest, over %d ports", answered, net.words, silent, w.Flows())
				if silent > 600*time.Millisecond || answered < net.words*9/10 {
					t.Errorf("once that was learned %d of %d words are answered, silent for %v at the longest", answered, net.words, silent)
				}

				began := time.Now()
				resp, err := insideClient(st).Get("http://10.9.0.1/__down?bytes=300000")
				if err != nil {
					t.Fatal(err)
				}
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || n != 300000 || resp.StatusCode != http.StatusOK {
					t.Errorf("%d bytes came, %v", n, err)
				}
				t.Logf("%d bytes in %v, over %d ports; %d handshakes more", n, time.Since(began), w.Flows(), handshakes()-was)
				if handshakes() != was {
					t.Errorf("%d handshakes more: the tunnel was made anew", handshakes()-was)
				}
			})
		}
	}
}

// A tunnel that is filled as it comes up is so over as many ports as that takes, where each lets
// enough through; where each lets less through one over WireGuard goes on all the same. Over
// HTTP/3, which stays on each for two seconds, that would bring next to nothing: it is left
// silent there, as it is until the engine finds that, and tries another way.
func TestATunnelIsFilledOverSeveralPorts(t *testing.T) {
	for _, net := range []struct {
		name string
		most int
	}{{"30 packets", 30}, {"80 packets", 80}} {
		for _, tc := range tunnels {
			t.Run(net.name+", "+tc.name, func(t *testing.T) {
				t.Parallel()
				env, _, _ := learning(t)
				fills := filling(testpeer.FillInside)
				env.Prove, env.WARP = true, fills.WARP
				st, w, _ := tc.up(t, env, stopsAfter(net.most, time.Hour))
				var p transport.Proof
				for began := time.Now(); time.Since(began) < 15*time.Second; time.Sleep(20 * time.Millisecond) {
					if p, _ = st.(transport.Prover).Proof(); p.Came >= p.Asked || time.Since(p.Heard) > 4*time.Second {
						break
					}
				}
				t.Logf("%d KB came in %v, over %d ports", p.Came>>10, p.Heard.Sub(p.Made).Round(10*time.Millisecond), w.Flows())
				switch filled := p.Came >= p.Asked; {
				case net.most >= portLittle && !filled:
					t.Errorf("it is not filled, over %d ports", w.Flows())
				case net.most < portLittle && (tc.name == "MASQUE") != (w.Flows() == 1):
					t.Errorf("it went over %d ports", w.Flows())
				}
			})
		}
	}
}

// A download with nothing beside it, for which the device sends nothing but what says how much
// came, goes on too where the network stops what it comes over in its midst: the far end sends
// again what was lost, each time twice as late, and that finds the tunnel on another port.
func TestADownloadAloneGoesOn(t *testing.T) {
	for _, tc := range tunnels {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, _, _ := learning(t)
			st, w, handshakes := tc.up(t, env, stopsAfter(250, time.Hour))
			was := handshakes()
			bytes := 3_000_000
			if tc.name == "MASQUE" {
				bytes = 800_000 // which stays on each port for two seconds at the least
			}
			began := time.Now()
			resp, err := insideClient(st).Get(fmt.Sprintf("http://10.9.0.1/__down?bytes=%d", bytes))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, got, still, last := make([]byte, 1<<16), 0, time.Duration(0), time.Now()
			for {
				n, err := resp.Body.Read(b)
				got, still, last = got+n, max(still, time.Since(last)), time.Now()
				if err != nil {
					break
				}
			}
			t.Logf("%d bytes in %v, still for %v at the longest, over %d ports", got, time.Since(began).Round(10*time.Millisecond), still.Round(10*time.Millisecond), w.Flows())
			// (Three seconds mostly: what is lost goes again after 0.2, 0.6, 1.4 and 3 s, and then 6.)
			if most := 10 * time.Second; got != bytes || still > most {
				t.Errorf("%d of %d bytes came, and none for %v at the longest, want no more than %v", got, bytes, still, most)
			}
			if handshakes() != was {
				t.Errorf("%d handshakes more: the tunnel was made anew", handshakes()-was)
			}
		})
	}
}

// isHandshake reports whether b begins a tunnel over WireGuard, in either form, and isData
// whether it is of one that is up.
func isHandshake(b []byte) bool { return b[0] == 1 || b[0] == 0xC1 }
func isData(b []byte) bool      { return (b[0] == 4 || b[0] == 0xC4) && len(b) >= 32 }

// An endpoint that does not know the tunnel by what comes from another port, tag or not, is
// greeted there; and once that was seen no port is left before it is stopped, as each time
// would cost as much.
func TestATunnelIsGreetedOnAnotherPort(t *testing.T) {
	for _, tc := range tunnels[:2] {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, learned, _ := learning(t)
			st, w, handshakes := tc.up(t, env, func(f *testpeer.Flow, up bool, b []byte) bool {
				if up && isHandshake(b) {
					f.Note = true
				}
				return time.Since(f.Began) < 4*time.Second && !(up && isData(b) && f.Note == nil)
			})
			_, silent := call(t, st, 1200, 20*time.Millisecond)
			t.Logf("silent for %v at the longest, over %d ports, with %d handshakes; learned %+v", silent, w.Flows(), handshakes(), learned.Learned())
			if silent > found+silentPort {
				t.Errorf("silent for %v at the longest", silent)
			}
			if l := learned.Learned(); l.After != 0 || l.Within != 0 || !l.Stays.After(time.Now()) {
				t.Errorf("ports are left before they are stopped still: %+v", l)
			}
		})
	}
}

// Where the answer to a handshake was lost, which the endpoint takes but once, another is
// begun soon, and not after the five seconds that the library waits.
func TestAnotherHandshakeWhereOneIsLost(t *testing.T) {
	for _, tc := range tunnels[:2] {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, _, _ := learning(t)
			st, w, _ := tc.up(t, env, func(f *testpeer.Flow, up bool, b []byte) bool {
				if up && isHandshake(b) {
					f.Note = true
				}
				switch {
				case f.Number == 1:
					return f.Packets < 60
				case up && isData(b) && f.Note == nil:
					return false
				}
				return up || f.Number > 2
			})
			_, silent := call(t, st, 400, 20*time.Millisecond)
			t.Logf("silent for %v at the longest, over %d ports", silent, w.Flows())
			if most := found + greetAnew + 2*silentPort; silent > most {
				t.Errorf("silent for %v at the longest, want no more than %v", silent, most)
			}
		})
	}
}

// Where the network is healthy the tunnel stays on one port, and asks nothing of its own;
// and where nothing goes into it nothing goes over the network.
func TestAHealthyTunnelIsLeftAlone(t *testing.T) {
	for _, tc := range tunnels {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, learned, logged := learning(t)
			st, w, _ := tc.up(t, env, nil)
			if answered, silent := call(t, st, 200, 20*time.Millisecond); answered != 200 || silent > 500*time.Millisecond {
				t.Errorf("%d of 200 words were answered, silent for %v at the longest", answered, silent)
			}
			fetchInside(t, t.Context(), st)
			time.Sleep(time.Second)
			before := len(w.Packets())
			time.Sleep(3 * time.Second)
			if n := len(w.Packets()) - before; n != 0 {
				t.Errorf("%d packets went though nothing went into the tunnel", n)
			}
			if l := learned.Learned(); w.Flows() != 1 || l.After+int(l.Within) != 0 {
				t.Errorf("over %d ports; learned %+v", w.Flows(), l)
			}
			st.Close()
			if want := "ports=1 \"silent times\"=0 \"longest silence\"=0s"; !strings.Contains(logged.String(), want) {
				t.Errorf("the log does not say %s", want)
			}
		})
	}
}

// Where nothing comes from whatever port, as where the network is gone, ports are tried for
// some seconds, and then no more until something goes into the tunnel; which goes on once the
// network is back.
func TestWhereNothingComesFromAnyPort(t *testing.T) {
	for _, tc := range tunnels {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gone atomic.Bool
			env, _, _ := learning(t)
			st, w, _ := tc.up(t, env, func(*testpeer.Flow, bool, []byte) bool { return !gone.Load() })
			pc, err := st.(transport.PacketDialer).DialPacket(t.Context(), addressOf(t, "10.9.0.1:7"))
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			word := func(wait time.Duration) bool {
				pc.SetDeadline(time.Now().Add(wait))
				pc.WriteTo([]byte("word"), nil)
				_, _, err := pc.ReadFrom(make([]byte, 100))
				pc.SetDeadline(time.Time{})
				return err == nil
			}
			if !word(time.Second) {
				t.Fatal("no answer")
			}

			gone.Store(true)
			began, moving := time.Now(), time.Duration(0)
			pc.WriteTo([]byte("word"), nil)
			most := silentFirst + silentAsked + portsSoon*silentPort + portsLate*portSlower*silentPort
			for time.Since(began) < most+500*time.Millisecond {
				if st.(transport.Mover).Moving() {
					moving += 10 * time.Millisecond
				}
				time.Sleep(10 * time.Millisecond)
			}
			if d := moving - portsDoubt*silentPort; d < -300*time.Millisecond || d > 300*time.Millisecond {
				t.Errorf("for %v it was not known whether the tunnel was stopped, want the time of %d ports", moving, portsDoubt)
			}
			flows := w.Flows()
			// And one for the tunnel that is to come in the place of the one over HTTP/3.
			if want := 1 + portsSoon + portsLate; flows < want-1 || flows > want+1 {
				t.Errorf("%d ports, want %d", flows, want)
			}
			time.Sleep(3 * time.Second)
			if n := w.Flows() - flows; n != 0 {
				t.Errorf("%d ports more once it was given up", n)
			}

			gone.Store(false)
			began = time.Now()
			for !word(500*time.Millisecond) && time.Since(began) < 6*time.Second {
			}
			t.Logf("%v after the network was back something comes", time.Since(began))
			if time.Since(began) > 1500*time.Millisecond {
				t.Errorf("no answer for %v once the network was back", time.Since(began))
			}
		})
	}
}

// What waited while the device slept waits from when it woke.
func TestSilentSinceItWoke(t *testing.T) {
	stack, err := netstack.New([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	g := newGoesOn(&path{}, stack, nil, func() time.Duration { return 0 }, slog.New(slog.DiscardHandler))
	if since := g.since(time.Now()); !since.IsZero() {
		t.Errorf("nothing went, and it is silent since %v", since)
	}
	conn, err := stack.DialContext(t.Context(), "udp", "10.9.0.1:7")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("word"))
	went := time.Now()
	if _, err := stack.ReadPacket(make([]byte, 2000)); err != nil {
		t.Fatal(err)
	}
	if d := g.since(time.Now()).Sub(went); d < 0 || d > 100*time.Millisecond {
		t.Errorf("silent since %v after the word went", d)
	}
	time.Sleep(200 * time.Millisecond)
	awake.Pretend(10 * time.Minute)
	defer awake.Pretend(0)
	if d := g.since(time.Now()).Sub(went); d < 200*time.Millisecond {
		t.Errorf("silent since %v after the word went, and the device woke later", d)
	}
}
