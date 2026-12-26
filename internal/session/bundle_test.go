// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/short"
	"github.com/iprodev/novracore/internal/transport"
)

// fewLearned is what is known of a network that stops each connection after so many
// packets, the session going over short ones, or not yet.
func fewLearned(packets int, short bool) limits.Learned {
	return limits.Learned{Short: short, Known: 1, Stops: []limits.Stop{{At: time.Now(), Carried: limits.Carried{Packets: packets, Bytes: uint64(packets) * 650, Lived: time.Second}}}}
}

// Where the network stops each connection after so much, a session goes over many short
// ones, and nothing waits for one that was stopped: from the start, and where it turns to
// them on its way, and back.
func TestASessionOverShortConnections(t *testing.T) {
	for _, tc := range []struct {
		name string
		from bool // from the start
	}{{"from the start", true}, {"on its way", false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := startEchoServer(t, true)
			w := newChokingWay(t, srv.addr)
			if tc.from {
				w.after.Store(70 << 10)
			}
			lim := limits.New(fewLearned(131, tc.from), nil, nil)
			env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }}
			tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
			stream, err := tn.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			asks := func(d time.Duration) (longest time.Duration) {
				for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
					longest = max(longest, askEcho(t, stream, 40<<10))
				}
				return longest
			}
			if !tc.from {
				asks(time.Second)
				if n := w.made.Load(); n != 1 {
					t.Fatalf("%d connections for a session over one", n)
				}
				if !lim.GoShort() {
					t.Fatal("it does not go over short ones")
				}
				time.Sleep(200 * time.Millisecond)
				w.after.Store(70 << 10)
			}
			if longest := asks(4 * time.Second); longest > 600*time.Millisecond {
				t.Errorf("an answer took %v", longest)
			}
			tn.mu.Lock()
			own := tn.lane0().own
			tn.mu.Unlock()
			if own == nil || own.bundle == nil {
				t.Fatal("the way is not made of short connections")
			}
			st := own.bundle.stats()
			t.Logf("%d connections, %+v", w.made.Load(), st)
			if st.Made < 20 || st.Stopped > 0 || st.Packets != 131 || st.Share < 30<<10 {
				t.Errorf("%+v", st)
			}
			if n := int(w.made.Load()); n > st.Made+short.Most+2 {
				t.Errorf("%d connections were made, and %d used", n, st.Made)
			}

			// The network stops them no more, and one is enough again.
			w.after.Store(0)
			lim.Opened(500)
			time.Sleep(300 * time.Millisecond)
			before := w.made.Load()
			asks(3 * time.Second)
			if n := w.made.Load() - before; n > 1 {
				t.Errorf("%d connections more, with one enough", n)
			}
		})
	}
}

// One in five of the connections hangs as it is made, as over a port of one that the network
// stopped: the others do not wait for those, nor does what is asked.
func TestTheOthersDoNotWaitForOneThatHangs(t *testing.T) {
	t.Parallel()
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	w.after.Store(70 << 10)
	lim := limits.New(fewLearned(131, true), nil, nil)
	env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }}
	tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	w.mute.Store(5)
	var longest time.Duration
	asked := 0
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		longest = max(longest, askEcho(t, stream, 40<<10))
		asked++
	}
	tn.mu.Lock()
	own := tn.lane0().own
	tn.mu.Unlock()
	st := own.bundle.stats()
	t.Logf("%d asked, the slowest answered after %v; %d connections, %+v", asked, longest.Round(time.Millisecond), w.made.Load(), st)
	if longest > 1500*time.Millisecond {
		t.Errorf("an answer took %v", longest)
	}
	if st.Stopped > 0 {
		t.Errorf("%d are taken for stopped by the network", st.Stopped)
	}
}
