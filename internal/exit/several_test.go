// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// fakeTunnel is a tunnel of a test: what is sent is noted, what is put in
// comes out, and it can be lost.
type fakeTunnel struct {
	mu   sync.Mutex
	sent [][]byte
	in   chan []byte
	gone chan struct{}
	once sync.Once
}

func newFakeTunnel() *fakeTunnel {
	return &fakeTunnel{in: make(chan []byte, 16), gone: make(chan struct{})}
}

func (f *fakeTunnel) Send(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, append([]byte(nil), p...))
	return nil
}

func (f *fakeTunnel) Receive(ctx context.Context) ([]byte, error) {
	select {
	case p := <-f.in:
		return p, nil
	case <-f.gone:
		return nil, errors.New("lost")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakeTunnel) Close() error {
	f.once.Do(func() { close(f.gone) })
	return nil
}

func (f *fakeTunnel) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

// tcpPacket is an IPv4 TCP packet between two addresses and ports.
func tcpPacket(src, dst byte, sport, dport uint16) []byte {
	p := make([]byte, 40)
	p[0], p[9] = 0x45, 6
	copy(p[12:16], []byte{10, 0, 0, src})
	copy(p[16:20], []byte{10, 0, 0, dst})
	p[20], p[21], p[22], p[23] = byte(sport>>8), byte(sport), byte(dport>>8), byte(dport)
	return p
}

func TestSeveral(t *testing.T) {
	ctx := context.Background()
	a, b, c := newFakeTunnel(), newFakeTunnel(), newFakeTunnel()
	s := newSeveral(a, slog.New(slog.DiscardHandler))
	defer s.Close()
	s.add(b)
	s.add(c)

	// The packets of a flow go into one tunnel; flows go into all.
	for port := range uint16(64) {
		for range 3 {
			if err := s.Send(tcpPacket(2, 1, 40000+port, 443)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, f := range []*fakeTunnel{a, b, c} {
		if f.count() == 0 || f.count()%3 != 0 {
			t.Errorf("tunnel %d took %d packets", i, f.count())
		}
	}
	if flowOf(tcpPacket(2, 1, 40000, 443)) != flowOf(tcpPacket(2, 1, 40000, 443)) || flowOf(tcpPacket(2, 1, 40000, 443)) == flowOf(tcpPacket(2, 1, 40001, 443)) {
		t.Error("flows are not told apart by their ports")
	}
	if flowOf([]byte{0x45}) != 0 || flowOf(nil) != 0 {
		t.Error("a packet that cannot be read is not of flow 0")
	}

	// What comes back through any of them is taken.
	b.in <- []byte("from b")
	c.in <- []byte("from c")
	got := map[string]bool{}
	for range 2 {
		p, err := s.Receive(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got[string(p)] = true
	}
	if !got["from b"] || !got["from c"] {
		t.Errorf("received %v", got)
	}

	// One lost: the others take its flows.
	b.Close()
	deadline := time.Now().Add(5 * time.Second)
	for s.count() != 2 {
		if time.Now().After(deadline) {
			t.Fatal("the lost tunnel is still counted")
		}
		time.Sleep(time.Millisecond)
	}
	before := b.count()
	for port := range uint16(64) {
		s.Send(tcpPacket(2, 1, 40000+port, 443))
	}
	if b.count() != before || a.count()+c.count() != 64*3-before+64 {
		t.Errorf("after one was lost: %d, %d, %d", a.count(), b.count(), c.count())
	}

	// All lost: the whole is.
	a.Close()
	c.Close()
	if _, err := s.Receive(ctx); err == nil {
		t.Error("received from a tunnel whose connections were all lost")
	}
	if err := s.Send(tcpPacket(2, 1, 1, 2)); err == nil {
		t.Error("sent into a tunnel whose connections were all lost")
	}
	extra := newFakeTunnel()
	if s.add(extra) {
		t.Error("a tunnel was added to one that was lost")
	}
	select {
	case <-extra.gone:
	default:
		t.Error("what could not be added was not closed")
	}
}

// fetchMany fetches from the server inside over several connections at
// once, each a flow of its own.
func fetchMany(t *testing.T, ctx context.Context, st transport.Stage, n int) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := insideClient(st)
			client.Transport.(*http.Transport).DisableKeepAlives = true
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://10.9.0.1/", nil)
			resp, err := client.Do(req)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			var body bytes.Buffer
			body.ReadFrom(resp.Body)
			if body.String() != testpeer.Body {
				errs <- errors.New("not the body")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestMASQUEH2OverSeveralConnections(t *testing.T) {
	pause, watch := spreadPause, spreadWatch
	spreadPause, spreadWatch = 50*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { spreadPause, spreadWatch = pause, watch })
	for _, one := range []bool{false, true} {
		name := "an endpoint that keeps several"
		if one {
			name = "an endpoint that keeps one session for a key"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			key, encoded := masqueKey(t)
			peer := testpeer.StartMASQUE(t, &key.PublicKey)
			peer.OneSession(one)
			logged := &lockedBuffer{}
			env := transport.Env{Logger: slog.New(slog.NewTextHandler(logged, nil))}
			st, err := WarpMASQUEH2Spec.New(ctx, env, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, map[string]any{"connections": 3})))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			want := 3
			if one {
				want = 1
			}
			deadline := time.Now().Add(20 * time.Second)
			for {
				done := peer.OpenH2() == want && strings.Count(logged.String(), "one more connection") == want-1
				if one {
					done = strings.Contains(logged.String(), "keeps one at a time")
				}
				if done {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d tunnels open\n%s", peer.OpenH2(), logged.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
			fetchMany(t, ctx, st, 8)
			uploadInside(t, ctx, st)
			if got := peer.OpenH2(); got != want {
				t.Errorf("%d tunnels open, not %d\n%s", got, want, logged.String())
			}
			if one && peer.Tunnels() != 2 {
				t.Errorf("%d tunnels were opened: more were tried after the endpoint ended one", peer.Tunnels())
			}
		})
	}
}

func TestConnectionsOption(t *testing.T) {
	ctx := context.Background()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)
	for _, n := range []int{-1, 9} {
		if _, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, map[string]any{"connections": n}))); !errors.Is(err, transport.ErrBadOptions) {
			t.Errorf("%d connections: %v", n, err)
		}
	}
	if _, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{"connections": 2})); !errors.Is(err, transport.ErrBadOptions) {
		t.Errorf("several connections over HTTP/3: %v", err)
	}
}

// An endpoint that keeps one session for a key ends the tunnel there is as
// the next is asked for, before that one is there: the whole is not lost
// meanwhile, unless the next cannot be opened.
func TestSeveralWhileOneOpens(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, b := newFakeTunnel(), newFakeTunnel()
	s := newSeveral(a, slog.New(slog.DiscardHandler))
	defer s.Close()
	if !s.begin() {
		t.Fatal("no tunnel may be opened to join")
	}
	a.Close()
	for s.count() != 0 {
		time.Sleep(time.Millisecond)
	}
	if s.over() {
		t.Fatal("the whole was lost while one was being opened")
	}
	if !s.end(b) {
		t.Fatal("the one opened was not taken")
	}
	b.in <- []byte("from b")
	if p, err := s.Receive(ctx); err != nil || string(p) != "from b" {
		t.Errorf("received %q, %v", p, err)
	}

	// The next could not be opened, and the last is lost: that is the end.
	s.begin()
	b.Close()
	for s.count() != 0 {
		time.Sleep(time.Millisecond)
	}
	s.end(nil)
	if _, err := s.Receive(ctx); err == nil || ctx.Err() != nil {
		t.Errorf("after the last was lost and none opened: %v", err)
	}
}
