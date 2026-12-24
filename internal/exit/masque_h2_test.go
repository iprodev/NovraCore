// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// overH2 are the options that point the exit at the stand-in's HTTP/2 side.
func overH2(peer *testpeer.MASQUE, extra map[string]any) map[string]any {
	out := map[string]any{"endpoint": peer.EndpointH2}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func TestMASQUEH2Exit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	logged := &lockedBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("%d tunnels; the stage's log:\n%s", peer.Tunnels(), logged.String())
		}
	})
	env := transport.Env{Logger: slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	st, err := WarpMASQUEH2Spec.New(ctx, env, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st.Name() != "warp-masque-h2" || st.Capabilities() != transport.CapStream|transport.CapDatagram {
		t.Errorf("stage %s with capabilities %v", st.Name(), st.Capabilities())
	}
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		t.Fatalf("warming a tunnel that works: %v", err)
	}

	// Streams through the tunnel, both ways, and datagrams; with packets
	// from the endpoint framed either of the two ways.
	for _, prefixed := range []bool{false, true} {
		peer.Prefixed(prefixed)
		fetchInside(t, ctx, st)
		uploadInside(t, ctx, st)
		dst, _ := transport.ParseAddress("10.9.0.1:7")
		pc, err := st.(transport.PacketDialer).DialPacket(ctx, dst)
		if err != nil {
			t.Fatal(err)
		}
		pc.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2048)
		for _, msg := range []string{"ping", strings.Repeat("x", 1200)} {
			if _, err := pc.WriteTo([]byte(msg), nil); err != nil {
				t.Fatal(err)
			}
			n, _, err := pc.ReadFrom(buf)
			if err != nil || string(buf[:n]) != strings.ToUpper(msg) {
				t.Errorf("echo of %d bytes: %d bytes, %v", len(msg), n, err)
			}
		}
		pc.Close()
	}
	peer.Prefixed(false)

	// The request was what such an endpoint expects, under the name
	// WARP's client sends, and the addresses it assigns are noted.
	if wrong := peer.Wrong(); len(wrong) != 0 {
		t.Errorf("the endpoint objected: %v", wrong)
	}
	if names := peer.ServerNames(); len(names) != 1 || names[0] != masque.ServerName {
		t.Errorf("server names %v", names)
	}
	for _, want := range []string{`msg="the endpoint assigned addresses"`, "assigned=[10.9.0.2/32]", "component=warp-masque-h2"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log lacks %s:\n%s", want, logged.String())
		}
	}

	// The endpoint drops the connection; the tunnel comes back on its own.
	peer.DropConnections()
	deadline := time.Now().Add(15 * time.Second)
	for peer.Tunnels() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the tunnel was not opened again:\n%s", logged.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	fetchInside(t, ctx, st)
	uploadInside(t, ctx, st)
}

func TestMASQUEH2ExitRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	// An endpoint whose key is not pinned is not WARP.
	st, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, map[string]any{"pins": nil})))
	if err == nil {
		st.Close()
		t.Error("connected to an endpoint whose key is not pinned")
	} else if !errors.Is(err, masque.ErrUntrusted) || !strings.Contains(err.Error(), peer.Pin) || !strings.Contains(err.Error(), "exit warp-masque-h2: "+peer.EndpointH2) {
		t.Error(err)
	}
	if n := peer.Tunnels(); n != 0 || len(peer.Wrong()) != 0 {
		t.Errorf("after a refused handshake: %d tunnels, objections %v", n, peer.Wrong())
	}

	// A device the endpoint does not know is told so, once.
	_, stranger := masqueKey(t)
	st, err = WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, stranger, overH2(peer, nil)))
	var status masque.StatusError
	if err == nil {
		st.Close()
		t.Error("a device the endpoint does not know got a tunnel")
	} else if !errors.As(err, &status) || status != 403 {
		t.Errorf("error for an unknown device: %v", err)
	}
	if wrong := peer.Wrong(); len(wrong) != 1 {
		t.Errorf("the endpoint was asked %d times", len(wrong))
	}

	// Another server name, for networks that block the usual one.
	st, err = WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, map[string]any{"sni": "www.example.org"})))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if names := peer.ServerNames(); names[len(names)-1] != "www.example.org" {
		t.Errorf("server names %v", names)
	}

	// The HTTP/3 side of the endpoint is no place for this exit, nor
	// this side for the other: one wants a stream, the other datagrams.
	short, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if st, err := WarpMASQUESpec.New(short, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, nil))); err == nil {
		st.Close()
		t.Error("HTTP/3 to the HTTP/2 side connected")
	}

	// It needs a stream from the stage below, and nothing else.
	if _, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, datagramsOnly{}, masqueOptionsFor(peer, encoded, overH2(peer, nil))); err == nil || !strings.Contains(err.Error(), "carries no streams") {
		t.Errorf("built over a stage without streams: %v", err)
	}
	if spec := WarpMASQUEH2Spec; spec.Requires != transport.CapStream || spec.Provides != transport.CapStream|transport.CapDatagram || spec.Kind != transport.KindExit {
		t.Errorf("spec %+v", spec)
	}
}

// datagramsOnly is a stage that carries datagrams and nothing else.
type datagramsOnly struct{ carrier.Direct }

func (datagramsOnly) Capabilities() transport.Capability { return transport.CapDatagram }

func TestMASQUEH2ExitTriesAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	// An endpoint that resets the first requests for no reason gets
	// another.
	peer.CutShort(masqueAttempts - 1)
	st, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, nil)))
	if err != nil {
		t.Fatalf("after %d attempts cut short: %v", masqueAttempts-1, err)
	}
	fetchInside(t, ctx, st)
	st.Close()

	// One that keeps doing it is given up on.
	peer.CutShort(masqueAttempts)
	if st, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, overH2(peer, nil))); err == nil {
		st.Close()
		t.Errorf("a tunnel after %d attempts cut short", masqueAttempts)
	} else if !masque.TransientH2(err) {
		t.Errorf("gave up with %v", err)
	}
}

// One device serves all three exits: the one over HTTP/2 moves it like the
// one over HTTP/3 does.
func TestOneDeviceOverH2(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	w := testpeer.StartWARP(t)
	wg, mq := oneDevice(t, ctx, w)
	h2 := without(mq, "endpoint")
	h2["endpoint"] = w.MASQUE.EndpointH2

	// The device is on WireGuard: without its name the exit is turned
	// away, with it the exit has its key enrolled.
	before := len(w.Requests())
	var status masque.StatusError
	if err := through(t, ctx, WarpMASQUEH2Spec, without(h2, "device")); !errors.As(err, &status) {
		t.Errorf("HTTP/2 with the device on WireGuard, and no way to move it: %v", err)
	}
	if err := through(t, ctx, WarpMASQUEH2Spec, h2); err != nil {
		t.Fatalf("HTTP/2 with the device on WireGuard: %v", err)
	}
	if got := strings.Join(w.Requests()[before:], " "); got != "masque" || w.Tunnel() != "masque" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}
	// Both MASQUE exits have the one key, so the other needs nothing.
	if err := through(t, ctx, WarpMASQUESpec, mq); err != nil {
		t.Errorf("HTTP/3 after HTTP/2: %v", err)
	}
	if err := through(t, ctx, WarpMASQUEH2Spec, h2); err != nil {
		t.Errorf("HTTP/2 again: %v", err)
	}
	if got := strings.Join(w.Requests()[before:], " "); got != "masque" {
		t.Errorf("the API was asked %q", got)
	}
	// And WireGuard takes the device back.
	if err := through(t, ctx, WarpWGSpec, wg); err != nil || w.Tunnel() != "wireguard" {
		t.Errorf("WireGuard after HTTP/2: %v, with the device on %s", err, w.Tunnel())
	}

	// A stream that ends under the attempt is not the endpoint's word:
	// the API is not asked on the strength of it.
	before = len(w.Requests())
	gone := without(h2, "endpoint")
	gone["endpoint"] = closedPort(t)
	if err := through(t, ctx, WarpMASQUEH2Spec, gone); err == nil {
		t.Error("connected to a port nobody listens on")
	}
	if got := w.Requests()[before:]; len(got) != 0 {
		t.Errorf("the API was asked %v", got)
	}
}

// closedPort returns a TCP address on this host that nobody listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// censorByName stands between a client and addr as a censor that filters
// TLS by the server name does: a connection whose first bytes name the
// name in one piece gets nothing back, ever; any other is carried both
// ways. It reports the connections it stopped.
func censorByName(t *testing.T, addr, name string) (string, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	stopped := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				first := make([]byte, 16384)
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := c.Read(first)
				c.SetReadDeadline(time.Time{})
				if err != nil {
					return
				}
				if bytes.Contains(first[:n], []byte(name)) {
					mu.Lock()
					stopped++
					mu.Unlock()
					io.Copy(io.Discard, c) // a black hole
					return
				}
				up, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer up.Close()
				up.Write(first[:n])
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String(), func() int { mu.Lock(); defer mu.Unlock(); return stopped }
}

// The tunnel's ClientHello shows the name it asks for: a censor that stops
// connections by it lets one through that shows another, which the endpoint takes
// as well; or one in pieces, of which it reads the first.
func TestMASQUEH2PastACensorOfNames(t *testing.T) {
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)
	censored, stopped := censorByName(t, peer.EndpointH2, masque.ServerName)
	open := func(extra map[string]any) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		options := map[string]any{"endpoint": censored}
		for k, v := range extra {
			options[k] = v
		}
		st, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, options))
		if err != nil {
			return err
		}
		defer st.Close()
		return st.(transport.Warmer).Warm(ctx)
	}
	if err := open(map[string]any{"sni": "shown.example.test"}); err != nil {
		t.Fatalf("showing another name: %v", err)
	}
	if names := peer.ServerNames(); len(names) != 1 || names[0] != "shown.example.test" {
		t.Errorf("the endpoint was asked for %q", names)
	}
	if err := open(map[string]any{"fragment": map[string]any{"size": []int{4, 16}, "delay_ms": []int{0, 1}}}); err != nil {
		t.Fatalf("in pieces: %v", err)
	}
	if n := stopped(); n != 0 {
		t.Errorf("the censor stopped %d connections", n)
	}
	for _, whole := range []map[string]any{nil, {"fragment": false}} {
		if err := open(whole); err == nil || !strings.Contains(err.Error(), "did not answer in time") {
			t.Errorf("in one piece, past the censor: %v", err)
		}
	}
	if n := stopped(); n < 2 {
		t.Errorf("the censor stopped %d connections", n)
	}
	for _, bad := range []any{"yes", map[string]any{"size": []int{1}}, map[string]any{"size": []int{0, 10}}, map[string]any{"pieces": 3}} {
		if _, err := WarpMASQUEH2Spec.New(context.Background(), transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{"fragment": bad})); err == nil {
			t.Errorf("fragment %v was taken", bad)
		}
	}
	if _, err := WarpMASQUESpec.New(context.Background(), transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{"fragment": true})); err == nil {
		t.Error("the tunnel over HTTP/3 took a fragment")
	}
}

// At an endpoint's address over HTTP/2 there are machines that are none: a
// connection that comes to one is made again, at once, a few times, and nothing
// else is thought of it: the device is not moved, nor the API asked.
func TestMASQUEH2ComesElsewhere(t *testing.T) {
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)
	other := testpeer.StartMASQUE(t, &key.PublicKey)
	var asked atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer api.Close()
	// What is at the address: another machine for the first few connections,
	// or the next few, which has a key of its own.
	var next atomic.Int32
	front := func(first int32) (string, *atomic.Int32) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		n := new(atomic.Int32)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				to := peer.EndpointH2
				if n.Add(1) <= first || next.Add(-1) >= 0 {
					to = other.EndpointH2
				}
				go func() {
					defer c.Close()
					up, err := net.Dial("tcp", to)
					if err != nil {
						return
					}
					defer up.Close()
					go io.Copy(up, c)
					io.Copy(c, up)
				}()
			}
		}()
		return ln.Addr().String(), n
	}
	open := func(endpoint string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		st, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{
			"endpoint": endpoint, "device": map[string]any{"id": "d", "token": "t", "api": api.URL}}))
		if err != nil {
			return err
		}
		defer st.Close()
		return st.(transport.Warmer).Warm(ctx)
	}
	at, made := front(masqueOthers - 1)
	if err := open(at); err != nil || made.Load() != masqueOthers {
		t.Errorf("a machine with another key at first: %v, after %d connections", err, made.Load())
	}
	peer.BadRequests(masqueOthers - 1)
	at, made = front(0)
	if err := open(at); err != nil || made.Load() != masqueOthers {
		t.Errorf("a machine that says the request is bad at first: %v, after %d connections", err, made.Load())
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the API was asked %d times", n)
	}
	// So is one that is made in the place of a tunnel that was lost.
	next.Store(0)
	at, made = front(0)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := WarpMASQUEH2Spec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{"endpoint": at}))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	next.Store(masqueOthers - 1)
	peer.DropConnections()
	for began := time.Now(); made.Load() < 1+masqueOthers || peer.OpenH2() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Since(began) > masqueRetry+2*time.Second {
			t.Fatalf("not open again %v after it was lost, %d connections made", time.Since(began), made.Load())
		}
	}
	// Not for ever: then the API may know the key.
	at, _ = front(100)
	if err := open(at); !errors.Is(err, masque.ErrUntrusted) || asked.Load() == 0 {
		t.Errorf("only other machines: %v, the API asked %d times", err, asked.Load())
	}
}
