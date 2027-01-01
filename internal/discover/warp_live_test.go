// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
)

// What comes with Novra of where WARP is looked for, against WARP itself, from where
// nothing is stopped (.github/workflows/ech.yml, by hand): which endpoints present a
// key that is known, showing which names, on which ports, after a call's first
// packets and without; where the registration API answers; and what fills a tunnel.
// No device is registered, and none is named.
func TestLiveWARP(t *testing.T) {
	if os.Getenv("NOVRA_WARP_LIVE") == "" {
		t.Skip("asks WARP itself: NOVRA_WARP_LIVE=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	lists := places.Initial()
	six := sockmark.HasIPv6(ctx)
	t.Logf("IPv6 of its own: %v", six)
	of := func(stage, endpoint string) WARP {
		w, err := WARPOf(config.Chain{Exit: config.Stage{Type: stage, Options: []byte(fmt.Sprintf(`{"endpoint":%q}`, endpoint))}, Carrier: config.Stage{Type: "direct"}})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	// ask asks all of ways, and says how they answered, by what of gives for each.
	ask := func(w WARP, ways []Way, of func(Way) string) map[string]int {
		var mu sync.Mutex
		var wg sync.WaitGroup
		n, keys, good := map[string]int{}, map[string]int{}, map[string]int{}
		var order []string
		for _, way := range ways {
			time.Sleep(warp.ProbeInterval)
			wg.Go(func() {
				_, err := w.Probe(ctx, way, 5*time.Second)
				mu.Lock()
				defer mu.Unlock()
				k := of(way)
				if n[k]++; !slices.Contains(order, k) {
					order = append(order, k)
				}
				switch {
				case err == nil:
					good[k]++
				case errors.Is(err, masque.ErrUntrusted):
					keys[k]++
				}
			})
		}
		wg.Wait()
		slices.Sort(order)
		for _, k := range order {
			t.Logf("  %-60s %3d of %3d with a key that is known, %d with another", k, good[k], n[k], keys[k])
		}
		return good
	}

	t.Log("HTTP/2, by range, showing the first name:")
	h2 := of(exit.WarpMASQUEH2Name, "162.159.198.2:443")
	var ways []Way
	for _, e := range lists.HTTP2.Endpoints(90, six) {
		ways = append(ways, Way{Endpoint: e, Hello: Hello{Name: lists.Names[0]}})
	}
	inRange := func(way Way) string {
		bits := 24
		if way.Endpoint.Addr().Is6() {
			bits = 48
		}
		p, _ := way.Endpoint.Addr().Prefix(bits)
		return p.String()
	}
	ask(h2, ways, inRange)
	t.Log("HTTP/2, one endpoint asked in each way a flow may begin, six times:")
	ways = nil
	for _, h := range h2.Hellos(lists.Names) {
		for range 6 {
			ways = append(ways, Way{Endpoint: h2.Way.Endpoint, Hello: h})
		}
	}
	if good := ask(h2, ways, func(way Way) string { return way.Hello.String() }); len(good) < len(lists.Names) {
		t.Errorf("not every name got an answer: %v", good)
	}
	t.Log("HTTP/2, one connection each to one endpoint, without making others in its place:")
	untrusted := 0
	for range 24 {
		c, err := sockmark.Dialer().DialContext(ctx, "tcp", h2.Way.Endpoint.String())
		if err != nil {
			t.Log("  ", err)
			continue
		}
		if _, err = masque.ProbeH2(ctx, c, masque.Config{ServerName: lists.Names[0], Pins: h2.pins}); errors.Is(err, masque.ErrUntrusted) {
			untrusted++
		} else if err != nil {
			t.Log("  ", err)
		}
	}
	t.Logf("  %d of 24 came to a machine with another key", untrusted)

	t.Log("HTTP/3, each endpoint and port, after a call's first packets:")
	h3 := of(exit.WarpMASQUEName, "162.159.198.1:443")
	ways = nil
	for _, e := range lists.HTTP3.Endpoints(64, six) {
		ways = append(ways, Way{Endpoint: e, Hello: Hello{Noise: warp.CallNoise}})
	}
	ask(h3, ways, func(way Way) string { return way.Endpoint.Addr().String() })
	ask(h3, ways, func(way Way) string { return fmt.Sprint("port ", way.Endpoint.Port()) })
	t.Log("HTTP/3, one endpoint in each way a flow may begin, four times:")
	ways = nil
	for _, h := range h3.Hellos(nil) {
		for range 4 {
			ways = append(ways, Way{Endpoint: h3.Way.Endpoint, Hello: h})
		}
	}
	ask(h3, ways, func(way Way) string { return way.Hello.String() })

	t.Log("the registration API, asked for a device there is none of:")
	for _, r := range lists.API {
		began := time.Now()
		c := &warp.Client{Routes: []string{r}}
		_, err := c.OnMASQUE(ctx, "00000000-0000-0000-0000-000000000000", "none")
		if !errors.Is(err, warp.ErrAPI) {
			t.Errorf("  %s: %v", r, err)
			continue
		}
		t.Logf("  %-45s answered after %v: %v", r, time.Since(began).Round(time.Millisecond), strings.TrimPrefix(err.Error(), "asking for the device: "))
	}
	t.Log("the same in each form of the first message that hides the name:")
	first := hellos.Initial()
	for _, inside := range []bool{false, true} {
		var kept decoy.Kept
		if inside {
			kept.Copied = time.Now() // as an old phone's system has it
		}
		var said lockedText
		known := decoy.NewKnown(kept, slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelDebug})), nil)
		for _, form := range first.Forms {
			if form == hellos.Whole || form == hellos.Pieces || form == hellos.ECH || inside && form != hellos.Decoy {
				continue
			}
			said.Reset()
			of := places.Form{Name: form, Dial: func(ctx context.Context, name, addr string) (net.Conn, error) {
				at, err := transport.ParseAddress(addr)
				if err != nil {
					return nil, err
				}
				return nsession.Site{Host: name, At: []transport.Address{at}, Form: form, Before13: true, Below: carrier.Direct{}, Logger: slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelDebug})),
					Ways: func() transport.CDNWays {
						return transport.CDNWays{Names: first.Names, Split: first.Split, Record: first.Record, Known: known}
					}}.Dial(ctx)
			}}
			// Its first connection by itself: how far the API is is measured with a decoy's.
			if r, err := places.ParseRoute(lists.API[0]); err == nil {
				dctx, stop := context.WithTimeout(ctx, 20*time.Second)
				began := time.Now()
				conn, err := of.Dial(dctx, r.Name, net.JoinHostPort(r.Name, "443"))
				if stop(); err != nil {
					t.Errorf("  %s: %v", form, err)
				} else {
					conn.Close()
				}
				t.Logf("  %-10s inside %-5v TLS made in %v", form, inside, time.Since(began).Round(time.Millisecond))
			}
			went, began := "", time.Now()
			c := &warp.Client{Routes: lists.API[:1], Forms: func() places.Forms {
				return places.Forms{First: form, List: []places.Form{of}, Went: func(form, _ string) { went = form }}
			}}
			_, err := c.OnMASQUE(ctx, "00000000-0000-0000-0000-000000000000", "none")
			if !errors.Is(err, warp.ErrAPI) || went != form {
				t.Errorf("  %s: %v, over %q", form, err, went)
			} else {
				t.Logf("  %-10s inside %-5v answered after %v: %v", form, inside, time.Since(began).Round(time.Millisecond), strings.TrimPrefix(err.Error(), "asking for the device: "))
			}
			for line := range strings.Lines(said.String()) {
				if strings.Contains(line, "decoy") || strings.Contains(line, "err=") {
					t.Log("    ", strings.TrimSpace(line))
				}
			}
			if form == hellos.Decoy && !strings.Contains(said.String(), fmt.Sprint("inside=", inside)) {
				t.Error("    no decoy went")
			}
		}
	}

	t.Log("what fills a tunnel:")
	for _, base := range []string{lists.Fill, strings.Replace(lists.Fill, "https:", "http:", 1)} {
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 20 * time.Second}
		resp, err := client.Get(base + "/__down?bytes=10923")
		if err != nil {
			t.Logf("  %s: %v", base, err)
			continue
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		t.Logf("  %s: %s, %d bytes, location %q", base, resp.Status, n, resp.Header.Get("Location"))
	}
}

// lockedText is a log that is read while it is written.
type lockedText struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedText) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedText) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.Reset()
}
