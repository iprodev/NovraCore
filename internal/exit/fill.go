// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp/places"
)

// That a tunnel to WARP comes up does not say that it carries: networks let the
// first packets of a connection through, a dozen or a few, and then stop it
// without a word. A Novra server is asked to fill a way, by which that is told
// (transport.Prover); WARP cannot be. So the exit asks a speed test's server for
// as much, through the tunnel, and counts what comes out of it, whatever it is.
// Meanwhile it goes on asking resolvers, one after another: on a tunnel that
// carries, however slowly, something always comes, and one on which nothing does
// was stopped.
const (
	// fillStreams is how many requests bring transport.ProofSize together, each
	// as much as a server sends at one go.
	fillStreams = 6
	// fillMost is the longest they are waited for.
	fillMost = 15 * time.Second
)

// filler has the tunnel of an exit to WARP filled.
type filler struct {
	net       *netstack.Stack
	resolvers []netip.Addr
	server    *url.URL
	names     *names.Resolver // remembers where server is
	log       *slog.Logger
	// on is whether it was asked for (transport.Env.Prove), straight over the
	// network; lost, if set, whether the tunnel was lost.
	on   bool
	lost func() bool

	mu   sync.Mutex
	made time.Time // when the filling began
	rtt  time.Duration
	// failed: what was asked for did not come, the tunnel carrying all the same.
	failed bool
}

// newFiller returns the filler of an exit over below whose stack is stack. own are
// the resolvers its options name, if any, which are asked in the place of the
// lists'.
func newFiller(env transport.Env, below transport.Stage, stack *netstack.Stack, own []netip.Addr, lists places.Lists, log *slog.Logger) *filler {
	f := &filler{net: stack, names: env.Names, log: log, on: env.Prove && below.Name() == carrier.DirectName}
	if len(own) == 0 {
		own, _ = parseIPs(lists.Resolvers)
	}
	for _, r := range own {
		if stack.Reaches(r) {
			f.resolvers = append(f.resolvers, r)
		}
	}
	server, err := url.Parse(lists.Fill)
	if err != nil || lists.Fill == "" {
		f.on = false
	}
	f.server = server
	return f
}

// asker is what asks f's resolvers.
func (f *filler) asker() *asker {
	host := ""
	if f.server != nil {
		host = f.server.Hostname()
	}
	return newAsker(host, f.resolvers, func(ctx context.Context, to netip.AddrPort) (io.ReadWriteCloser, error) {
		return f.net.DialContext(ctx, "udp", to.String())
	})
}

// begin has the tunnel, which came up now, filled, until it is or ctx is done, if
// that was asked for.
func (f *filler) begin(ctx context.Context) {
	if !f.on {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.made.IsZero() {
		return
	}
	f.made = time.Now()
	go f.fill(ctx, f.made)
}

// Proof implements transport.Prover.
func (f *filler) Proof() (transport.Proof, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.made.IsZero() || f.failed {
		return transport.Proof{}, false
	}
	came, heard := f.net.Came()
	p := transport.Proof{Asked: transport.ProofSize, Came: came, Made: f.made, Heard: f.made, RTT: f.rtt, Due: true}
	if heard.After(f.made) {
		p.Heard = heard
	}
	p.Gone = f.lost != nil && f.lost()
	return p, true
}

// fill asks for transport.ProofSize through the tunnel, made at began: of the server
// at once, where it is known where that is, as it was the last time; else once a
// resolver has said.
func (f *filler) fill(ctx context.Context, began time.Time) {
	ctx, cancel := context.WithTimeout(ctx, fillMost)
	defer cancel()
	ask := f.asker()
	defer ask.close()
	first := make(chan []byte, 1)
	go func() {
		answer := ask.untilAnswered(ctx)
		f.mu.Lock()
		f.rtt = time.Since(began)
		f.mu.Unlock()
		first <- answer
		if answer != nil {
			ask.goOn(ctx)
		}
	}()
	answered := first // nil, once it is not waited for

	type try struct {
		stop context.CancelFunc
		done chan error
	}
	begin := func(at netip.Addr) try {
		ctx, stop := context.WithCancel(ctx)
		t := try{stop, make(chan error, 1)}
		go func() {
			defer stop()
			t.done <- f.fetch(ctx, at)
		}()
		return t
	}
	host := f.server.Hostname()
	var at []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		at, answered = []netip.Addr{ip}, nil
	} else {
		at = f.reached(f.names.Last(host))
	}
	var now try
	if len(at) > 0 {
		now = begin(at[0])
	}
	var err error
	for over := false; !over; {
		select {
		case err = <-now.done:
			// What was known may no longer hold: then the resolver's answer is waited for.
			over = err == nil || answered == nil
			now.done = nil
		case answer := <-answered:
			answered = nil
			if answer == nil {
				return // ctx is done: nothing came
			}
			said := f.reached(addressesIn(answer))
			switch {
			case len(said) == 0 && len(at) == 0:
				now = begin(netip.Addr{}) // it says nowhere: looked up as any name
			case len(said) == 0 || len(at) > 0 && slices.Contains(said, at[0]):
				over = now.done == nil
			default:
				f.names.Learned(host, said)
				if now.stop != nil {
					now.stop()
				}
				at, now = said, begin(said[0])
			}
		}
	}
	if came, _ := f.net.Came(); came >= transport.ProofSize || ctx.Err() != nil {
		return
	}
	// The server's doing, not the tunnel's: nothing is known of that.
	f.mu.Lock()
	f.failed = true
	f.mu.Unlock()
	f.log.Info("whether the tunnel carries more than its first packets could not be seen: the server that fills it did not", "err", err)
}

// reached are those of addrs the tunnel leads to.
func (f *filler) reached(addrs []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return !f.net.Reaches(a) })
}

// fetch makes the requests of the server, at at if that is an address, and returns
// what went wrong with one, once all are over.
func (f *filler) fetch(ctx context.Context, at netip.Addr) error {
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if _, port, err := net.SplitHostPort(address); err == nil && at.IsValid() {
				address = net.JoinHostPort(at.String(), port)
			}
			return f.net.DialContext(ctx, network, address)
		},
		TLSNextProto:       map[string]func(string, *tls.Conn) http.RoundTripper{}, // each its own connection
		DisableKeepAlives:  true,
		DisableCompression: true,
	}}
	each := fmt.Sprintf("%s/__down?bytes=%d", f.server, transport.ProofSize/fillStreams+1)
	var wg sync.WaitGroup
	errs := make([]error, fillStreams)
	for i := range errs {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, each, nil)
			if err != nil {
				errs[i] = err
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				errs[i] = err
				return
			}
			defer resp.Body.Close()
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				errs[i] = err
			} else if resp.StatusCode != http.StatusOK {
				errs[i] = fmt.Errorf("the server answered %s", resp.Status)
			}
		})
	}
	wg.Wait()
	return cmp.Or(errs...)
}
