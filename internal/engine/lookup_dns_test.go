// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/testpeer"
)

// countingClient counts the queries it is asked, and how often it is prepared.
type countingClient struct{ asked, prepared atomic.Int32 }

func (c *countingClient) Prepare() { c.prepared.Add(1) }

func (c *countingClient) Exchange(context.Context, []byte) ([]byte, time.Duration, error) {
	c.asked.Add(1)
	return nil, 0, nil
}

func (c *countingClient) Close() error { return nil }

// TestNamesOverPlainTCPOnADNSWay: the resolvers the settings come with
// are asked over plain DNS on TCP while the way in use rides on DNS, and
// over HTTPS otherwise; resolvers the user chose are asked as chosen.
func TestNamesOverPlainTCPOnADNSWay(t *testing.T) {
	e := &Engine{out: newOutbound()}
	clients, err := e.tunnelResolvers(config.DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if len(clients) != len(config.DefaultSettings().TUN.DNS) {
		t.Fatalf("%d clients", len(clients))
	}
	for i, c := range clients {
		if _, ok := c.(askingClient).Client.(*overDNSClient); !ok {
			t.Errorf("resolver %d of the settings as they come is asked one way only", i)
		}
		c.Close()
	}
	for _, own := range [][]string{{"https://9.9.9.9/dns-query"}, {"tcp://1.1.1.1"}, {"https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"}} {
		settings := config.DefaultSettings()
		settings.TUN.DNS = own
		clients, err := e.tunnelResolvers(settings)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range clients {
			if _, ok := c.(askingClient).Client.(*overDNSClient); ok {
				t.Errorf("the user's own resolvers %v are asked otherwise over DNS", own)
			}
			c.Close()
		}
	}

	// Which is asked follows the way in use.
	usual, plain := &countingClient{}, &countingClient{}
	c := &overDNSClient{usual: usual, plain: plain, overDNS: e.out.overDNS}
	c.Exchange(context.Background(), nil)
	askingClient{c, e.out}.Prepare()
	e.out.ridesOnDNS(true)
	askingClient{c, e.out}.Prepare() // nothing is made there before it is asked for
	c.Exchange(context.Background(), nil)
	c.Exchange(context.Background(), nil)
	e.out.set(nil) // no chain: not over DNS
	c.Exchange(context.Background(), nil)
	if usual.asked.Load() != 2 || plain.asked.Load() != 2 {
		t.Errorf("asked over HTTPS %d times, plain %d; want 2 and 2", usual.asked.Load(), plain.asked.Load())
	}
	if usual.prepared.Load() != 1 || plain.prepared.Load() != 0 {
		t.Errorf("connected to before it is asked: over HTTPS %d times, plain %d; want 1 and 0", usual.prepared.Load(), plain.prepared.Load())
	}
}

// The resolver that names are asked of first is connected to as soon as a chain is up,
// before any application asks for a name.
func TestTheResolverIsConnectedToAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer apps.Close()
	w := testpeer.NewExits()
	e := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(TUNOptions) (TUNDevice, error) { return named{apps.Device(), "test0"}, nil }
	})
	e.healthInterval = time.Hour
	settings := settingsFor()
	settings.SOCKS5.Listen = config.SOCKS5Off
	settings.TUN = config.TUNSettings{Enabled: true, Name: "wanted0", MTU: 1400, DNS: []string{"https://198.51.100.98/dns-query", "https://198.51.100.99/dns-query"}}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	for reached := ""; !strings.Contains(reached, "198.51.100.98:443"); time.Sleep(10 * time.Millisecond) {
		if reached += strings.Join(w.Reached(), " "); strings.Contains(reached, "198.51.100.99") {
			t.Fatalf("asked of the exit: %s", reached)
		}
		if ctx.Err() != nil {
			t.Fatal("nothing is made to the first resolver before a name is asked for")
		}
	}
}

// networkResolver is a resolver of a network the device is on, by which every name is at at.
type networkResolver struct {
	net.PacketConn
	at netip.Addr
	// loses says of a query that it is lost: for name, asked so many times.
	loses func(name string, times int) bool

	mu    sync.Mutex
	asked map[string]int
}

func newNetworkResolver(t *testing.T, at string, loses func(name string, times int) bool) *networkResolver {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	r := &networkResolver{PacketConn: conn, at: netip.MustParseAddr(at), loses: loses, asked: map[string]int{}}
	go func() {
		knows := &zone{}
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			name := q.Questions[0].Name.String()
			r.mu.Lock()
			r.asked[name]++
			times := r.asked[name]
			r.mu.Unlock()
			if r.loses != nil && r.loses(strings.TrimSuffix(name, "."), times) {
				continue
			}
			knows.names = map[string][]netip.Addr{name: {r.at}}
			if response, _, err := knows.Exchange(context.Background(), buf[:n]); err == nil {
				conn.WriteTo(response, from)
			}
		}
	}()
	return r
}

func (r *networkResolver) times(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked[name+"."]
}

// askFor asks for a name as an application's resolver does, of a resolver of its network's.
func askFor(ctx context.Context, apps *testpeer.Apps, name string) ([]netip.Addr, time.Duration, error) {
	conn, err := apps.DialContext(ctx, "udp", "192.168.1.1:53")
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	msg, err := query.Pack()
	if err != nil {
		return nil, 0, err
	}
	began := time.Now()
	if _, err := conn.Write(msg); err != nil {
		return nil, 0, err
	}
	conn.SetReadDeadline(began.Add(15 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, time.Since(began), err
	}
	addrs, _, err := addrsOf(buf[:n], dnsmessage.TypeA)
	return addrs, time.Since(began), err
}

// connectedInside connects an engine with a tunnel device, whose rules send the names under
// inside.test directly, on a network that has these resolvers; and returns the applications.
func connectedInside(t *testing.T, ctx context.Context, resolvers func() []string) *testpeer.Apps {
	t.Helper()
	apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apps.Close() })
	e := running(t, testpeer.NewExits(), func(cfg *Config) {
		cfg.OpenTUN = func(TUNOptions) (TUNDevice, error) { return named{apps.Device(), "test0"}, nil }
		cfg.Resolvers = resolvers
	})
	e.healthInterval = time.Hour
	settings := settingsFor()
	settings.SOCKS5.Listen = config.SOCKS5Off
	settings.TUN = config.TUNSettings{Enabled: true, Name: "wanted0", MTU: 1400, DNS: []string{"tcp://198.51.100.99"}}
	if err := json.Unmarshal([]byte(`{"rules": [{"domain_suffix": ["inside.test"], "action": "direct"}]}`), &settings.Routing); err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	return apps
}

// A name the rules send directly is asked of the network's own resolver. A query that is lost
// is sent again, and where that resolver is silent the name is asked through the tunnel too:
// neither leaves the application without an answer. No other name is asked of the network.
func TestANameTheNetworkDoesNotAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	inside := netip.MustParseAddr("198.51.100.7")
	network := newNetworkResolver(t, inside.String(), func(name string, times int) bool {
		return times == 1 || name == "silent.inside.test"
	})
	apps := connectedInside(t, ctx, func() []string { return []string{network.LocalAddr().String()} })
	var wg sync.WaitGroup
	for _, c := range []struct {
		name        string
		want        netip.Addr
		least, most time.Duration
		network     bool // it is asked of the network, more than once
	}{
		// A second later, and before it would be asked through the tunnel.
		{"lost.inside.test", inside, 900 * time.Millisecond, 3900 * time.Millisecond, true},
		// After four seconds, and before a query is given up.
		{"silent.inside.test", testpeer.ExitsAddress, 3900 * time.Millisecond, 9900 * time.Millisecond, true},
		{"elsewhere.test", testpeer.ExitsAddress, 0, 9900 * time.Millisecond, false},
	} {
		wg.Go(func() {
			addrs, took, err := askFor(ctx, apps, c.name)
			t.Logf("%s: %v after %v, %v; the network was asked %d times", c.name, addrs, took.Round(10*time.Millisecond), err, network.times(c.name))
			if err != nil || len(addrs) != 1 || addrs[0] != c.want {
				t.Errorf("%s: %v, %v, want %v", c.name, addrs, err, c.want)
			}
			if took < c.least || took > c.most {
				t.Errorf("%s: answered after %v", c.name, took)
			}
			if n := network.times(c.name); c.network && n < 2 || !c.network && n > 0 {
				t.Errorf("%s: the network was asked %d times", c.name, n)
			}
		})
	}
	wg.Wait()
}

// A device goes from one network to another while it is connected, as a phone does from Wi-Fi to
// its mobile network, and nothing need say so. The names that go directly are asked of the
// resolvers of the network it is on: those of the other are out of reach there, or answer for
// the other.
func TestNamesAreAskedOfTheNetworkTheDeviceIsOn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var on atomic.Pointer[networkResolver] // that of the network the device is on
	of := func(at string) *networkResolver {
		return newNetworkResolver(t, at, func(string, int) bool { return on.Load().at.String() != at })
	}
	wifi, mobile := of("198.51.100.7"), of("198.51.100.8")
	on.Store(wifi)
	apps := connectedInside(t, ctx, func() []string { return []string{on.Load().LocalAddr().String()} })
	for _, c := range []struct {
		name string
		of   *networkResolver
	}{{"home.inside.test", wifi}, {"on-the-way.inside.test", mobile}, {"back.inside.test", wifi}} {
		if on.Swap(c.of) != c.of {
			time.Sleep(networkEvery + 100*time.Millisecond)
		}
		addrs, took, err := askFor(ctx, apps, c.name)
		t.Logf("%s: %v after %v, %v", c.name, addrs, took.Round(time.Millisecond), err)
		if err != nil || len(addrs) != 1 || addrs[0] != c.of.at || took > 900*time.Millisecond {
			t.Errorf("%s: %v after %v, %v, want %v at once", c.name, addrs, took, err, c.of.at)
		}
	}
}
