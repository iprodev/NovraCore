// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
