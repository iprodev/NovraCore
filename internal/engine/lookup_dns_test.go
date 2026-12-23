// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
)

// countingClient counts the queries it is asked.
type countingClient struct{ asked atomic.Int32 }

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
	e.out.ridesOnDNS(true)
	c.Exchange(context.Background(), nil)
	c.Exchange(context.Background(), nil)
	e.out.set(nil) // no chain: not over DNS
	c.Exchange(context.Background(), nil)
	if usual.asked.Load() != 2 || plain.asked.Load() != 2 {
		t.Errorf("asked over HTTPS %d times, plain %d; want 2 and 2", usual.asked.Load(), plain.asked.Load())
	}
}
