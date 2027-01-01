// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/noise"
	nsession "github.com/iprodev/novracore/internal/session"
)

// At how many of the addresses that a search of Cloudflare picks it answers for each of the names
// that decoys show, which a search asks for first, and for each in NOVRA_ECH_HOSTS (space between),
// names of servers behind it; and at how many of the addresses that answer for another's name it has
// the server, which is what a search finds out by carrying the way. It says how many, and of a
// server's neither names nor addresses.
func TestLiveNamesAtCloudflare(t *testing.T) {
	hosts := strings.Fields(os.Getenv("NOVRA_ECH_HOSTS"))
	if len(hosts) == 0 {
		t.Skip("NOVRA_ECH_HOSTS has no name")
	}
	_, pub, _ := noise.GenerateKey()
	user, _, _ := noise.GenerateKey()
	c := steadyChain(t, nsession.CDNName, "cdn.novra.test:443", map[string]any{"host": "cdn.novra.test", "path": "/ws", "fragment": false,
		"server_key": noise.FormatKey(pub), "user_key": noise.FormatKey(user)})
	e := New(Config{Registry: builtin.Registry()})
	picked := cleanCandidates(400)
	at := func(name string) (addresses []string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		found, tried, err := e.tryCDN(ctx, c, 443, []nsession.CDNAsk{{Name: name, Form: hellos.Whole}}, picked, func(int, []FoundAddress) {})
		if err != nil || tried != len(picked) {
			t.Fatalf("%d of %d tried: %v", tried, len(picked), err)
		}
		for _, f := range found {
			addresses = append(addresses, f.Address)
		}
		return addresses
	}
	var first []string
	for i, name := range hellos.Initial().Names {
		began := time.Now()
		now := at(name)
		if i == 0 {
			first = now
		}
		also := 0
		for _, a := range now {
			if slices.Contains(first, a) {
				also++
			}
		}
		t.Logf("%s: %d of %d addresses answer for it, in %.1f s; %d of them, and of the first name's %d, for both", name, len(now), len(picked), time.Since(began).Seconds(), also, len(first))
		if len(now) < len(picked)/5 {
			t.Errorf("too few answer for %s", name)
		}
	}
	for i, host := range hosts {
		t.Logf("a server's name %d: %d of %d addresses answer for it", i+1, len(at(host)), len(picked))
		said := map[string]int{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		turn := make(chan struct{}, 16)
		for _, a := range first {
			wg.Go(func() {
				turn <- struct{}{}
				defer func() { <-turn }()
				what := pageAt(a, host)
				mu.Lock()
				said[what]++
				mu.Unlock()
			})
		}
		wg.Wait()
		t.Logf("a server's name %d: of the %d addresses that answer for the first name, asked for its page: %v", i+1, len(first), said)
	}
}

// pageAt is the status that the CDN at address gives host's page with, or "nothing".
func pageAt(address, host string) string {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{ServerName: host}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(address, "443"))
	if err != nil {
		return "nothing"
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", host)
	r, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "nothing"
	}
	r.Body.Close()
	return fmt.Sprint(r.StatusCode)
}
