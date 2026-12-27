// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// HTTP/3 through a real server to real sites, and which of them leave through its WARP. Prints no address and no name of ours.
func TestLiveNamesOverQUIC(t *testing.T) {
	link := os.Getenv("NOVRA_LINK")
	if link == "" {
		t.Skip("no NOVRA_LINK")
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal("the link cannot be read")
	}
	var ch *chain.Chain
	for i := range p.Chains {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		c, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[i])
		cancel()
		if err != nil {
			t.Logf("way %d did not connect", i)
			continue
		}
		if _, ok := c.PacketDialer(); !ok {
			t.Logf("way %d carries no datagrams", i)
			c.Close()
			continue
		}
		ch = c
		t.Logf("connected over way %d of %d: %s", i, len(p.Chains), p.Chains[i].Stages())
		break
	}
	if ch == nil {
		t.Fatal("no way connected")
	}
	defer ch.Close()
	pd, _ := ch.PacketDialer()

	get := func(site, path string, size uint16) (status int, body []byte, took time.Duration, err error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", site)
		if err != nil {
			return 0, nil, 0, err
		}
		at := netip.AddrPortFrom(ips[0].Unmap(), 443)
		pc, err := pd.DialPacket(ctx, transport.AddressFromAddrPort(at))
		if err != nil {
			return 0, nil, 0, err
		}
		defer pc.Close()
		to := net.UDPAddrFromAddrPort(at)
		tr := &quic.Transport{Conn: appPort{pc, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1}, to}}
		defer tr.Close()
		began := time.Now()
		conn, err := tr.Dial(ctx, to, &tls.Config{ServerName: site, NextProtos: []string{"h3"}}, &quic.Config{InitialPacketSize: size, HandshakeIdleTimeout: 10 * time.Second})
		if err != nil {
			return 0, nil, time.Since(began), err
		}
		defer conn.CloseWithError(0, "")
		r, _ := http.NewRequestWithContext(ctx, "GET", "https://"+site+path, nil)
		r.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := (&http3.Transport{}).NewClientConn(conn).RoundTrip(r)
		if err != nil {
			return 0, nil, time.Since(began), err
		}
		defer resp.Body.Close()
		body, err = io.ReadAll(resp.Body)
		return resp.StatusCode, body, time.Since(began), err
	}
	line := regexp.MustCompile(`(?m)^(http|warp|tls)=.*$`)
	for n, site := range strings.Fields(os.Getenv("NOVRA_SITES")) {
		site, n := site, n+1
		for range 3 {
			status, body, took, err := get(site, "/cdn-cgi/trace", 1250)
			if err != nil {
				code := ""
				var te *quic.TransportError
				if errors.As(err, &te) {
					code = fmt.Sprintf("code %#x, remote %v", uint64(te.ErrorCode), te.Remote)
				}
				t.Errorf("site %d: %T %s after %v", n, err, code, took.Round(time.Millisecond))
				continue
			}
			t.Logf("site %d: %d, %s, in %v", n, status, strings.Join(line.FindAllString(string(body), -1), " "), took.Round(time.Millisecond))
		}
	}
	host, path, _ := strings.Cut(os.Getenv("NOVRA_FILE"), "/")
	for _, size := range []uint16{1200, 1250, 1252} {
		for range 2 {
			status, body, took, err := get(host, "/"+path, size)
			if err != nil {
				t.Errorf("a large file, datagrams of %d: %d bytes, %T after %v", size, len(body), err, took.Round(time.Millisecond))
				continue
			}
			t.Logf("a large file, datagrams of %d: %d, %d bytes in %v (%.1f MB/s)", size, status, len(body), took.Round(time.Millisecond), float64(len(body))/1e6/took.Seconds())
		}
	}
}
