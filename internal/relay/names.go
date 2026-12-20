// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/transport"
)

// PublicNamesOverHTTPS are the resolvers whose plain DNS a relay asks over
// HTTPS (Server.NamesOverHTTPS): those a client asks names plain at
// through a way over DNS, where a TLS handshake costs it dearly.
var PublicNamesOverHTTPS = map[netip.Addr]string{
	netip.AddrFrom4([4]byte{1, 1, 1, 1}): "https://1.1.1.1/dns-query",
	netip.AddrFrom4([4]byte{1, 0, 0, 1}): "https://1.0.0.1/dns-query",
	netip.AddrFrom4([4]byte{8, 8, 8, 8}): "https://8.8.8.8/dns-query",
	netip.AddrFrom4([4]byte{8, 8, 4, 4}): "https://8.8.4.4/dns-query",
}

// namesTimeout bounds one query asked for a stream of names.
const namesTimeout = 5 * time.Second

// namesPort is the port names are asked at: 53, but in tests.
var namesPort uint16 = 53

// namesClients are the clients a relay asks names over HTTPS with, one for
// each resolver, kept for its life, with plain DNS over TCP to fall back on.
type namesClients struct {
	mu    sync.Mutex
	https map[netip.Addr]carrier.Client
	plain map[netip.Addr]carrier.Client
}

// names returns, for a stream to dst, a connection that answers its DNS
// queries over HTTPS at the resolver's address, or nil when dst is not a
// resolver's port 53 that NamesOverHTTPS names.
func (s *Server) names(dst transport.Address) net.Conn {
	if dst.Port() != namesPort || len(s.NamesOverHTTPS) == 0 {
		return nil
	}
	ip, ok := dst.IP()
	if !ok {
		return nil
	}
	ip = ip.Unmap()
	url, ok := s.NamesOverHTTPS[ip]
	if !ok {
		return nil
	}
	https, plain := s.namesClientsFor(ip, url)
	if https == nil {
		return nil
	}
	mine, theirs := net.Pipe()
	go serveNames(theirs, https, plain)
	return mine
}

func (s *Server) namesClientsFor(ip netip.Addr, url string) (https, plain carrier.Client) {
	s.namesOnce.Do(func() {
		s.namesAt = &namesClients{https: map[netip.Addr]carrier.Client{}, plain: map[netip.Addr]carrier.Client{}}
	})
	n := s.namesAt
	n.mu.Lock()
	defer n.mu.Unlock()
	if c, ok := n.https[ip]; ok {
		return c, n.plain[ip]
	}
	endpoint, err := carrier.ParseResolver(url)
	if err != nil {
		return nil, nil
	}
	dial := func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
		d := net.Dialer{Timeout: namesTimeout, Control: s.Control}
		return d.DialContext(ctx, "tcp", addr.String())
	}
	n.https[ip] = carrier.NewClient(endpoint, carrier.Options{Roots: s.NamesRoots, Dial: dial})
	n.plain[ip] = carrier.NewClient(carrier.Endpoint{Scheme: carrier.SchemeTCP, Addr: netip.AddrPortFrom(ip, namesPort)}, carrier.Options{Dial: dial})
	return n.https[ip], n.plain[ip]
}

// serveNames answers the DNS over TCP of conn (RFC 7766: each message with
// a two-byte length in front, answers in any order) by asking each query
// over https, or over plain if that fails.
func serveNames(conn net.Conn, https, plain carrier.Client) {
	defer conn.Close()
	var wmu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	var size [2]byte
	for {
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), namesTimeout)
			defer cancel()
			resp, _, err := https.Exchange(ctx, query)
			if err != nil {
				if resp, _, err = plain.Exchange(ctx, query); err != nil {
					return // the client asks again
				}
			}
			frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(resp)), uint16(len(resp)))
			wmu.Lock()
			defer wmu.Unlock()
			conn.SetWriteDeadline(time.Now().Add(namesTimeout))
			conn.Write(append(frame, resp...))
		}()
	}
}
