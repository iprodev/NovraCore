// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hostdns gives the process a way to look host names up on Android.
//
// A Go program finds its resolvers in /etc/resolv.conf. Android has no such
// file: its programs ask the system through a library a static binary does
// not have. Go then asks a resolver on this device, which is not there, and
// every lookup fails. That matters wherever Novra dials a name itself: the
// WARP registration API, or an endpoint a link gives by name.
//
// The tunnel's own resolvers are not looked up this way, or at all: a link
// gives them by address.
package hostdns

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/sockmark"
)

// public are the resolvers asked when nothing says which to ask.
var public = []string{"1.1.1.1:53", "8.8.8.8:53"}

// device is the network of Novra's own tunnel device (tundev), whose other
// address macOS is told to ask, and names alone, while the device is up.
var device = netip.MustParsePrefix("198.18.110.0/30")

// behind says which resolvers the network has while the system names the
// tunnel device's own in their place (SetNetwork); named are those that
// were known last, for when it does not say.
var (
	behind atomic.Pointer[func() []string]
	named  atomic.Pointer[[]string]
)

// SetNetwork has servers say, as host:port, which resolvers the network
// this device is on has, for as long as the system names the tunnel
// device's own in their place; nil, no one says. It is for the tunnel
// device of a system where the network's are to be learned another way
// then (macOS).
func SetNetwork(servers func() []string) {
	if servers == nil {
		behind.Store(nil)
		return
	}
	behind.Store(&servers)
}

// Install makes lookups work on Android, and changes nothing elsewhere. It
// is called once, before anything is dialled.
func Install() {
	if runtime.GOOS != "android" {
		return
	}
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return // Go finds its resolvers itself
	}
	// Termux keeps the file its own programs read under its prefix.
	servers := fromFile(filepath.Join(os.Getenv("PREFIX"), "etc", "resolv.conf"))
	if len(servers) == 0 {
		servers = public
	}
	net.DefaultResolver = resolver(func() []string { return servers })
}

// Upstreams returns the resolvers of the network this device is on, as
// host:port: the ones the system was told to ask, without any on this
// device itself. A resolver on this device is a go-between that asks
// others in its turn, and with a tunnel device up it would ask through
// the tunnel; so would the device's own, and where that is all the system
// names, those behind it are returned (SetNetwork), or else those known
// last. Where nothing says which resolvers the network has, the public ones
// are.
func Upstreams() []string {
	return upstreams([]string{
		"/run/systemd/resolve/resolv.conf",    // what systemd's go-between asks
		"/tmp/resolv.conf.d/resolv.conf.auto", // what OpenWrt's dnsmasq asks
		"/tmp/resolv.conf.auto",               // the same, before OpenWrt 21.02
		"/etc/resolv.conf",
		filepath.Join(os.Getenv("PREFIX"), "etc", "resolv.conf"), // Termux
	})
}

// upstreams is Upstreams where these are the files that may name them.
func upstreams(files []string) []string {
	ours := false
	for _, path := range files {
		servers, device := others(fromFile(path))
		if len(servers) > 0 {
			return servers
		}
		ours = ours || device
	}
	if ours {
		if ask := behind.Load(); ask != nil {
			if servers, _ := others((*ask)()); len(servers) > 0 {
				return servers
			}
		}
		if last := named.Load(); last != nil {
			return slices.Clone(*last)
		}
	}
	// Windows keeps them with each network interface.
	if servers := systemResolvers(); len(servers) > 0 {
		return servers
	}
	return slices.Clone(public)
}

// others returns those of servers that are not on this device, and keeps
// them as the network's known last; and whether the tunnel device's own is
// among the rest.
func others(servers []string) (network []string, ours bool) {
	for _, server := range servers {
		addr, err := netip.ParseAddrPort(server)
		switch {
		case err != nil || addr.Addr().IsLoopback() || addr.Addr().IsUnspecified():
		case device.Contains(addr.Addr()):
			ours = true
		default:
			network = append(network, server)
		}
	}
	if len(network) > 0 {
		known := slices.Clone(network)
		named.Store(&known)
	}
	return network, ours
}

// Use makes the process look names up at the resolvers that servers
// returns, as host:port, until the function it returns is called. An engine
// with a tunnel device up uses it so that its own lookups, of an endpoint or
// an API it needs in order to connect, do not wait for the tunnel they are
// for. It is called before the device is up.
func Use(servers func() []string) (restore func()) {
	before := net.DefaultResolver
	net.DefaultResolver = resolver(servers)
	return func() { net.DefaultResolver = before }
}

// fromFile returns the resolvers a resolv.conf names, as host:port.
func fromFile(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var servers []string
	for scan := bufio.NewScanner(f); scan.Scan(); {
		fields := strings.Fields(scan.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if addr, err := netip.ParseAddr(fields[1]); err == nil {
			servers = append(servers, netip.AddrPortFrom(addr, 53).String())
		}
	}
	return servers
}

// resolver returns a resolver that asks what servers returns. That is asked
// for anew with each lookup, as the machine may be on another network by
// then; and here, as the system may name the tunnel device's own once that
// is up (Upstreams). Go's own resolver does the asking, and believes it is
// talking to its default; what it is given to talk to asks all of them at
// once, and the first answer is the answer.
func resolver(servers func() []string) *net.Resolver {
	servers()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, servers())
		},
	}
}

// dial connects a resolver to servers: over UDP to all of them, over TCP,
// which Go turns to for answers too long for UDP, to the first that takes
// the connection.
func dial(ctx context.Context, network string, servers []string) (net.Conn, error) {
	if !strings.HasPrefix(network, "udp") {
		dialer := sockmark.Dialer()
		dialer.Timeout = 5 * time.Second
		var last error
		for _, server := range servers {
			conn, err := dialer.DialContext(ctx, network, server)
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	conn, err := sockmark.ListenUDP(ctx, "udp")
	if err != nil {
		return nil, err
	}
	all := &allOf{UDPConn: conn}
	for _, server := range servers {
		if addr, err := netip.ParseAddrPort(server); err == nil {
			all.servers = append(all.servers, addr)
		}
	}
	return all, nil
}

// allOf is a UDP socket that looks, to a resolver, like a connection to one
// server: what is written goes to every server, and what is read is what
// any of them sent.
type allOf struct {
	*net.UDPConn
	servers []netip.AddrPort
}

func (a *allOf) Write(p []byte) (int, error) {
	var sent bool
	var last error
	for _, server := range a.servers {
		if _, err := a.UDPConn.WriteToUDPAddrPort(p, server); err != nil {
			last = err // a server of a family this device has no route for
		} else {
			sent = true
		}
	}
	if !sent {
		return 0, last
	}
	return len(p), nil
}

func (a *allOf) Read(p []byte) (int, error) {
	for {
		n, from, err := a.UDPConn.ReadFromUDPAddrPort(p)
		if err != nil {
			return 0, err
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		for _, server := range a.servers {
			if from == server {
				return n, nil
			}
		}
	}
}

func (a *allOf) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(a.servers[0]) }
