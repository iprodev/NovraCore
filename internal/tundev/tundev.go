// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tundev opens a tunnel device of the system's and makes the
// system send its traffic into it.
//
// On Linux the device is a TUN device, and routing rules do the sending,
// much as wg-quick does it. In the order they are looked at:
//
//   - the engine's own packets, which carry its mark, go by the main table
//     and by nothing else: the sockets that carry the tunnel keep using
//     the network under it;
//   - every other DNS query goes into the device, also one for a resolver
//     on the local network, so that no name is asked of the network the
//     tunnel is there to hide them from;
//   - what the main table reaches without its default route, the local
//     network above all, is still reached that way;
//   - the rest goes by a table of the engine's own, which has one route:
//     everything into the device.
//
// Opening the device needs the right to administer the network: root, or
// CAP_NET_ADMIN.
//
// On macOS the device is a utun device and on Windows a Wintun adapter
// (wintun.dll beside the program), and both need root or an
// administrator. There two routes that together cover everything, each
// narrower than the system's default route, send the traffic into the
// device; what the system reaches by a narrower route of its own, the
// local network above all, is reached as before. The engine's own sockets
// are bound to the interface of the default route (sockmark), and go by
// its routes. The system's resolver is made the device's other address,
// so that every name is asked through the device; on macOS that is the
// setting of each network service, put back when the device closes, and
// on Windows the device's own, which goes with it.
package tundev

import (
	"errors"
	"log/slog"
	"net/netip"
)

// ErrUnsupported is returned by Open where Novra cannot open a tunnel
// device itself.
var ErrUnsupported = errors.New("tundev: a tunnel device cannot be opened on this system yet")

// Defaults.
const (
	DefaultName = "novra0"
	DefaultMTU  = 1500
	// DefaultMark is "nv" as a number; DefaultTable the same, so that
	// what belongs to Novra is told apart at a glance.
	DefaultMark  = 0x6e76
	DefaultTable = 0x6e76
	// DefaultPriority is where the rules go: after the system's rule
	// for its own addresses, before its rule for the main table.
	DefaultPriority = 10940
)

// Config says what device to open.
type Config struct {
	// Name is the device's; empty means DefaultName.
	Name string
	// MTU is the size of the largest packet; zero means DefaultMTU.
	MTU int
	// Mark is the mark of the engine's own sockets, Table the routing
	// table that holds the route into the device, and Priority that of
	// the first of the rules; zero means the default of each.
	Mark     uint32
	Table    int
	Priority int
	// Addr4 and Addr6 are the device's own addresses, which applications
	// send from. Zero means addresses nothing else is likely to use.
	Addr4, Addr6 netip.Prefix
	// StateDir is where what was changed in the system's settings is
	// written down while the device is up, so that the next run puts it
	// back if this one was killed; empty, nowhere (macOS).
	StateDir string
	// Logger is told what was changed in the system's settings.
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.Name == "" {
		c.Name = DefaultName
	}
	if c.MTU == 0 {
		c.MTU = DefaultMTU
	}
	if c.Mark == 0 {
		c.Mark = DefaultMark
	}
	if c.Table == 0 {
		c.Table = DefaultTable
	}
	if c.Priority == 0 {
		c.Priority = DefaultPriority
	}
	if !c.Addr4.IsValid() {
		// From the block set aside for benchmarks, which no network
		// that is in use should hold.
		c.Addr4 = netip.MustParsePrefix("198.18.110.1/30")
	}
	if !c.Addr6.IsValid() {
		c.Addr6 = netip.MustParsePrefix("fd6e:6f76:7261::1/126")
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	return c
}

// Recover puts back what a device of a run that ended badly left changed
// in the system's settings: on macOS the network services' resolvers, as
// written down in stateDir, and on Windows the rule by which every name is
// asked of the device. Elsewhere the system takes back what the device
// changed when it goes.
func Recover(stateDir string, log *slog.Logger) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	recoverState(Config{StateDir: stateDir, Logger: log})
}
