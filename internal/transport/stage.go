// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"net"
)

// Kind is the role a stage plays in a chain.
type Kind uint8

// Stage kinds, from the bottom of a chain to the top.
const (
	KindCarrier Kind = iota + 1
	KindWire
	KindSession
	KindExit
)

// String returns the lowercase name of the kind.
func (k Kind) String() string {
	switch k {
	case KindCarrier:
		return "carrier"
	case KindWire:
		return "wire"
	case KindSession:
		return "session"
	case KindExit:
		return "exit"
	default:
		return "unknown"
	}
}

// Stage is one running layer of a chain. A stage implements the interface
// that matches each capability it advertises.
type Stage interface {
	// Name is the registered name, for example "noise-kcp".
	Name() string
	// Capabilities is what the stage offers to the stage above it.
	Capabilities() Capability
	// Close releases the stage. It does not close the stage below it;
	// the chain closes stages from the top down.
	Close() error
}

// StreamDialer is implemented by stages that provide CapStream.
type StreamDialer interface {
	DialStream(ctx context.Context, dst Address) (net.Conn, error)
}

// PacketDialer is implemented by stages that provide CapDatagram.
type PacketDialer interface {
	DialPacket(ctx context.Context, dst Address) (net.PacketConn, error)
}

// Linker is implemented by stages that provide CapLink. The returned
// connection ignores the address passed to WriteTo and reports PeerAddr
// from ReadFrom. If it also implements PacketSizer, the stage above must
// not write packets larger than MaxPacketSize.
type Linker interface {
	OpenLink(ctx context.Context) (net.PacketConn, error)
}

// Tunneler is implemented by stages that provide CapTunnel.
type Tunneler interface {
	OpenStream(ctx context.Context) (net.Conn, error)
}

// Warmer is implemented by stages that can connect ahead of the first use,
// so that building a chain also proves it works.
type Warmer interface {
	Warm(ctx context.Context) error
}

// RecordChooser is a link of DNS queries that may ask each resolver in the
// record type it lets through. The wire above gives the types, roomiest
// first, and how to tell an answer that carries the tunnel; it then asks
// in types[0] where any will do.
type RecordChooser interface {
	ChooseRecords(types []uint16, valid func(resp []byte) bool)
	// SmallestRecord is the least roomy type a resolver is asked in now
	// (0 where the link does not choose): what every answer can carry.
	SmallestRecord() uint16
	// RoomiestRecord is the roomiest type a resolver in use has carried
	// the tunnel in and is asked in now: what no answer has more room
	// than. 0 while none answers, or where the link does not choose.
	RoomiestRecord() uint16
}

// Outgrower is a link whose far end sizes the packets it sends once, when
// the session over it is made, by what an answer had room for then.
// Outgrown is closed once no answer has room for them any more: the
// session over it is to be made anew over another link.
type Outgrower interface {
	Outgrown() <-chan struct{}
}

// CarryTeller is a link that can be told which answers carried the
// tunnel's packets: a resolver's round trip is measured by those alone, as
// one that answers at once with nothing in its answers (asked in a type
// too small for the packets the server sends this client) is not a fast
// one.
type CarryTeller interface {
	TellCarried(carried func(resp []byte) bool)
}

// Twinner is a link of DNS queries that may send a query twice, through
// the resolvers of two services, on a lossy line. Twins tells whether it
// does now: the wire above then marks its queries so, and the server keeps
// their answers for the copy that comes late.
type Twinner interface {
	Twins() bool
}

// Prober is a link that can be given how to make a query of no session in
// a record type: a poll under a client ID of no session, which tells of a
// resolver whether it carries the type, and touches no session (neither
// its packets nor the size the server makes them by).
type Prober interface {
	SetProber(probe func(rec uint16) ([]byte, error))
}

// Renamer is a link of DNS queries that asks the tunnel's server itself too, and there
// under names of others' in the place of the tunnel's zone (OtherNames; none where it
// does not). The wire above makes its queries of a size that fits every one of them,
// gives how one is written under another name, and reads the answers to such as those
// to its own.
type Renamer interface {
	OtherNames() []string
	RenameWith(rename func(query []byte, name string) ([]byte, error))
}

// PacketSizer reports the largest packet a link can carry.
type PacketSizer interface {
	MaxPacketSize() int
}

// Source is the end of a session that a link has its packets from, where it takes one at the
// moment it can carry it, and is not given any: a way over DNS, where a packet goes with a
// query, or with the answer to one.
type Source interface {
	// Next is the packet to go now, of room bytes at the most, or nil. Anyway is that the
	// query, or the answer, goes whatever there is to go with it.
	Next(room int, anyway bool) []byte
	// Waits reports whether there is one that is to go now.
	Waits() bool
	// Input takes a packet that came, and reports false for one that is not for it.
	Input(p []byte) bool
	// WakeWith has wake told, from now on, whenever there may be a packet to go.
	WakeWith(wake func())
}

// Drawer is a link that takes its packets from the session over it: DrawFrom has it take them
// from src from then on, and give src those that come.
type Drawer interface {
	DrawFrom(src Source)
}

// DrawerFor is a server's Drawer, to all its clients: DrawFor has the packets for the one at addr
// taken from src, and those from it given to src; with nil no more, and what comes is read.
type DrawerFor interface {
	net.PacketConn
	DrawFor(addr net.Addr, src Source)
}

// LateWriter is a link that may hold a message back until there is room for it, and can have
// it made only then: make returns nil where there is nothing to send after all. WriteLate
// reports whether it went.
type LateWriter interface {
	WriteLate(make func() ([]byte, error)) (went bool, err error)
}

// PeerAddr is the net.Addr of the fixed peer at the other end of a link.
type PeerAddr struct{}

// Network implements net.Addr.
func (PeerAddr) Network() string { return "peer" }

// String implements net.Addr.
func (PeerAddr) String() string { return "peer" }
