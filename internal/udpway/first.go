// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/stunmsg"
)

// What a client may send to a server's port before the packets of its way,
// for a filter that tells a flow by its first packets to take it for
// another kind (First).
const (
	// FirstSTUN: two STUN binding requests, as a call from a browser begins
	// with (stunmsg.CallStart).
	FirstSTUN = "stun"
	// FirstDNS: a DNS query, as a resolver sends.
	FirstDNS = "dns"
	// FirstOwn: packets that were written for the network, as text (package firsts). A
	// link says no more than this of them.
	FirstOwn = "own"
)

// ValidFirst reports whether first names what can be sent first ("" for
// nothing).
func ValidFirst(first string) bool {
	return first == "" || first == FirstSTUN || first == FirstDNS || first == FirstOwn
}

// firstAgain is how long nothing goes on a flow before what goes first goes
// once more, ahead of the next packet: a filter forgets a flow that is silent,
// and tells what comes then by its first packets again.
const firstAgain = 15 * time.Second

// FirstPackets are the packets sent first for kind: new each time, as the
// real ones are; none for "", a kind not known, or FirstOwn, whose way has them made
// itself. The server takes them for packets it cannot read, and lets them go
// unanswered, as it does whatever it cannot read.
func FirstPackets(kind string) [][]byte {
	switch kind {
	case FirstSTUN:
		call := stunmsg.CallStart()
		return call[:]
	case FirstDNS:
		return [][]byte{dnsQuery()}
	}
	return nil
}

// dnsNames are what the DNS queries ask for: names asked for everywhere.
var dnsNames = []string{"www.google.com", "www.microsoft.com", "www.apple.com", "www.bing.com", "www.cloudflare.com", "www.amazon.com"}

// dnsQuery is a query for the address of a common name, with recursion
// asked and EDNS, as a stub resolver sends.
func dnsQuery() []byte {
	b := make([]byte, 12, 64)
	rand.Read(b[0:2])                         // ID
	binary.BigEndian.PutUint16(b[2:], 0x0120) // RD, AD
	binary.BigEndian.PutUint16(b[4:], 1)      // one question
	binary.BigEndian.PutUint16(b[10:], 1)     // one additional: OPT
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(dnsNames))))
	for _, label := range strings.Split(dnsNames[n.Int64()], ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 1) // A
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	// OPT: root name, type 41, a payload of 1232, no flags, no data.
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 41)
	b = binary.BigEndian.AppendUint16(b, 1232)
	b = binary.BigEndian.AppendUint32(b, 0)
	return binary.BigEndian.AppendUint16(b, 0)
}

// Greeting is pc, a socket to one peer, sending what goes first for kind ahead
// of its first packet, and again ahead of the next after firstAgain of
// silence: what every way over UDP to one address and port begins with that is
// to be taken for another kind. (A Hopper does the same on each port it moves
// to.)
func Greeting(pc net.PacketConn, kind string) net.PacketConn {
	if kind == "" {
		return pc
	}
	return GreetingWith(pc, func() [][]byte { return FirstPackets(kind) })
}

// GreetingWith is Greeting with the packets that first makes, anew each time.
func GreetingWith(pc net.PacketConn, first func() [][]byte) net.PacketConn {
	return &greeting{PacketConn: pc, first: first}
}

type greeting struct {
	net.PacketConn
	first func() [][]byte
	mu    sync.Mutex
	// sent is when a packet last went; 0, none has. It is read by
	// the clock on the wall, which goes on while a phone sleeps.
	sent int64
}

// firstDue reports whether what goes first is to go ahead of a packet that goes
// now, one having last gone at sent (0: none).
func firstDue(sent, now int64) bool { return sent == 0 || now-sent >= int64(firstAgain) }

func (g *greeting) WriteTo(p []byte, addr net.Addr) (int, error) {
	g.mu.Lock()
	now := time.Now().UnixNano()
	if firstDue(g.sent, now) {
		for _, b := range g.first() {
			g.PacketConn.WriteTo(b, addr)
		}
	}
	g.sent = now
	g.mu.Unlock()
	return g.PacketConn.WriteTo(p, addr)
}

// SetReadBuffer and SetWriteBuffer are what QUIC asks of a socket.
func (g *greeting) SetReadBuffer(n int) error  { return setReadBuffer(g.PacketConn, n) }
func (g *greeting) SetWriteBuffer(n int) error { return setWriteBuffer(g.PacketConn, n) }
