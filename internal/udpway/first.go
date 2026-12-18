// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
	"math/big"
	"net"
	"strings"
	"sync"
)

// What a client may send to a server's port before the packets of its way,
// for a filter that tells a flow by its first packets to take it for
// another kind (First).
const (
	// FirstSTUN: a STUN binding request, as a WebRTC call begins with.
	FirstSTUN = "stun"
	// FirstDNS: a DNS query, as a resolver sends.
	FirstDNS = "dns"
)

// ValidFirst reports whether first names what can be sent first ("" for
// nothing).
func ValidFirst(first string) bool {
	return first == "" || first == FirstSTUN || first == FirstDNS
}

// FirstPackets are the packets sent first for kind: new each time, as the
// real ones are; none for "" or a kind not known. The server takes them
// for packets it cannot read, and lets them go unanswered, as it does
// whatever it cannot read.
func FirstPackets(kind string) [][]byte {
	switch kind {
	case FirstSTUN:
		return [][]byte{stunBinding()}
	case FirstDNS:
		return [][]byte{dnsQuery()}
	}
	return nil
}

// stunBinding is a STUN Binding Request (RFC 8489) with a FINGERPRINT, as
// a browser asks a STUN server what its address is.
func stunBinding() []byte {
	const magic = 0x2112A442
	b := make([]byte, 20, 28)
	binary.BigEndian.PutUint16(b[0:], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(b[2:], 8)      // the FINGERPRINT after the header
	binary.BigEndian.PutUint32(b[4:], magic)
	rand.Read(b[8:20]) // transaction ID
	fp := crc32.ChecksumIEEE(b) ^ 0x5354554e
	b = binary.BigEndian.AppendUint16(b, 0x8028)
	b = binary.BigEndian.AppendUint16(b, 4)
	return binary.BigEndian.AppendUint32(b, fp)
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

// Greeting is pc sending the packets kind sends first before its first
// packet to each address: a socket to one port greets once. Hopper greets
// each port it moves to itself (Greet).
func Greeting(pc net.PacketConn, kind string) net.PacketConn {
	if kind == "" {
		return pc
	}
	return &greeting{PacketConn: pc, kind: kind, greeted: map[string]bool{}}
}

type greeting struct {
	net.PacketConn
	kind    string
	mu      sync.Mutex
	greeted map[string]bool
}

func (g *greeting) WriteTo(p []byte, addr net.Addr) (int, error) {
	key := ""
	if addr != nil {
		key = addr.String()
	}
	g.mu.Lock()
	first := !g.greeted[key]
	g.greeted[key] = true
	g.mu.Unlock()
	if first {
		for _, b := range FirstPackets(g.kind) {
			g.PacketConn.WriteTo(b, addr)
		}
	}
	return g.PacketConn.WriteTo(p, addr)
}
