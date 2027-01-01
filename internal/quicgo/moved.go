package quic

import (
	"net"
	"slices"

	"github.com/iprodev/novracore/internal/quicgo/internal/protocol"
)

// (This file is Novra's.)

// goOnTo has what goes from now on go to where the packet pn came from, where that is another port of
// the client's address and no newer packet came before it; it is false where it is another address, which
// is to be validated first.
//
// That the port alone changes is most often a NAT's doing, and here the client's own: it leaves each of
// the server's ports for another before the network stops it, several times a second where much goes
// either way, and a NAT may give each a port of its own. What waited for the new one to be validated
// (three at the most, within five seconds) went to one that nobody read any more meanwhile. Nothing goes
// so to an address that did not take part in the handshake; what is known of the path holds, and what is
// under way to the port before arrives (RFC 9000, section 9.4).
func (c *Conn) goOnTo(p receivedPacket, pn protocol.PacketNumber) bool {
	if c.config.NewCongestionController == nil || !onlyPortDiffers(c.conn.RemoteAddr(), p.remoteAddr) {
		return false
	}
	c.pathManager.forget(p.remoteAddr)
	if pn != c.largestRcvdAppData {
		return true // it was under way from the port before
	}
	c.conn.ChangeRemoteAddr(p.remoteAddr, p.info)
	if c.qlogger != nil {
		c.qlogger.RecordEvent(tupleAssignedEvent("", c.conn.LocalAddr(), p.remoteAddr))
	}
	return true
}

func onlyPortDiffers(a, b net.Addr) bool {
	x, ok := a.(*net.UDPAddr)
	y, ok2 := b.(*net.UDPAddr)
	return ok && ok2 && x.IP.Equal(y.IP) && x.Zone == y.Zone && x.Port != y.Port
}

// forget has the path to addr, which is not to be validated, be none of the few that are kept track of.
func (pm *pathManager) forget(addr net.Addr) {
	pm.paths = slices.DeleteFunc(pm.paths, func(p *path) bool {
		if !addrsEqual(p.addr, addr) {
			return false
		}
		pm.retireConnID(p.id)
		return true
	})
}
