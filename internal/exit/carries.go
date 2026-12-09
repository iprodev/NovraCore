// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// Carries asks resolver, inside the tunnel of an exit, a question through
// it and waits for an answer, any answer, for up to ten seconds. A
// WireGuard endpoint that answers the handshake has proved nothing more:
// a censor may let handshakes through and drop what follows. This is what
// novra warp scan checks an endpoint with before it puts it into a link.
// The MASQUE exits ask the same question when they connect (Warm).
func Carries(ctx context.Context, st transport.Stage, resolver netip.Addr) error {
	d, ok := st.(transport.PacketDialer)
	if !ok || !st.Capabilities().Has(transport.CapDatagram) {
		return fmt.Errorf("exit %s carries no datagrams", st.Name())
	}
	ctx, cancel := context.WithTimeout(ctx, masqueProbeTimeout)
	defer cancel()
	dst := netip.AddrPortFrom(resolver, 53)
	conn, err := d.DialPacket(ctx, transport.AddressFromAddrPort(dst))
	if err != nil {
		return fmt.Errorf("exit %s: %w", st.Name(), err)
	}
	defer conn.Close()
	if askThrough(ctx, conn, dst) {
		return nil
	}
	return fmt.Errorf("exit %s: nothing came back through the tunnel: no answer from %s inside it in %s", st.Name(), resolver, masqueProbeTimeout)
}

// askThrough asks the resolver at dst, over conn, for cloudflare.com every
// masqueProbeInterval until an answer comes or ctx is done, and reports
// whether one came.
func askThrough(ctx context.Context, conn net.PacketConn, dst netip.AddrPort) bool {
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	// cloudflare.com, type A, recursion desired; the ID is random.
	query := []byte{0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	rand.Read(query[:2])
	to := net.UDPAddrFromAddrPort(dst)
	answer := make([]byte, 512)
	for ctx.Err() == nil {
		if _, err := conn.WriteTo(query, to); err != nil {
			return false
		}
		conn.SetReadDeadline(time.Now().Add(masqueProbeInterval))
		if _, _, err := conn.ReadFrom(answer); err == nil {
			return true
		} else if !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err) {
			return false
		}
	}
	return false
}
