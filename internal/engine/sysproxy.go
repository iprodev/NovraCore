// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrNoSystemProxy is why a session whose settings ask for the system's
// proxy fails where the engine cannot set it.
var ErrNoSystemProxy = errors.New("the system's proxy settings cannot be set here")

// ProxyAddrs are the session's proxies the system's proxy settings point
// at, as host:port; either may be empty.
type ProxyAddrs struct {
	HTTP  string
	SOCKS string
}

// heldProxy is where the system's proxy settings point while the engine
// has them, and how to put them back.
type heldProxy struct {
	at      ProxyAddrs
	restore func()
}

// holdSystemProxy points the system's proxy settings at s's proxies if
// its settings ask for that, and lets go of them otherwise, s nil
// included. Settings that already point there are left as they are, so
// that a switch to another profile changes nothing in the system. It is
// called from the run loop alone.
func (e *Engine) holdSystemProxy(s *session) error {
	var want ProxyAddrs
	if s != nil && s.systemProxy {
		want = ProxyAddrs{HTTP: here(s.http.addr()), SOCKS: here(s.socks.addr())}
		if want == (ProxyAddrs{}) {
			return errors.New("the system's proxy: the session has no proxy to point it at")
		}
	}
	held := &e.proxyHeld
	if held.restore != nil && held.at == want {
		return nil
	}
	if held.restore != nil {
		held.restore()
		*held = heldProxy{}
	}
	if want == (ProxyAddrs{}) {
		return nil
	}
	if e.cfg.SystemProxy == nil {
		return ErrNoSystemProxy
	}
	restore, err := e.cfg.SystemProxy(want)
	if err != nil {
		return fmt.Errorf("the system's proxy: %w", err)
	}
	*held = heldProxy{at: want, restore: restore}
	return nil
}

// here is how the system's own programs reach a proxy that listens at addr: one that is on
// every address of the device, they reach on the loopback.
func here(addr string) string {
	if at, err := netip.ParseAddrPort(addr); err == nil && at.Addr().IsUnspecified() {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), at.Port()).String()
	}
	return addr
}

// closeListeners closes the session's proxies at once, so that the next
// session finds their addresses free.
func (s *session) closeListeners() {
	s.socks.close()
	s.http.close()
	if s.tun != nil {
		s.tun.close()
	}
}
