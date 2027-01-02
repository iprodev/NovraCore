// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import "net"

// Behind says of a connection how much came on it that was not read yet, less than 0 where the
// system does not tell, and whether it is over with that: its far end has closed it.
type Behind func() (n int, over bool)

// Backed is a connection through a tunnel in which what is written may wait for its turn among
// others', whose comes first being told by how much each has to say. BackedBy gives it what
// waits behind what it is given to write; and, dropped, that what an application had not said yet
// when it closed its connection is of no use to anyone.
type Backed interface {
	BackedBy(behind Behind, dropped bool)
}

// waiter is a connection that says what Behind does of itself.
type waiter interface {
	Waits() (n int, over bool)
}

// EndsWhole reports whether an application that closes a connection to port has done with it,
// both ways: none of HTTP, TLS or a messenger says all it has to and then waits for an answer
// with its own side closed, as some others do.
func EndsWhole(port uint16) bool { return port == 443 || port == 80 || port == 5222 }

// back gives to, or what it wraps, what waits on from, where both can say.
func back(to, from net.Conn, dropped bool) {
	b, ok := under[Backed](to)
	if !ok {
		return
	}
	if w, ok := under[waiter](from); ok {
		b.BackedBy(w.Waits, dropped)
	} else if tc, ok := under[*net.TCPConn](from); ok {
		if raw, err := tc.SyscallConn(); err == nil {
			b.BackedBy(func() (int, bool) { return waits(raw) }, dropped)
		}
	}
}

// under is the T that c is, or wraps.
func under[T any](c net.Conn) (t T, ok bool) {
	for c != nil {
		if t, ok = c.(T); ok {
			return t, true
		}
		w, wraps := c.(interface{ NetConn() net.Conn })
		if !wraps {
			break
		}
		c = w.NetConn()
	}
	return t, false
}
