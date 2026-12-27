// SPDX-License-Identifier: AGPL-3.0-or-later

// Package udpfrag says whether a server's UDP sockets may send a datagram that is
// larger than the line takes in fragments. A system does so by itself; some
// providers take fragments of UDP for an attack, or drop them, and an operator can
// have none leave the server at all.
//
// It is a setting of each socket: with it, the system refuses a datagram that does
// not fit the line it goes out over, and marks the others so that no router on the
// way cuts them up either. It is changed on the sockets that are open, too.
package udpfrag

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"weak"
)

// ErrUnsupported is returned where the system has no such setting.
var ErrUnsupported = errors.New("this system cannot keep UDP datagrams from being sent in fragments")

// Sockets are a server's UDP sockets, and whether they may send fragments: they
// may, of a zero value. A nil *Sockets does nothing.
type Sockets struct {
	mu    sync.Mutex
	never bool
	open  []*socket
	// prune is how many there are when those that are closed are dropped next.
	prune int
}

// socket is one of them. The connection is not kept from being collected.
type socket struct {
	conn weak.Pointer[net.UDPConn]
	// was is how it was set before it was changed here, where it was.
	was     setting
	changed bool
}

// Keep has c go by what holds, now and from now on, until it is closed. An error
// says that c may send fragments though none is to leave: it is not to be used.
func (s *Sockets) Keep(c *net.UDPConn) error {
	if s == nil || c == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := &socket{conn: weak.Make(c)}
	if s.never {
		if err := k.set(true); err != nil {
			return err
		}
	}
	if s.open = append(s.open, k); len(s.open) >= max(s.prune, 64) {
		s.each(func(*socket) error { return nil })
		s.prune = 2 * len(s.open)
	}
	return nil
}

// Never has none of the sockets send a fragment from now on, or has them all as the
// system had them. Of an error, all are as they were.
func (s *Sockets) Never(never bool) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if never == s.never {
		return nil // each was set as it was opened
	}
	if never && !supported() {
		return ErrUnsupported
	}
	err := s.each(func(k *socket) error { return k.set(never) })
	if err != nil {
		s.each(func(k *socket) error { return k.set(!never) })
		return err
	}
	s.never = never
	return nil
}

// each calls do for every socket that is open, and drops the others. Called with
// s.mu held.
func (s *Sockets) each(do func(*socket) error) error {
	var first error
	kept := s.open[:0]
	for _, k := range s.open {
		if !k.isOpen() {
			continue
		}
		if err := do(k); err != nil && k.isOpen() && first == nil {
			first = err
		}
		kept = append(kept, k)
	}
	clear(s.open[len(kept):])
	s.open = kept
	return first
}

// raw returns the socket itself; false once it is closed.
func (k *socket) raw() (syscall.RawConn, bool) {
	c := k.conn.Value()
	if c == nil {
		return nil, false
	}
	raw, err := c.SyscallConn()
	return raw, err == nil
}

func (k *socket) isOpen() bool {
	raw, ok := k.raw()
	return ok && raw.Control(func(uintptr) {}) == nil
}

// set has the socket send no fragments, or puts it back as it was.
func (k *socket) set(never bool) error {
	if k.changed == never {
		return nil
	}
	raw, ok := k.raw()
	if !ok {
		return net.ErrClosed
	}
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		if never {
			k.was, err = forbid(fd)
		} else {
			err = restore(fd, k.was)
		}
	}); cerr != nil {
		return cerr
	}
	if err == nil {
		k.changed = never
	}
	return err
}
