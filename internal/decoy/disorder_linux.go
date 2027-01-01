// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

const disorders = true

// outOfOrder writes first, to go through ttl routers alone, and then second, as
// far as the server. Where first is more than one packet, as where the name is
// behind a long key, only its first is lost, and the rest goes ahead of second:
// what is lost Linux sends again a packet for each answer, so that every one
// more would take another round trip.
func outOfOrder(c *net.TCPConn, first, second []byte, ttl int) error {
	c.SetNoDelay(true)
	raw, err := c.SyscallConn()
	if err != nil {
		return errors.Join(errNothingSent, err)
	}
	six := isSix(c)
	set := func(ttl int) (err error) {
		cerr := raw.Control(func(fd uintptr) { err = setTTL(int(fd), six, ttl) })
		return errors.Join(cerr, err)
	}
	if err := set(ttl); err != nil {
		return errors.Join(errNothingSent, err)
	}
	var rest []byte
	raw.Control(func(fd uintptr) {
		if n, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG); err == nil && n > 0 && n < len(first) {
			first, rest = first[:n], first[n:]
		}
	})
	n, werr := c.Write(first)
	if werr == nil {
		raw.Control(func(fd uintptr) { waitSent(int(fd)) })
	}
	switch err := set(-1); {
	case n == 0 && werr != nil:
		return errors.Join(errNothingSent, werr)
	case werr != nil || err != nil:
		return errors.Join(werr, err)
	}
	if len(rest) > 0 {
		if _, err := c.Write(rest); err != nil {
			return err
		}
	}
	_, err = c.Write(second)
	return err
}

// waitSent waits until what is queued on fd was given to the network, with the
// TTL that was set.
func waitSent(fd int) {
	for end := time.Now().Add(leavesWithin); time.Now().Before(end); time.Sleep(time.Millisecond) {
		info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil || info.Notsent_bytes == 0 {
			return
		}
	}
}
