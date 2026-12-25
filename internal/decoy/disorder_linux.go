// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

const disorders = true

// outOfOrder writes first, to go through one router alone, and then second, as
// far as the server.
func outOfOrder(c *net.TCPConn, first, second []byte) error {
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
	if err := set(1); err != nil {
		return errors.Join(errNothingSent, err)
	}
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
