// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"errors"
	"net"
	"os/user"
	"slices"
	"strconv"
)

// A Peer is the process at the other end of a connection to the control
// socket, as the system says it was when it connected.
type Peer struct {
	UID, GID uint32
	// PID is 0 where the system does not say.
	PID int32
	// Groups are the process's other groups, where the system says them.
	Groups []uint32
}

// ErrNoPeer is what PeerOf says on a system that does not tell who is at
// the other end of a socket.
var ErrNoPeer = errors.New("control: this system does not say who is at the other end of a socket")

// PeerOf returns who is at the other end of conn, a Unix socket.
func PeerOf(conn net.Conn) (Peer, error) {
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return Peer{}, errors.New("control: not a Unix socket")
	}
	raw, err := unix.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var p Peer
	var peerErr error
	if err := raw.Control(func(fd uintptr) { p, peerErr = peerOf(int(fd)) }); err != nil {
		return Peer{}, err
	}
	if peerErr != nil {
		return Peer{}, peerErr
	}
	if p.PID > 0 && p.Groups == nil {
		p.Groups = groupsOf(p.PID, p.UID)
	}
	return p, nil
}

// InGroup reports whether the peer is in the group: by its process's
// groups, as the system says them, or by the user database, so that a
// user added to the group is in it at once, before logging in again.
func (p Peer) InGroup(gid uint32) bool {
	if p.GID == gid || slices.Contains(p.Groups, gid) {
		return true
	}
	return userInGroup(p.UID, gid, lookupGroups)
}

// lookupGroups returns the groups the user database puts a user in.
func lookupGroups(uid uint32) ([]string, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, err
	}
	return u.GroupIds()
}

func userInGroup(uid, gid uint32, groups func(uint32) ([]string, error)) bool {
	ids, err := groups(uid)
	if err != nil {
		return false
	}
	return slices.Contains(ids, strconv.FormatUint(uint64(gid), 10))
}
