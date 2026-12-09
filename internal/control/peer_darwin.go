// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func peerOf(fd int) (Peer, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return Peer{}, fmt.Errorf("control: who is at the other end: %w", err)
	}
	p := Peer{UID: cred.Uid, Groups: []uint32{}}
	for i := 0; i < int(cred.Ngroups) && i < len(cred.Groups); i++ {
		p.Groups = append(p.Groups, cred.Groups[i])
	}
	if len(p.Groups) > 0 {
		p.GID = p.Groups[0]
	}
	if pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID); err == nil {
		p.PID = int32(pid)
	}
	return p, nil
}

// groupsOf is not needed here: the system gives the groups with the user.
func groupsOf(int32, uint32) []uint32 { return nil }
