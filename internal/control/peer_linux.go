// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func peerOf(fd int) (Peer, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return Peer{}, fmt.Errorf("control: who is at the other end: %w", err)
	}
	return Peer{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}

// groupsOf returns the other groups of a process, from /proc. They count
// only while the process there is the peer's user's: one that went away,
// and whose number another process took, is not taken for the peer.
func groupsOf(pid int32, uid uint32) []uint32 {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return nil
	}
	defer f.Close()
	var groups []uint32
	same := false
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		key, value, ok := strings.Cut(lines.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		switch key {
		case "Uid":
			same = len(fields) > 0 && fields[0] == strconv.FormatUint(uint64(uid), 10)
		case "Groups":
			for _, field := range fields {
				if g, err := strconv.ParseUint(field, 10, 32); err == nil {
					groups = append(groups, uint32(g))
				}
			}
		}
	}
	if !same {
		return nil
	}
	return groups
}
