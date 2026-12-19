// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package service

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"

	"github.com/iprodev/novracore/internal/control"
)

// openSocket lets anyone connect to the control socket at path.
func openSocket(path string) error { return os.Chmod(path, 0o666) }

// admitter returns what decides who may use the control socket of an
// engine that serves the members of group: root and the engine's own user
// may do everything, the members of the group everything but name files,
// and anyone else nothing, with the command that would let them in.
func admitter(group string) (func(net.Conn) (control.Access, error), error) {
	g, err := user.LookupGroup(group)
	if err != nil {
		return nil, fmt.Errorf("the group whose members may use the engine: %w", err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("the group %s: its number is %q", group, g.Gid)
	}
	own := uint32(os.Getuid())
	return func(conn net.Conn) (control.Access, error) {
		p, err := control.PeerOf(conn)
		if err != nil {
			return 0, err
		}
		switch {
		case p.UID == 0 || p.UID == own:
			return control.AccessAll, nil
		case p.InGroup(uint32(gid)):
			return control.AccessUser, nil
		}
		name := strconv.FormatUint(uint64(p.UID), 10)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
		return 0, fmt.Errorf("this engine serves root and the members of the group %s, and %s is not one; to let them in: sudo usermod -aG %s %s", group, name, group, name)
	}, nil
}
