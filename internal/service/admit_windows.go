// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"

	"github.com/iprodev/novracore/internal/control"
)

// socketAccess is who may open the control socket: SYSTEM and the
// administrators all of it, the users who are signed in to read and write
// it, which is all connecting takes.
const socketAccess = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;AU)"

// openSocket lets the signed-in users connect to the control socket at
// path. The directory it is in may stay closed to them: Windows lets
// anyone through a directory to a file they may open.
func openSocket(path string) error {
	sd, err := windows.SecurityDescriptorFromString(socketAccess)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// admitter returns what decides who may use the control socket of the
// system's engine on Windows: who could open the socket may do
// everything but name files for the engine to read. Windows says nothing
// of who is at the other end of such a socket, so group is not looked
// at.
func admitter(group string) (func(net.Conn) (control.Access, error), error) {
	if group == "" {
		return nil, fmt.Errorf("no group")
	}
	return func(net.Conn) (control.Access, error) { return control.AccessUser, nil }, nil
}
