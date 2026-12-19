// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import "errors"

// ServiceName is the name the engine has among the system's services:
// the launchd label on macOS, the service's name on Windows.
var ServiceName = map[bool]string{true: "app.iprodev.novrad", false: "Novra"}[isDarwin]

// SystemGroup is the group whose members the system's engine serves: on
// macOS every user who signs in is in staff. Windows has no use for it
// (admit_windows.go).
const SystemGroup = "staff"

// ErrNoInstall is returned where the engine is not made a service of the
// system by Install: there, packages do that (packaging/linux).
var ErrNoInstall = errors.New("on this system the engine is made a service by its package, not by novrad install")

// SystemArgs are the arguments the system's engine runs with.
func SystemArgs() []string {
	return []string{"-dir", SystemDir, "-socket", SystemSocket, "-socket-group", SystemGroup}
}
