// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"errors"
	"runtime"
)

// ServiceName is the name the engine has among the system's services:
// the launchd label on macOS, the service's name on Windows, the unit's
// on Linux.
var ServiceName = map[string]string{"darwin": "app.iprodev.novrad", "windows": "Novra", "linux": "novrad"}[runtime.GOOS]

// SystemGroup is the group whose members the system's engine serves: on
// macOS every user who signs in is in staff; on Linux novra, which the
// package or Install makes. Windows has no use for it (admit_windows.go).
var SystemGroup = map[string]string{"darwin": "staff", "windows": "users"}[runtime.GOOS]

func init() {
	if SystemGroup == "" {
		SystemGroup = "novra"
	}
}

// ErrNoInstall is returned where the engine is not made a service of the
// system by Install.
var ErrNoInstall = errors.New("on this system the engine is not made a service by novrad install")

// SystemArgs are the arguments the system's engine runs with.
func SystemArgs() []string {
	return []string{"-dir", SystemDir, "-socket", SystemSocket, "-socket-group", SystemGroup}
}
