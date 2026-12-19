// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !darwin && !windows

package service

const isDarwin = false

// Install makes the program at self the system's engine, started with the
// system. Here packages do that.
func Install(self string) error { return ErrNoInstall }

// Uninstall stops the system's engine and takes it off the system's
// services; its profiles and settings stay.
func Uninstall() error { return ErrNoInstall }
