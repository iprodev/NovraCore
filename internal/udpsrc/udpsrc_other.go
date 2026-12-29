// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package udpsrc

import "net/netip"

// Servers run on Linux; elsewhere a socket is as the system has it.

func ask(uintptr) bool              { return false }
func cameTo([]byte) (at netip.Addr) { return at }
func sendFrom(netip.Addr) []byte    { return nil }
func canCut(uintptr) bool           { return false }
func cutInto(int) []byte            { return nil }
func cannotCut(error) bool          { return false }
