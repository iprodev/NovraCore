// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux && !darwin

package control

func peerOf(int) (Peer, error) { return Peer{}, ErrNoPeer }

func groupsOf(int32, uint32) []uint32 { return nil }
