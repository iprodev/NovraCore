// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux && !darwin && !windows

package udpfrag

func supported() bool { return false }

type setting struct{}

func forbid(uintptr) (setting, error) { return setting{}, ErrUnsupported }
func restore(uintptr, setting) error  { return nil }
