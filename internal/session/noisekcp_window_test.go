// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import "testing"

func TestKCPSendWindow(t *testing.T) {
	for mtu, want := range map[int]int{1200: 64, 932: 72, 458: 151, 173: 256, 60: 256} {
		if got := kcpSendWindow(mtu); got != want {
			t.Errorf("window for MTU %d: %d packets, want %d", mtu, got, want)
		}
	}
}
