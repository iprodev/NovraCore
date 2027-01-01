// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import "testing"

func TestOlderKernels(t *testing.T) {
	for release, older := range map[string]bool{
		"3.18.71": true, "4.4.302-perf+": true, "4.14.190-perf-g1b2c3d4": true, "4.16.0": true,
		"4.17.0": false, "4.19.113-26203352": false, "5.10.43-android12-9": false, "6.6.30": false,
		"": false, "unknown": false, "4": false,
	} {
		if got := olderThan(release, 4, 17); got != older {
			t.Errorf("%q is older than 4.17: %v", release, got)
		}
	}
}
