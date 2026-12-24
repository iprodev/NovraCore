// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

// The tests that make TLS stand outside the package: what makes it here,
// carrier, stands on this one.
var (
	Send         = send
	DistanceWith = distance
	Again        = again
	TTLControl   = ttlControl
)
