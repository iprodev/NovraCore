// SPDX-License-Identifier: AGPL-3.0-or-later

// Package transport defines the vocabulary every Novra connection is built
// from: addresses, capabilities, stages and the registry that turns profile
// names into stage constructors.
//
// An outbound connection is a chain of stages, listed from the top down:
//
//	Exit  [Exit ...]  [Session  [Wire]]  Carrier
//
// Each stage requires a set of capabilities from the stage directly below it
// and provides a set of capabilities to the stage directly above it.
// ValidateChain checks both the shape and the capabilities of a chain before
// any socket is opened. See docs/ARCHITECTURE.md, section 4.
package transport
