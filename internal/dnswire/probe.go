// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"crypto/rand"
	"fmt"
)

// ProbeQuery returns the query a client sends when it polls the server: a
// query in z for records of type rec, carrying no packets, from a fresh
// random client ID. A resolver that returns a tunnel answer to it can carry
// the tunnel.
func ProbeQuery(z Zone, p Profile, rec Record) ([]byte, error) {
	name, err := fullShape.encode(p.AppendUpstream(nil, NewClientID(), false, nil), z)
	if err != nil {
		return nil, err
	}
	return buildQuery(name, rec)
}

// LongestQueryName returns a random name in z, with its final dot, that is
// as long as a tunnel query can get, stealth or not, and laid out like
// one. A resolver that refuses it cannot carry the tunnel.
func LongestQueryName(z Zone, stealth bool) (string, error) {
	// Every label as short as the shape allows makes the longest name.
	s := shapeFor(stealth)
	s.maxLabel = s.minLabel
	payload := make([]byte, s.capacity(z))
	if _, err := rand.Read(payload); err != nil {
		return "", err
	}
	name, err := s.encode(payload, z)
	if err != nil {
		return "", err
	}
	return name.String(), nil
}

// CheckTunnelResponse reports whether resp is a tunnel answer in z: a
// successful response with intact records of type rec inside the zone.
func CheckTunnelResponse(resp []byte, z Zone, rec Record) error {
	_, got, _, err := parseAnswer(resp, z)
	if err == nil && got != rec {
		err = fmt.Errorf("dnswire: asked in %s, answered in %s", rec, got)
	}
	return err
}
