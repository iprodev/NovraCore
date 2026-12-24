// SPDX-License-Identifier: AGPL-3.0-or-later

// Package provision makes profiles that need something set up first: a
// device registered with a service, whose keys the profile then holds.
package provision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
)

// WARPOptions say what WARP profile to make.
type WARPOptions struct {
	// Client is the API the device is registered with; nil means
	// Cloudflare's, reached from this device.
	Client *warp.Client
	// Below is the chain WARP is reached through, without an exit: its
	// carrier, and in Via the exits WARP sits on. The zero value is the
	// network itself.
	Below config.Chain
	// ID and Name are the profile's; empty means "warp" and "WARP".
	ID, Name string
	// MASQUEFirst puts MASQUE before WireGuard in what is tried.
	MASQUEFirst bool
	// Endpoint, if set, is where the tunnel tried first is reached, in
	// place of what the API names.
	Endpoint string
	// Note, if set, is told what did not go as wished and does not keep
	// the profile from working.
	Note func(string)
}

// WARP registers a new WARP device and returns a profile that reaches the
// internet through it: one chain for each of WARP's tunnels, in the order
// they are tried — WireGuard, MASQUE, and MASQUE over HTTP/2, which is the
// slowest and gets through where the others do not; or MASQUE first.
//
// Registering accepts Cloudflare's terms of service for WARP; the caller
// says so to whoever asked. The profile holds the device's keys.
func WARP(ctx context.Context, o WARPOptions) (config.Profile, error) {
	note := o.Note
	if note == nil {
		note = func(string) {}
	}
	client := o.Client
	if client == nil {
		client = &warp.Client{}
	}
	below := o.Below
	if below.Carrier.Type == "" {
		below.Carrier = config.Stage{Type: carrier.DirectName}
	}
	if o.Endpoint != "" {
		if _, err := transport.ParseAddress(o.Endpoint); err != nil {
			return config.Profile{}, fmt.Errorf("%w: the endpoint: %v", config.ErrInvalid, err)
		}
	}
	id, name := o.ID, o.Name
	if id == "" {
		id = "warp"
	}
	if name == "" {
		name = "WARP"
	}
	if len(id) > 64 {
		id = id[:64]
	}

	device, err := client.Register(ctx)
	if err != nil {
		return config.Profile{}, err
	}
	// The device's name at the API goes into every exit: Cloudflare
	// knows a device by one key at a time, and it is what lets the exit
	// that is used bring the device over to its tunnel.
	named := map[string]any{"id": device.ID, "token": device.Token}
	if client.BaseURL != "" {
		named["api"] = client.BaseURL
	}
	inside := make([]string, len(device.Addresses))
	for i, a := range device.Addresses {
		inside[i] = a.String()
	}
	wireGuard := map[string]any{
		"private_key":     base64.StdEncoding.EncodeToString(device.PrivateKey),
		"peer_public_key": base64.StdEncoding.EncodeToString(device.PeerPublicKey),
		"reserved":        []int{int(device.Reserved[0]), int(device.Reserved[1]), int(device.Reserved[2])},
		"endpoint":        device.Endpoint.String(),
		"addresses":       inside,
		"device":          named,
	}

	// The second key, for MASQUE. Enrolling it now tells where the MASQUE
	// endpoint is and which key it presents; the device is then brought
	// back to WireGuard, unless MASQUE is what the profile is to try
	// first. Neither step is needed for the profile to work: an exit that
	// finds the device on the other tunnel asks the API itself.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return config.Profile{}, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return config.Profile{}, err
	}
	viaMASQUE := map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(private),
		"endpoint":    places.Initial().HTTP3.Endpoints(1, false)[0].String(), // where WARP's clients go that are told nothing
		"addresses":   inside,
		"device":      named,
	}
	onMASQUE := false
	if m, err := client.EnrollMASQUE(ctx, device.ID, device.Token, key); err != nil {
		if ctx.Err() != nil {
			return config.Profile{}, ctx.Err()
		}
		note(fmt.Sprintf("the MASQUE key could not be enrolled now (%v); the MASQUE exit asks again when it is used", err))
	} else {
		onMASQUE = true
		viaMASQUE["endpoint"] = m.Endpoint.String()
		addresses := make([]string, len(m.Addresses))
		for i, a := range m.Addresses {
			addresses[i] = a.String()
		}
		viaMASQUE["addresses"] = addresses
		if m.EndpointPin != nil {
			viaMASQUE["pins"] = []string{hex.EncodeToString(m.EndpointPin)}
		}
	}
	if onMASQUE && !o.MASQUEFirst {
		public, err := device.PublicKey()
		if err != nil {
			return config.Profile{}, err
		}
		if err := client.EnrollWireGuard(ctx, device.ID, device.Token, public); err != nil {
			if ctx.Err() != nil {
				return config.Profile{}, ctx.Err()
			}
			note(fmt.Sprintf("the device could not be brought back to WireGuard now (%v); the WireGuard exit asks again when it is used", err))
		}
	}

	// The same tunnel over HTTP/2, for where QUIC does not get through:
	// the same key and device, the same address on the port HTTPS has.
	viaH2 := map[string]any{}
	for k, v := range viaMASQUE {
		viaH2[k] = v
	}
	if at, err := netip.ParseAddrPort(viaMASQUE["endpoint"].(string)); err == nil {
		viaH2["endpoint"] = netip.AddrPortFrom(at.Addr(), warp.MASQUEPort).String()
	}

	type exitStage struct {
		name    string
		options map[string]any
	}
	order := []exitStage{{exit.WarpWGName, wireGuard}, {exit.WarpMASQUEName, viaMASQUE}, {exit.WarpMASQUEH2Name, viaH2}}
	if o.MASQUEFirst {
		order = []exitStage{order[1], order[2], order[0]}
	}
	if o.Endpoint != "" {
		order[0].options["endpoint"] = o.Endpoint
	}
	profile := config.Profile{Schema: config.SchemaVersion, ID: id, Name: name}
	for _, e := range order {
		raw, err := json.Marshal(e.options)
		if err != nil {
			return config.Profile{}, err
		}
		c := below
		c.Exit = config.Stage{Type: e.name, Options: raw}
		profile.Chains = append(profile.Chains, c)
	}
	if err := profile.Validate(); err != nil {
		return config.Profile{}, err
	}
	return profile, nil
}
