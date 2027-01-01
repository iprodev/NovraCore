// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

// deviceOptions name the WARP device an exit's key belongs to, for the
// registration API. They are what lets one device serve both WARP exits.
//
// Cloudflare knows a device by one key at a time: its WireGuard key, or its
// MASQUE key. A link for both exits holds both keys, and whichever exit is
// used finds out whether the device is on its tunnel and, if not, asks the
// API to put it there. Without these options an exit can only use the
// device as it is.
type deviceOptions struct {
	// ID and Token are the device's registration and the token that
	// speaks for it.
	ID    string `json:"id"`
	Token string `json:"token"`
	// API is the registration API's address, where it is not one of WARP's
	// lists (places.Lists.API).
	API string `json:"api"`
}

// warpHolds names what a WARP exit has to itself while it is up, so that
// no two are up together that would get in each other's way (see
// transport.Spec.Holds): its device, which is on one of its keys at a time
// and is moved between them by whichever exit needs the other; and its
// key, with which an endpoint keeps one session, the latest. The key is
// named by a digest of it, so that it is in no list of names.
func warpHolds(raw json.RawMessage) []string {
	var o struct {
		PrivateKey string         `json:"private_key"`
		Device     *deviceOptions `json:"device"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return nil
	}
	var names []string
	if o.Device != nil && o.Device.ID != "" {
		names = append(names, "warp device "+o.Device.ID)
	}
	if o.PrivateKey != "" {
		sum := sha256.Sum256([]byte(o.PrivateKey))
		names = append(names, "warp key "+hex.EncodeToString(sum[:8]))
	}
	return names
}

// PlausibleAPI reports whether a link's address for the API is one requests
// may be sent to. A link is taken on trust for where its tunnels go, but
// this is the one place it has HTTP requests made, with a token, and those
// go over TLS to a server that proves its name, or to this machine, where
// the tests have their stand-in.
func PlausibleAPI(address string) bool {
	if address == "" {
		return true
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && err == nil && ip.IsLoopback()
}

// deviceCallTimeout bounds what an exit asks of the API to move the device.
// Through a slow tunnel a request takes seconds; an API that is out of
// reach must not hold a chain up for much longer than its endpoint does.
const deviceCallTimeout = 20 * time.Second

// warpDevice is a device as the registration API knows it, reached through
// the stage below an exit.
type warpDevice struct {
	id, token string
	api       *warp.Client
	// patience bounds what is asked of the API to move the device.
	patience time.Duration
}

// newWarpDevice returns the device of the options, or nil without options.
// The API, where env says it is, is reached the way the endpoint is, through the
// stage below: where the endpoint is behind a tunnel, so is the API.
func newWarpDevice(name string, opts *deviceOptions, below transport.Stage, env transport.Env) (*warpDevice, error) {
	if opts == nil {
		return nil, nil
	}
	if opts.ID == "" || opts.Token == "" {
		return nil, fmt.Errorf("%w: exit %s: device: want id and token", transport.ErrBadOptions, name)
	}
	if !PlausibleAPI(opts.API) {
		return nil, fmt.Errorf("%w: exit %s: device: api: want an https address", transport.ErrBadOptions, name)
	}
	dialer, ok := below.(transport.StreamDialer)
	if !ok || !below.Capabilities().Has(transport.CapStream) {
		// Nothing below to reach the API through: the device stays as
		// it is.
		return nil, nil
	}
	ways := env.WARPOf()
	api := &warp.Client{BaseURL: opts.API, Routes: ways.API, Names: env.Names, Forms: ways.Forms}
	if below.Name() != carrier.DirectName {
		api.Dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			dst, err := transport.ParseAddress(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialStream(ctx, dst)
		}
	}
	return &warpDevice{id: opts.ID, token: opts.Token, patience: deviceCallTimeout, api: api}, nil
}
