// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func noopFactory(context.Context, Env, Stage, json.RawMessage) (Stage, error) { return nil, nil }

// Specs shaped like the v1 implementations described in the architecture.
var (
	dnsCarrier    = Spec{Kind: KindCarrier, Name: "dns", Provides: CapLink, New: noopFactory}
	udpCarrier    = Spec{Kind: KindCarrier, Name: "udp", Provides: CapLink, New: noopFactory}
	directCarrier = Spec{Kind: KindCarrier, Name: "direct", Provides: CapStream | CapDatagram, New: noopFactory}
	dnsWire       = Spec{Kind: KindWire, Name: "dns", Requires: CapLink, Provides: CapLink, New: noopFactory}
	noiseKCP      = Spec{Kind: KindSession, Name: "noise-kcp", Requires: CapLink, Provides: CapTunnel, New: noopFactory}
	relayExit     = Spec{Kind: KindExit, Name: "relay", Requires: CapTunnel, Provides: CapStream, New: noopFactory}
	masqueH3      = Spec{Kind: KindExit, Name: "warp-masque-h3", Requires: CapDatagram, Provides: CapStream | CapDatagram, New: noopFactory}
	masqueH2      = Spec{Kind: KindExit, Name: "warp-masque-h2", Requires: CapStream, Provides: CapStream | CapDatagram, New: noopFactory}
)

func TestValidateChain(t *testing.T) {
	tests := []struct {
		name  string
		chain []Spec
		ok    bool
	}{
		{"exit over carrier", []Spec{masqueH3, directCarrier}, true},
		{"exit over dns tunnel", []Spec{relayExit, noiseKCP, dnsWire, dnsCarrier}, true},
		{"warp h2 over dns tunnel", []Spec{masqueH2, relayExit, noiseKCP, dnsWire, dnsCarrier}, true},
		{"nested exits", []Spec{masqueH2, masqueH3, directCarrier}, true},
		{"session without wire", []Spec{relayExit, noiseKCP, udpCarrier}, true},

		{"empty", nil, false},
		{"no exit", []Spec{noiseKCP, dnsWire, dnsCarrier}, false},
		{"no carrier", []Spec{relayExit, noiseKCP, dnsWire}, false},
		{"wire without session", []Spec{masqueH3, dnsWire, dnsCarrier}, false},
		{"two carriers", []Spec{relayExit, directCarrier, dnsCarrier}, false},
		{"exit below session", []Spec{relayExit, noiseKCP, relayExit, directCarrier}, false},
		{"h2 needs streams, not a tunnel", []Spec{masqueH2, noiseKCP, dnsWire, dnsCarrier}, false},
		{"h3 needs datagrams", []Spec{masqueH3, relayExit, noiseKCP, dnsWire, dnsCarrier}, false},
		{"session needs a link", []Spec{relayExit, noiseKCP, directCarrier}, false},
		{"relay needs a tunnel", []Spec{relayExit, dnsCarrier}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateChain(tt.chain)
			if tt.ok && err != nil {
				t.Fatalf("ValidateChain: unexpected error: %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrBadChain) {
				t.Fatalf("ValidateChain error = %v, want ErrBadChain", err)
			}
		})
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	for _, s := range []Spec{dnsCarrier, directCarrier, noiseKCP, relayExit} {
		if err := r.Register(s); err != nil {
			t.Fatalf("Register(%s %q): %v", s.Kind, s.Name, err)
		}
	}

	if err := r.Register(dnsCarrier); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate Register error = %v, want ErrDuplicate", err)
	}

	got, err := r.Lookup(KindSession, "noise-kcp")
	if err != nil || got.Name != "noise-kcp" || got.Provides != noiseKCP.Provides {
		t.Errorf("Lookup(session, noise-kcp) = %+v, %v", got, err)
	}
	if _, err := r.Lookup(KindExit, "noise-kcp"); !errors.Is(err, ErrUnknown) {
		t.Errorf("Lookup with wrong kind error = %v, want ErrUnknown", err)
	}

	if names := r.Names(KindCarrier); !reflect.DeepEqual(names, []string{"direct", "dns"}) {
		t.Errorf("Names(carrier) = %v, want [direct dns]", names)
	}
}

func TestRegistryRejectsBadSpecs(t *testing.T) {
	bad := []Spec{
		{Kind: KindCarrier, Name: "", Provides: CapStream, New: noopFactory},
		{Kind: KindCarrier, Name: "x", Provides: CapStream},
		{Kind: 0, Name: "x", Provides: CapStream, New: noopFactory},
		{Kind: KindCarrier, Name: "x", Requires: CapStream, Provides: CapStream, New: noopFactory},
		{Kind: KindExit, Name: "x", Requires: CapStream, New: noopFactory},
	}
	r := NewRegistry()
	for _, s := range bad {
		if err := r.Register(s); !errors.Is(err, ErrBadSpec) {
			t.Errorf("Register(%+v) error = %v, want ErrBadSpec", s, err)
		}
	}
}

func TestCapabilityString(t *testing.T) {
	tests := map[Capability]string{
		0:                       "none",
		CapStream:               "stream",
		CapDatagram:             "datagram",
		CapStream | CapDatagram: "stream|datagram",
		CapLink | CapTunnel:     "link|tunnel",
	}
	for c, want := range tests {
		if got := c.String(); got != want {
			t.Errorf("Capability(%d).String() = %q, want %q", c, got, want)
		}
	}
}

func TestDecodeOptions(t *testing.T) {
	var opts struct {
		Zone string `json:"zone"`
	}
	if err := DecodeOptions(json.RawMessage(`{"type":"dns","zone":"t.example.com"}`), &opts); err != nil || opts.Zone != "t.example.com" {
		t.Fatalf("DecodeOptions = %+v, %v", opts, err)
	}
	if err := DecodeOptions(nil, &opts); err != nil {
		t.Errorf("empty options: %v", err)
	}
	for _, bad := range []string{`{"zone":"x","extra":1}`, `[1]`, `{"zone":5}`} {
		if err := DecodeOptions(json.RawMessage(bad), &opts); !errors.Is(err, ErrBadOptions) {
			t.Errorf("DecodeOptions(%s) error = %v, want ErrBadOptions", bad, err)
		}
	}
}
