// SPDX-License-Identifier: AGPL-3.0-or-later

package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
)

func TestProbe(t *testing.T) {
	// An endpoint that answers.
	e := startEndpoint(t, nil)
	p := &Prober{Pins: []Pin{e.pin}}
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		rtt, err := p.Probe(ctx, netip.MustParseAddrPort(e.addr))
		cancel()
		if err != nil || rtt <= 0 || rtt > time.Second {
			t.Fatalf("probe %d of an endpoint that answers: %v after %v", i, err, rtt)
		}
	}
	// The name asked for is the one a tunnel asks for, or the one the
	// prober was given, and the key presented is the prober's own, made
	// for it. The stand-in notes a connection once its handshake is done,
	// which a probe does not always wait for; so each prober probes until
	// it has been noted.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	noted := func(p *Prober, name string) {
		t.Helper()
		for ctx.Err() == nil {
			if _, err := p.Probe(ctx, netip.MustParseAddrPort(e.addr)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
			e.mu.Lock()
			asked, device := e.name, e.device
			e.mu.Unlock()
			if key, ok := device.(*ecdsa.PublicKey); ok && asked == name && key.Equal(&p.key.PublicKey) {
				return
			}
		}
		t.Errorf("the endpoint never saw a probe for %q with the prober's key", name)
	}
	noted(p, ServerName)
	other := &Prober{Pins: []Pin{e.pin}, ServerName: "www.example.org"}
	noted(other, "www.example.org")
	if p.key.Equal(other.key) {
		t.Error("two probers present the same key")
	}

	// One that presents a key that is not pinned is not WARP's.
	stranger := &Prober{Pins: []Pin{{1, 2, 3}}}
	if _, err := stranger.Probe(ctx, netip.MustParseAddrPort(e.addr)); !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), hexOf(e.pin)) {
		t.Errorf("an endpoint with another key: %v", err)
	}
	if _, err := (&Prober{}).Probe(ctx, netip.MustParseAddrPort(e.addr)); !errors.Is(err, ErrUntrusted) {
		t.Errorf("no pins: %v", err)
	}

	// Nothing answers: that is said, within the time given.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	short, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer stop()
	start := time.Now()
	if _, err := p.Probe(short, silent.LocalAddr().(*net.UDPAddr).AddrPort()); !errors.Is(err, ErrNoAnswer) || time.Since(start) > 3*time.Second {
		t.Errorf("a silent endpoint, after %v: %v", time.Since(start), err)
	}
}

// An endpoint that turns the probe's key away, as WARP's must since the key
// is nobody's, has answered all the same.
func TestProbeOfAnEndpointThatDenies(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := PinOf(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.Listen(udp, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			return errors.New("who is this")
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer udp.Close()
	go func() {
		for {
			if _, err := ln.Accept(context.Background()); err != nil {
				return
			}
		}
	}()

	p := &Prober{Pins: []Pin{pin}}
	for i := range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		rtt, err := p.Probe(ctx, udp.LocalAddr().(*net.UDPAddr).AddrPort())
		cancel()
		if err != nil || rtt <= 0 {
			t.Fatalf("probe %d of an endpoint that denies: %v after %v", i, err, rtt)
		}
	}
}
