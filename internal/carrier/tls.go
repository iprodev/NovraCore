// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"
)

// Fingerprint names the TLS client whose handshake is imitated on
// connections to TLS and HTTPS resolvers. A censor that cannot read a
// connection can still tell clients apart by the first message of the
// handshake, and Go's own is rare enough among ordinary traffic to be
// singled out.
type Fingerprint string

// Fingerprints. The zero value means FingerprintChrome.
const (
	FingerprintChrome  Fingerprint = "chrome"
	FingerprintFirefox Fingerprint = "firefox"
	FingerprintSafari  Fingerprint = "safari"
	// FingerprintGo is Go's own handshake, imitating nothing.
	FingerprintGo Fingerprint = "go"
)

// hellos are the handshakes imitated for each fingerprint; the latest of
// each browser that the library knows.
var hellos = map[Fingerprint]utls.ClientHelloID{
	FingerprintChrome:  utls.HelloChrome_Auto,
	FingerprintFirefox: utls.HelloFirefox_Auto,
	FingerprintSafari:  utls.HelloSafari_Auto,
}

// ParseFingerprint checks a fingerprint name. The empty name is Chrome.
func ParseFingerprint(s string) (Fingerprint, error) {
	f := Fingerprint(s)
	if f == "" {
		return FingerprintChrome, nil
	}
	if _, ok := hellos[f]; !ok && f != FingerprintGo {
		return "", fmt.Errorf("carrier: unknown TLS fingerprint %q (want chrome, firefox, safari or go)", s)
	}
	return f, nil
}

// browserProtocols is what browsers offer by ALPN.
var browserProtocols = []string{"h2", "http/1.1"}

// dialTLS connects to e and completes a TLS handshake that looks like the
// chosen client's, with the certificate verified. protocols is what to
// offer by ALPN; nil means what a browser offers. It returns the
// connection and the protocol the resolver chose.
func (o Options) dialTLS(ctx context.Context, e Endpoint, protocols []string) (net.Conn, string, error) {
	fingerprint, err := ParseFingerprint(string(o.Fingerprint))
	if err != nil {
		return nil, "", err
	}
	raw, err := o.dial(ctx, e.Addr)
	if err != nil {
		return nil, "", err
	}

	if fingerprint == FingerprintGo {
		if protocols == nil {
			protocols = browserProtocols
		}
		conn := tls.Client(raw, &tls.Config{
			ServerName: e.serverName(), RootCAs: o.Roots, NextProtos: protocols, MinVersion: tls.VersionTLS12,
		})
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, "", err
		}
		return conn, conn.ConnectionState().NegotiatedProtocol, nil
	}

	// The browser's handshake, with only the ALPN list changed if asked.
	spec, err := utls.UTLSIdToSpec(hellos[fingerprint])
	if err != nil {
		raw.Close()
		return nil, "", err
	}
	if protocols != nil {
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = protocols
			}
		}
	}
	conn := utls.UClient(raw, &utls.Config{ServerName: e.serverName(), RootCAs: o.Roots}, utls.HelloCustom)
	if err := conn.ApplyPreset(&spec); err != nil {
		raw.Close()
		return nil, "", err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, "", err
	}
	return conn, conn.ConnectionState().NegotiatedProtocol, nil
}
