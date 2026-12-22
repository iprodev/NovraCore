// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	utls "github.com/refraction-networking/utls"
)

// ErrECHRejected is what a handshake with Encrypted ClientHello fails with
// where the far end does not take it and gives no configuration of its own
// to ask with instead. The name was not sent in the clear, and it is not
// asked for in the clear after it: whoever asked for ECH asked not to have
// it seen.
var ErrECHRejected = errors.New("the server refused the encrypted name (ECH) and gave no other configuration for it")

// ParseECH reads ECH configurations as options have them: by name, an
// ECHConfigList in base64, as a DNS HTTPS record gives it. The names come
// out in lower case.
func ParseECH(configs map[string]string) (map[string][]byte, error) {
	var out map[string][]byte
	for name, config := range configs {
		b, err := base64.StdEncoding.DecodeString(config)
		if err != nil || len(b) < 4 {
			return nil, fmt.Errorf("ech: the configuration of %q is not an ECHConfigList in base64", name)
		}
		if out == nil {
			out = map[string][]byte{}
		}
		out[strings.ToLower(name)] = b
	}
	return out, nil
}

// checkECH refuses what cannot send an encrypted hello: Safari's has no
// place for it, and what is made of it no server can read.
func checkECH(f Fingerprint, configs map[string][]byte) error {
	if len(configs) > 0 && f == FingerprintSafari {
		return errors.New("ech: not with the fingerprint of safari, whose hello has no place for it")
	}
	return nil
}

// learnedECH holds, by name, the configuration a server gave when it
// refused the one it was asked with (it changes its keys now and then): it
// goes before the one of the options for as long as the program runs.
var learnedECH sync.Map

// ECHFor is the ECH configuration to ask for name with: what its server
// gave last, else what the options say; nil where they have none for it.
func (o Options) ECHFor(name string) []byte {
	name = strings.ToLower(name)
	given := o.ECH[name]
	if given == nil {
		return nil
	}
	if v, ok := learnedECH.Load(name); ok {
		return v.([]byte)
	}
	return given
}

// AgainWithECH looks at how a handshake for name failed: where the server
// refused the configuration it was asked with and gave another, that is
// kept for name, and again is true: a new connection is to be made, once.
// Where it gave none, the error is ErrECHRejected; any other failure is
// returned as it is.
func AgainWithECH(name string, err error) (again bool, _ error) {
	var retry []byte
	var ours *tls.ECHRejectionError
	var theirs *utls.ECHRejectionError
	switch {
	case errors.As(err, &ours):
		retry = ours.RetryConfigList
	case errors.As(err, &theirs):
		retry = theirs.RetryConfigList
	default:
		return false, err
	}
	name = strings.ToLower(name)
	if len(retry) == 0 {
		// What was learned is refused too: the options' is asked with
		// next time.
		learnedECH.Delete(name)
		return false, fmt.Errorf("%w: %w", ErrECHRejected, err)
	}
	learnedECH.Store(name, retry)
	return true, err
}

// refusedBy looks at the certificates shown by a server that refused the
// encrypted hello, err being what the handshake failed with: as a browser
// does, they have to be for the name of the configuration, the one seen on
// the way, for the new configuration it gives to be taken from it. It
// returns what the handshake failed with.
func (o Options) refusedBy(list []byte, certs []*x509.Certificate, err error) error {
	if len(certs) == 0 {
		return errors.New("carrier: the server that refused ECH showed no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, bad := certs[0].Verify(x509.VerifyOptions{Roots: o.Roots, Intermediates: inter, DNSName: ECHPublicName(list)}); bad != nil {
		return &tls.CertificateVerificationError{UnverifiedCertificates: certs, Err: bad}
	}
	return err
}

// DialTLS makes a connection with dial and a TLS handshake over it as
// HandshakeTLS does. Where the server refuses the ECH configuration it was
// asked with and gives another, it is asked once more, with that, over a
// connection of its own.
func (o Options) DialTLS(ctx context.Context, name string, protocols []string, dial func(context.Context) (net.Conn, error)) (net.Conn, string, error) {
	for tried := false; ; tried = true {
		raw, err := dial(ctx)
		if err != nil {
			return nil, "", err
		}
		conn, protocol, err := o.HandshakeTLS(ctx, raw, name, protocols)
		if err == nil {
			return conn, protocol, nil
		}
		again, err := AgainWithECH(name, err)
		if !again {
			return nil, "", err
		}
		if tried {
			return nil, "", fmt.Errorf("%w: %w", ErrECHRejected, err)
		}
	}
}

// ECHPublicName is the name an ECHConfigList has seen in place of the one
// asked for: that of its first configuration of the kind in use.
func ECHPublicName(list []byte) string {
	if len(list) < 2 {
		return ""
	}
	for b := list[2:]; len(b) >= 4; {
		kind, n := int(b[0])<<8|int(b[1]), int(b[2])<<8|int(b[3])
		if len(b) < 4+n {
			return ""
		}
		c := b[4 : 4+n]
		b = b[4+n:]
		if kind != 0xfe0d {
			continue
		}
		// The key's number and kind, the key, the suites, the longest
		// name, then the public name; each of the parts with its length.
		skip := func(lenBytes int) bool {
			if len(c) < lenBytes {
				return false
			}
			n := 0
			for _, x := range c[:lenBytes] {
				n = n<<8 | int(x)
			}
			if len(c) < lenBytes+n {
				return false
			}
			c = c[lenBytes+n:]
			return true
		}
		if len(c) < 3 {
			return ""
		}
		c = c[3:]
		if !skip(2) || !skip(2) || len(c) < 2 || len(c) < 2+int(c[1]) {
			return ""
		}
		name := string(c[2 : 2+int(c[1])])
		if net.ParseIP(name) != nil {
			return ""
		}
		return name
	}
	return ""
}
