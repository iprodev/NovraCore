// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// DialCode says why a dial failed. The values are the SOCKS5 reply codes
// (RFC 1928, section 6), so a code can travel unchanged from a remote
// relay to a local SOCKS5 client.
type DialCode uint8

// Dial outcomes.
const (
	DialOK                  DialCode = 0
	DialGeneralFailure      DialCode = 1
	DialNotAllowed          DialCode = 2
	DialNetworkUnreachable  DialCode = 3
	DialHostUnreachable     DialCode = 4
	DialConnectionRefused   DialCode = 5
	DialTimeout             DialCode = 6
	DialCommandNotSupported DialCode = 7
	DialAddrTypeUnsupported DialCode = 8
)

var dialCodeText = map[DialCode]string{
	DialOK:                  "succeeded",
	DialGeneralFailure:      "general failure",
	DialNotAllowed:          "not allowed",
	DialNetworkUnreachable:  "network unreachable",
	DialHostUnreachable:     "host unreachable",
	DialConnectionRefused:   "connection refused",
	DialTimeout:             "timed out",
	DialCommandNotSupported: "command not supported",
	DialAddrTypeUnsupported: "address type not supported",
}

// String describes the code.
func (c DialCode) String() string {
	if s, ok := dialCodeText[c]; ok {
		return s
	}
	return fmt.Sprintf("code %d", uint8(c))
}

// DialError is a failed dial with a known cause.
type DialError struct {
	Code DialCode
	Err  error
	// Told is that the far end of a tunnel said so: the destination was
	// not reached, but the tunnel answers.
	Told bool
}

func (e *DialError) Error() string {
	if e.Err == nil {
		return "dial: " + e.Code.String()
	}
	return fmt.Sprintf("dial: %s: %v", e.Code, e.Err)
}

func (e *DialError) Unwrap() error { return e.Err }

// CodeOf classifies err. A *DialError anywhere in the chain wins; otherwise
// common network errors are mapped, and everything else is a general failure.
// A nil error is DialOK.
func CodeOf(err error) DialCode {
	if err == nil {
		return DialOK
	}
	var de *DialError
	if errors.As(err, &de) {
		return de.Code
	}
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return DialHostUnreachable
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return DialTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return DialConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return DialNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return DialHostUnreachable
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return DialTimeout
	}
	return DialGeneralFailure
}
