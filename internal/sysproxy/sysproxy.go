// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sysproxy points the system's proxy settings at the engine's
// proxies while it is connected, for a computer that uses Novra without a
// tunnel device: browsers and the other programs that follow the system's
// settings go through it, the rest of the system around it.
//
// What the settings were is written down before they are changed, and put
// back when the engine lets go of them; a run that was killed has them
// put back by the next (Recover). On macOS the settings are each network
// service's (networksetup), which needs root; on Windows they are each
// signed-in user's Internet settings, which browsers watch.
package sysproxy

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
)

// ErrUnsupported is returned where the system's proxy cannot be set.
var ErrUnsupported = errors.New("sysproxy: this system's proxy settings cannot be set")

// stateFile is the file in the state directory that holds the settings
// as they were, while they point at the engine.
const stateFile = "sysproxy.json"

// Addrs are the engine's proxies, as host:port; either may be empty.
type Addrs struct {
	HTTP  string
	SOCKS string
}

// bypass are the destinations the system is told to reach directly: this
// machine and the local networks.
var bypass = []string{"localhost", "127.0.0.1", "::1", "*.local", "169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

// reachable returns addr with an address that means "every address" made
// this machine's, which is where the system's programs find the proxy.
func reachable(addr string) (host, port string, ok bool) {
	if addr == "" {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", false
	}
	if a, err := netip.ParseAddr(host); err == nil && a.IsUnspecified() || host == "" {
		host = "127.0.0.1"
	}
	return host, port, true
}

// Set points the system's proxy settings at addrs until restore is
// called. stateDir keeps what they were meanwhile; empty, nowhere.
func Set(addrs Addrs, stateDir string, log *slog.Logger) (restore func(), err error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if addrs.HTTP == "" && addrs.SOCKS == "" {
		return nil, errors.New("sysproxy: no proxy to point the system at")
	}
	Recover(stateDir, log)
	return set(addrs, statePath(stateDir), log)
}

// Recover puts back the settings a run that was killed left pointing at
// it, if there are any.
func Recover(stateDir string, log *slog.Logger) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	path := statePath(stateDir)
	if path == "" {
		return
	}
	if b, err := os.ReadFile(path); err == nil {
		log.Info("the proxy settings a run that ended badly changed are put back")
		recoverFrom(b, log)
		os.Remove(path)
	}
}

func statePath(dir string) string {
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, stateFile)
}
