// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestSettings(t *testing.T) {
	// The defaults are valid, and survive being written and read.
	def := DefaultSettings()
	if err := def.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(def)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeSettings(raw); err != nil || !reflect.DeepEqual(got, def) {
		t.Errorf("the defaults came back as %+v, %v", got, err)
	}
	// What a file does not say is as it is by default.
	got, err := DecodeSettings([]byte(`{"socks5": {"listen": "127.0.0.1:1081"}}`))
	if err != nil || got.SOCKS5.Listen != "127.0.0.1:1081" || got.Health.IntervalS != 60 || len(got.Health.Targets) != 2 || got.Schema != SettingsVersion {
		t.Errorf("a file with one setting: %+v, %v", got, err)
	}

	for name, in := range map[string]string{
		"a proxy for everyone":           `{"socks5": {"listen": "0.0.0.0:1080", "username": "me", "password": "secret"}}`,
		"proxies that are to be open":    `{"socks5": {"listen": "0.0.0.0:1080", "open": true}, "http": {"listen": "0.0.0.0:1081", "open": true}}`,
		"no proxy":                       `{"socks5": {"listen": "off"}}`,
		"a proxy on IPv6":                `{"socks5": {"listen": "[::1]:1080"}}`,
		"a profile to connect":           `{"connect_on_start": "warp"}`,
		"no health check":                `{"health": {"targets": [], "interval_s": 60}}`,
		"a target by name":               `{"health": {"targets": ["example.com:443"], "interval_s": 5}}`,
		"giving up after ten minutes":    `{"reconnect": {"give_up_after_s": 600}}`,
		"Iran reached directly":          `{"routing": {"direct": ["iran", "private"]}}`,
		"rules":                          `{"routing": {"rules": [{"domain_suffix": ["example.com"], "port": ["80", "8000-8100"], "network": "tcp", "action": "block"}], "default": "direct"}}`,
		"a list of the user's":           `{"routing": {"lists": {"work": "/somewhere/work.txt"}, "direct": ["work"]}}`,
		"a tunnel device":                `{"tun": {"enabled": true, "name": "novra-1", "mtu": 1400, "dns": ["https://1.1.1.1/dns-query", "tls://9.9.9.9", "tcp://8.8.8.8", "udp://1.0.0.1", "8.8.4.4"]}}`,
		"a device with the defaults":     `{"tun": {"enabled": true}}`,
		"several connections":            `{"experimental": {"masque_connections": 4}}`,
		"resolvers of the user's own":    `{"dns_tunnel": {"resolvers": ["8.8.8.8", "tls://1.1.1.1"], "record": "aaaa", "off": ["9.9.9.9:53"]}}`,
		"resolvers in place of a link's": `{"dns_tunnel": {"resolvers": ["8.8.8.8"], "mode": "replace", "record": "auto"}}`,
		"A records":                      `{"dns_tunnel": {"record": "a"}}`,
		"a log for finding out why":      `{"log": {"level": "debug"}}`,
		"no log":                         `{"log": {"level": "none"}}`,
	} {
		if _, err := DecodeSettings([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, in := range map[string]string{
		"not JSON":                       `{`,
		"another schema":                 `{"schema": 2}`,
		"a field nobody knows":           `{"socks": {}}`,
		"a log level nobody knows":       `{"log": {"level": "verbose"}}`,
		"a proxy for everyone, open":     `{"socks5": {"listen": "0.0.0.0:1080"}}`,
		"a proxy on a LAN address, open": `{"socks5": {"listen": "192.168.1.5:1080"}}`,
		"an HTTP proxy, open, unsaid":    `{"http": {"listen": "0.0.0.0:1081"}}`,
		"one open, and not the other":    `{"socks5": {"listen": "0.0.0.0:1080", "open": true}, "http": {"listen": "0.0.0.0:1081"}}`,
		"open, and with a password":      `{"socks5": {"listen": "0.0.0.0:1080", "username": "me", "password": "secret", "open": true}}`,
		"and the HTTP proxy so":          `{"http": {"listen": "0.0.0.0:1081", "username": "me", "password": "secret", "open": true}}`,
		"a username alone":               `{"socks5": {"listen": "127.0.0.1:1080", "username": "me"}}`,
		"no port":                        `{"socks5": {"listen": "127.0.0.1"}}`,
		"a port that is none":            `{"socks5": {"listen": "127.0.0.1:99999"}}`,
		"a profile ID that is none":      `{"connect_on_start": "My Profile"}`,
		"a target without a port":        `{"health": {"targets": ["1.1.1.1"], "interval_s": 60}}`,
		"checks every second":            `{"health": {"targets": [], "interval_s": 1}}`,
		"giving up before starting":      `{"reconnect": {"give_up_after_s": -1}}`,
		"a list nobody knows":            `{"routing": {"direct": ["mars"]}}`,
		"a rule without an action":       `{"routing": {"rules": [{"domain": ["example.com"]}]}}`,
		"a rule field nobody knows":      `{"routing": {"rules": [{"host": ["example.com"], "action": "block"}]}}`,
		"an action nobody knows":         `{"routing": {"default": "drop"}}`,
		"a device name too long":         `{"tun": {"name": "a-name-that-is-too-long"}}`,
		"a device name with a space":     `{"tun": {"name": "my tun"}}`,
		"packets too small":              `{"tun": {"mtu": 100}}`,
		"a device without a resolver":    `{"tun": {"enabled": true, "dns": []}}`,
		"what is no resolver":            `{"tun": {"dns": ["https://"]}}`,
		"too many connections":           `{"experimental": {"masque_connections": 9}}`,
		"an experiment nobody knows":     `{"experimental": {"warp_speed": true}}`,
		"a resolver that is none":        `{"dns_tunnel": {"resolvers": ["https://"]}}`,
		"replacing with nothing":         `{"dns_tunnel": {"mode": "replace"}}`,
		"a mode nobody knows":            `{"dns_tunnel": {"resolvers": ["8.8.8.8"], "mode": "instead"}}`,
		"a record type nobody knows":     `{"dns_tunnel": {"record": "cname"}}`,
		"leaving out what is none":       `{"dns_tunnel": {"off": ["999.1.1.1"]}}`,
	} {
		_, err := DecodeSettings([]byte(in))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		// It is said as what it is: settings, not a profile.
		if err != nil && !strings.HasPrefix(err.Error(), "invalid settings: ") {
			t.Errorf("%s: said as %q", name, err)
		}
	}
}
