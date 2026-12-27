// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/router"
)

// A routing written as Xray's page of it says is read, and means the same: what is written
// out for it is Novra's form, which reads the same again.
func TestXrayFormIsRead(t *testing.T) {
	for name, c := range map[string]struct{ xray, novra string }{
		"every field there is": {
			`{"domainStrategy": "IPIfNonMatch", "rules": [{
				"domain": ["baidu.com", "domain:qq.com", "full:a.test", "keyword:x", "regexp:^a{1,2}$", "dotless:pc-", "geosite:cn"],
				"ip": ["0.0.0.0/8", "fc00::/7", "geoip:cn", "!geoip:ru"], "port": "53,443,1000-2000", "network": "tcp",
				"sourceIP": ["10.0.0.1"], "user": ["love@xray.com"], "inboundTag": ["ssh:22"], "protocol": ["http", "tls", "quic", "bittorrent"],
				"attrs": {":method": "GET", "Accept-Language": "fa"}, "outboundTag": "direct", "ruleTag": "rule name",
				"webhook": {"url": "https://api.example.com/alert", "deduplication": 300, "headers": {"X-API-Key": "k"}}}]}`,
			`{"rules": [{"rule_tag": "rule name",
				"domain": ["keyword:baidu.com", "domain:qq.com", "full:a.test", "keyword:x", "regexp:^a{1,2}$", "dotless:pc-", "geosite:cn"],
				"ip": ["0.0.0.0/8", "fc00::/7", "geoip:cn", "!geoip:ru"], "domain_and_ip": true, "port": ["53", "443", "1000-2000"], "network": "tcp",
				"protocol": ["http", "tls", "quic", "bittorrent"], "attrs": {":method": "GET", "Accept-Language": "fa"},
				"user": ["love@xray.com"], "source_ip": ["10.0.0.1"], "inbound_tag": ["ssh:22"],
				"webhook": {"url": "https://api.example.com/alert", "deduplication": 300, "headers": {"X-API-Key": "k"}}, "outbound": "direct"}],
			 "domain_strategy": "ip_if_non_match"}`,
		},
		"older names, text for lists, a number for a port": {
			`{"domainStrategy": "AsIs", "rules": [{"type": "field", "domains": "a.test, regexp:^b{1,3}$", "outboundTag": "block"},
				{"source": ["10.0.0.0/8"], "port": 443, "network": ["udp", "tcp"], "outboundTag": "block"}, {"network": "TCP,UDP", "outboundTag": "direct"}]}`,
			`{"rules": [{"domain": ["keyword:a.test", "regexp:^b{1,3}$"], "outbound": "block"},
				{"source_ip": ["10.0.0.0/8"], "port": ["443"], "network": "tcp,udp", "outbound": "block"}, {"network": "tcp,udp", "outbound": "direct"}], "domain_strategy": "as_is"}`,
		},
		"a whole configuration, with a balancer and an observatory": {
			`{"routing": {"rules": [{"inboundTag": ["ssh"], "balancerTag": "round"}],
				"balancers": [{"selector": ["out"], "fallbackTag": "block", "strategy": {"type": "leastLoad", "settings": {"expected": 2, "maxRTT": "1s", "tolerance": 0.01, "baselines": ["1s"],
					"costs": [{"regexp": false, "match": "out1", "value": 0.5}]}}, "tag": "round"}],
				"outbounds": [{"tag": "out1", "type": "socks5", "servers": ["127.0.0.1:1"]}, {"tag": "out2", "type": "socks5", "servers": ["127.0.0.1:2"]}]},
			  "burstObservatory": {"subjectSelector": ["out"], "pingConfig": {"destination": "https://a.test/204", "connectivity": "", "interval": "1m", "sampling": 10, "timeout": "5s", "httpMethod": "HEAD"}}}`,
			`{"rules": [{"inbound_tag": ["ssh"], "outbound": "round"}],
			  "outbounds": [{"tag": "out1", "type": "socks5", "servers": ["127.0.0.1:1"]}, {"tag": "out2", "type": "socks5", "servers": ["127.0.0.1:2"]}],
			  "balancers": [{"tag": "round", "selector": ["out"], "fallback_tag": "block", "strategy": {"type": "least_load", "settings": {"expected": 2, "max_rtt": "1s", "tolerance": 0.01, "baselines": ["1s"],
					"costs": [{"match": "out1", "value": 0.5}]}}}],
			  "burst_observatory": {"subject_selector": ["out"], "ping_config": {"destination": "https://a.test/204", "interval": "1m", "sampling": 10, "timeout": "5s", "http_method": "HEAD"}}}`,
		},
		"an observatory, and settings that are empty": {
			`{"observatory": {"subjectSelector": ["direct"], "probeUrl": "https://a.test/204", "probeInterval": "10s", "enableConcurrency": true},
			  "routing": {"balancers": [{"tag": "b", "selector": ["direct"], "strategy": {"type": "roundRobin", "settings": {}}}]}}`,
			`{"balancers": [{"tag": "b", "selector": ["direct"], "strategy": {"type": "round_robin"}}],
			  "observatory": {"subject_selector": ["direct"], "probe_url": "https://a.test/204", "probe_interval": "10s", "enable_concurrency": true}}`,
		},
	} {
		var x, n Routing
		if err := json.Unmarshal([]byte(c.xray), &x); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := json.Unmarshal([]byte(c.novra), &n); err != nil {
			t.Errorf("%s, as Novra has it: %v", name, err)
			continue
		}
		if !reflect.DeepEqual(x, n) {
			a, _ := json.MarshalIndent(x, "", " ")
			b, _ := json.MarshalIndent(n, "", " ")
			t.Errorf("%s: read\n%s\nwant\n%s", name, a, b)
		}
		if err := x.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		var again, want map[string]any
		b, _ := json.Marshal(x)
		json.Unmarshal(b, &again)
		json.Unmarshal([]byte(c.novra), &want)
		if !reflect.DeepEqual(again, want) {
			t.Errorf("%s: written as\n%s\nwant\n%s", name, b, c.novra)
		}
	}
}

// Novra's own form keeps its meaning: a name with no prefix is that name, and a rule for
// names and for addresses fits either.
func TestNovrasFormStays(t *testing.T) {
	var r Routing
	if err := json.Unmarshal([]byte(`{"rules": [{"domain": ["a.test"], "ip": ["192.0.2.1"], "port": ["443"], "outbound": "block"}]}`), &r); err != nil {
		t.Fatal(err)
	}
	want := RoutingRule{Domain: []string{"a.test"}, IP: []string{"192.0.2.1"}, Port: []string{"443"}, Outbound: "block"}
	if len(r.Rules) != 1 || !reflect.DeepEqual(r.Rules[0], want) {
		t.Errorf("read %+v", r.Rules)
	}
}

// What cannot be told, or is written wrong, is said by its name, and nothing is left out in
// silence.
func TestWhatARoutingCannotSay(t *testing.T) {
	for text, says := range map[string]string{
		`{"rules": [{"sourcePort": "53", "outboundTag": "direct"}]}`:                                        "rules[0]: source_port: a Novra server cannot tell that",
		`{"rules": [{"port": 1, "outboundTag": "direct"}, {"process": ["curl"], "outboundTag": "direct"}]}`: "rules[1]: process: a Novra server cannot tell that",
		`{"rules": [{"vlessRoute": "1", "outboundTag": "direct"}]}`:                                         "vless_route",
		`{"rules": [{"localPort": "22", "outboundTag": "direct"}]}`:                                         "inbound_tag takes a way's port",
		`{"rules": [{"port": 1, "outboundTag": "direct", "outbound": "block"}]}`:                            "one of the two",
		`{"rules": [{"port": 1, "outbound": "direct", "action": "block"}]}`:                                 "action",
		`{"rules": [{"port": 1, "outbound": "direct", "colour": "red"}]}`:                                   `unknown field "colour"`,
		`{"rules": [{"sourceIP": ["192.0.2.1"], "source_ip": ["192.0.2.2"], "outbound": "direct"}]}`:            "source_ip: it is there twice",
		`{"rules": {}}`:                   "rules: a list",
		`{"rules": [7]}`:                  "rules[0]: not a JSON object",
		`[]`:                              "not a JSON object",
		`{"script": "/x.lua"}`:            "script",
		`{"routing": {}, "inbounds": []}`: "inbounds: the routing alone",
		`{"outbounds": [{"tag": "a", "protocol": "freedom"}]}`:                          "a proxy is written as",
		`{"balancers": [{"tag": "a", "selector": [], "x": 1}]}`:                         `unknown field "x"`,
		`{"observatory": {"subjectSelector": ["a"], "probeURL": "x", "probeUrl": "y"}}`: "it is there twice",
	} {
		var r Routing
		if err := json.Unmarshal([]byte(text), &r); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", text, err, says)
		}
	}
}

func TestSnake(t *testing.T) {
	for in, want := range map[string]string{"sourceIP": "source_ip", "maxRTT": "max_rtt", "probeURL": "probe_url", "probeUrl": "probe_url",
		"outboundTag": "outbound_tag", "domain_suffix": "domain_suffix", "rules": "rules", "httpMethod": "http_method", "IP": "ip"} {
		if got := snake(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// The rules of a new server, and those older servers wrote, are read as they were.
func TestOlderRoutingsAreRead(t *testing.T) {
	var r Routing
	if err := json.Unmarshal([]byte(`{"torrents": "block", "rules": [{"domain_suffix": ["a.test"], "network": "udp", "protocol": ["quic"], "outbound": "block"}], "default": "direct"}`), &r); err != nil {
		t.Fatal(err)
	}
	want := []router.Rule{{Protocol: []string{"bittorrent"}, Outbound: "block"}, {DomainSuffix: []string{"a.test"}, Network: "udp", Protocol: []string{"quic"}, Outbound: "block"}}
	if !reflect.DeepEqual(r.Rules, want) {
		t.Errorf("read %+v", r.Rules)
	}
}
