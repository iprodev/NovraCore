// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// A routing is read as Novra writes it, and as Xray does, so that what people know of the
// one, or have of it, holds for the other. Xray's names are the same but for how words are
// joined ("sourceIP" is "source_ip"), and for "outboundTag" and "balancerTag", which are
// both "outbound" here. It is written as Novra has it.
//
// What a rule means depends on its form in two points. In Xray's, a name with no prefix is
// a part of names ("google" fits every name that holds it), and a rule for names and for
// addresses asks for both; both are written out as such here ("keyword:", "domain_and_ip").

// UnmarshalJSON reads a routing. Servers of core v0.92 and v0.93 said of BitTorrent
// apart from the rules whether it is blocked ("torrents": "block" or "allow"); where it
// is, a rule says so now.
func (r *Routing) UnmarshalJSON(b []byte) error {
	m, err := object(b)
	if err != nil {
		return err
	}
	if inner, whole := m["routing"]; whole {
		// Xray's configuration, of which the routing and what it goes by are taken.
		if len(m) > 1 {
			for key := range m {
				if key != "routing" && key != "observatory" && key != "burst_observatory" {
					return fmt.Errorf("%s: the routing alone is taken here, with an observatory", key)
				}
			}
		}
		in, err := object(inner)
		if err != nil {
			return fmt.Errorf("routing: %w", err)
		}
		for _, key := range []string{"observatory", "burst_observatory"} {
			if v, there := m[key]; there {
				in[key] = v
			}
		}
		m = in
	}

	var rules []json.RawMessage
	if raw, there := m["rules"]; there {
		if err := json.Unmarshal(raw, &rules); err != nil {
			return errors.New("rules: a list of rules")
		}
		delete(m, "rules")
	}
	if raw, there := m["script"]; there {
		if !bytes.Equal(raw, []byte(`""`)) {
			return errors.New("script: a Novra server runs none")
		}
		delete(m, "script")
	}
	for _, key := range []string{"balancers", "observatory", "burst_observatory"} {
		if raw, there := m[key]; there {
			if m[key], err = snaked(raw); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
	}
	if raw, there := m["outbounds"]; there && (bytes.Contains(raw, []byte(`"protocol"`)) || bytes.Contains(raw, []byte(`"settings"`))) {
		return errors.New(`outbounds: a proxy is written as {"tag": "NAME", "type": "socks5", "servers": ["HOST:PORT"]} here; direct and block are always there`)
	}

	type fields Routing
	var read struct {
		fields
		Torrents string `json:"torrents"`
	}
	if err := strict(m, &read); err != nil {
		return err
	}
	*r = Routing(read.fields)
	switch strings.ToLower(r.DomainStrategy) {
	case "asis":
		r.DomainStrategy = "as_is"
	case "ipifnonmatch":
		r.DomainStrategy = "ip_if_non_match"
	case "ipondemand":
		r.DomainStrategy = "ip_on_demand"
	}
	for i := range r.Balancers {
		s := &r.Balancers[i].Strategy
		for _, known := range []string{StrategyRandom, StrategyRoundRobin, StrategyLeastPing, StrategyLeastLoad} {
			if strings.EqualFold(strings.ReplaceAll(s.Type, "_", ""), strings.ReplaceAll(known, "_", "")) {
				s.Type = known
			}
		}
		if s.Settings != nil && s.Type != StrategyLeastLoad && emptyLeastLoad(s.Settings) {
			s.Settings = nil // "settings": {}, as Xray's examples have it
		}
	}
	for i, raw := range rules {
		rule, err := readRule(raw)
		if err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		r.Rules = append(r.Rules, rule)
	}
	switch read.Torrents {
	case "":
	case OutboundBlock:
		r.blockTorrents()
	case "allow":
		r.torrentsAllowed = true
	default:
		return errors.New("torrents: want block or allow")
	}
	return nil
}

func emptyLeastLoad(l *LeastLoad) bool {
	return l.Expected == 0 && l.MaxRTT == "" && l.Tolerance == 0 && len(l.Baselines) == 0 && len(l.Costs) == 0
}

// notTold are what a rule of Xray's may ask that a Novra server cannot tell.
var notTold = map[string]string{
	"source_port": "a device has none here", "local_ip": "", "local_port": "inbound_tag takes a way's port, as ssh:22",
	"vless_route": "that is VLESS's", "process": "applications run on other machines", "local_os": "",
}

// readRule reads a rule in either form.
func readRule(raw json.RawMessage) (RoutingRule, error) {
	m, err := object(raw)
	if err != nil {
		return RoutingRule{}, err
	}
	for _, key := range slices.Sorted(maps.Keys(m)) {
		if why, ask := notTold[key]; ask {
			if why != "" {
				why = ": " + why
			}
			return RoutingRule{}, fmt.Errorf("%s: a Novra server cannot tell that%s", key, why)
		}
	}
	xray := false
	for _, tag := range []string{"balancer_tag", "outbound_tag"} { // the second holds where both are there
		if v, there := m[tag]; there {
			if _, both := m["outbound"]; both && !xray {
				return RoutingRule{}, fmt.Errorf("outbound, %s: one of the two", tag)
			}
			xray = true
			m["outbound"] = v
			delete(m, tag)
		}
	}
	delete(m, "type") // "field", in older ones
	for old, name := range map[string]string{"domains": "domain", "source": "source_ip"} {
		if v, there := m[old]; there {
			if _, both := m[name]; !both {
				m[name] = v
			}
			delete(m, old)
		}
	}
	for _, key := range []string{"domain", "domain_suffix", "ip", "list", "protocol", "user", "source_ip", "inbound_tag"} {
		if v, there := m[key]; there {
			m[key] = listOf(v)
		}
	}
	if v, there := m["port"]; there {
		if m["port"], err = portsOf(v); err != nil {
			return RoutingRule{}, fmt.Errorf("port: %w", err)
		}
	}
	if v, there := m["network"]; there {
		m["network"] = networkOf(v)
	}
	var rule RoutingRule
	if err := strict(m, &rule); err != nil {
		return RoutingRule{}, err
	}
	if rule.Action != "" {
		return RoutingRule{}, errors.New("action: a server's rule has an outbound: direct, block, or a tag")
	}
	if xray {
		for i, name := range rule.Domain {
			if !strings.Contains(name, ":") && name != "" {
				rule.Domain[i] = "keyword:" + name
			}
		}
		rule.DomainAndIP = len(rule.Domain) > 0 && len(rule.IP) > 0
	}
	return rule, nil
}

// listOf makes a list of text with commas, as Xray takes it; a list stays as it is.
func listOf(raw json.RawMessage) json.RawMessage {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return raw
	}
	var out []string
	for text != "" {
		one, rest, _ := strings.Cut(text, ",")
		if t := strings.TrimSpace(text); strings.HasPrefix(t, "regexp:") {
			one, rest = t, "" // which may hold commas itself
		}
		if one = strings.TrimSpace(one); one != "" {
			out = append(out, one)
		}
		text = rest
	}
	b, _ := json.Marshal(out)
	return b
}

// portsOf makes the list of ports that Xray writes as a number, or as text with commas.
func portsOf(raw json.RawMessage) (json.RawMessage, error) {
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return json.Marshal([]string{strconv.Itoa(n)})
	}
	return listOf(raw), nil
}

// networkOf reads "tcp", "udp", "tcp,udp", or a list of them.
func networkOf(raw json.RawMessage) json.RawMessage {
	var list []string
	if json.Unmarshal(listOf(raw), &list) != nil {
		return raw
	}
	for i := range list {
		list[i] = strings.ToLower(strings.TrimSpace(list[i]))
	}
	slices.Sort(list)
	b, _ := json.Marshal(strings.Join(slices.Compact(list), ","))
	return b
}

// object reads a JSON object, its keys as Novra writes them.
func object(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, errors.New("not a JSON object")
	}
	out := make(map[string]json.RawMessage, len(m))
	for key, value := range m {
		name := snake(key)
		if _, twice := out[name]; twice {
			return nil, fmt.Errorf("%s: it is there twice", name)
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			continue
		}
		out[name] = value
	}
	return out, nil
}

// snaked is raw with the keys of all objects in it as Novra writes them.
func snaked(raw json.RawMessage) (json.RawMessage, error) {
	switch t := bytes.TrimSpace(raw); {
	case len(t) > 0 && t[0] == '{':
		m, err := object(t)
		if err != nil {
			return nil, err
		}
		for key, value := range m {
			if m[key], err = snaked(value); err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
		}
		return json.Marshal(m)
	case len(t) > 0 && t[0] == '[':
		var list []json.RawMessage
		if err := json.Unmarshal(t, &list); err != nil {
			return nil, err
		}
		for i := range list {
			var err error
			if list[i], err = snaked(list[i]); err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
		}
		return json.Marshal(list)
	}
	return raw, nil
}

// snake writes "sourceIP" as "source_ip".
func snake(key string) string {
	var b strings.Builder
	for i := range len(key) {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			if i > 0 && key[i-1] >= 'a' && key[i-1] <= 'z' {
				b.WriteByte('_')
			}
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// strict reads the fields of m into v, and refuses those v does not have.
func strict(m map[string]json.RawMessage, v any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		text := strings.TrimPrefix(err.Error(), "json: ")
		return errors.New(text)
	}
	return nil
}
