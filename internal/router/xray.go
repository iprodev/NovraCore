// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The parts of an Xray configuration FromXray reads.
type xrayFile struct {
	Routing   *xrayRouting   `json:"routing"`
	Outbounds []xrayOutbound `json:"outbounds"`
	// A routing section given alone.
	xrayRouting
}

type xrayRouting struct {
	DomainStrategy string     `json:"domainStrategy"`
	Rules          []xrayRule `json:"rules"`
	Balancers      []struct {
		Tag string `json:"tag"`
	} `json:"balancers"`
}

type xrayOutbound struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
}

type xrayRule struct {
	Domain      []string        `json:"domain"`
	Domains     []string        `json:"domains"`
	IP          []string        `json:"ip"`
	Port        json.RawMessage `json:"port"`
	Network     string          `json:"network"`
	Protocol    []string        `json:"protocol"`
	OutboundTag string          `json:"outboundTag"`
	BalancerTag string          `json:"balancerTag"`
	RuleTag     string          `json:"ruleTag"`
	// What a rule may ask that Novra cannot tell; a rule that asks any
	// of it is left out.
	Source     json.RawMessage `json:"source"`
	SourceIP   json.RawMessage `json:"sourceIP"`
	SourcePort json.RawMessage `json:"sourcePort"`
	LocalIP    json.RawMessage `json:"localIP"`
	LocalPort  json.RawMessage `json:"localPort"`
	User       json.RawMessage `json:"user"`
	InboundTag json.RawMessage `json:"inboundTag"`
	Attrs      json.RawMessage `json:"attrs"`
	Process    json.RawMessage `json:"process"`
	VlessRoute json.RawMessage `json:"vlessRoute"`
}

// unsupported names what a rule asks that Novra cannot tell.
func (x xrayRule) unsupported() []string {
	var out []string
	for name, v := range map[string]json.RawMessage{
		"source": x.Source, "sourceIP": x.SourceIP, "sourcePort": x.SourcePort, "localIP": x.LocalIP,
		"localPort": x.LocalPort, "user": x.User, "inboundTag": x.InboundTag, "attrs": x.Attrs,
		"process": x.Process, "vlessRoute": x.VlessRoute,
	} {
		if len(v) > 0 && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// maxXray bounds the configuration FromXray reads.
const maxXray = 8 << 20

// FromXray makes a routing section of an Xray configuration: a whole one,
// or its routing section alone. Each outbound tag is made an action: a tag
// that profiles maps to a profile ID sends what its rules fit through that
// profile's chain; a freedom outbound, or a tag named "direct", is Direct; a
// blackhole, or a tag named "block", is Block; any other is the connected
// profile's tunnel. What Novra cannot do as Xray would is said in the
// warnings, and rules that ask what Novra cannot tell are left out.
func FromXray(raw []byte, profiles map[string]string) (Config, []string, error) {
	if len(raw) > maxXray {
		return Config{}, nil, fmt.Errorf("xray: larger than %d MiB", maxXray>>20)
	}
	var file xrayFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&file); err != nil {
		return Config{}, nil, fmt.Errorf("xray: %w", err)
	}
	routing := file.xrayRouting
	if file.Routing != nil {
		routing = *file.Routing
	}
	if routing.Rules == nil && routing.DomainStrategy == "" {
		return Config{}, nil, errors.New(`xray: there is no routing section, nor "rules"`)
	}

	var warn []string
	warnf := func(format string, a ...any) { warn = append(warn, fmt.Sprintf(format, a...)) }
	protocolOf := map[string]string{}
	for _, o := range file.Outbounds {
		if o.Tag != "" {
			protocolOf[o.Tag] = strings.ToLower(o.Protocol)
		}
	}
	balancer := map[string]bool{}
	for _, b := range routing.Balancers {
		balancer[b.Tag] = true
	}
	// actionOf makes an outbound tag an action.
	actionOf := func(tag string) (Action, string) {
		if id, ok := profiles[tag]; ok && id != "" {
			return Tunnel, id
		}
		switch protocolOf[tag] {
		case "freedom":
			return Direct, ""
		case "blackhole":
			return Block, ""
		case "":
		default:
			return Tunnel, ""
		}
		switch strings.ToLower(tag) {
		case "direct", "freedom", "bypass":
			return Direct, ""
		case "block", "blackhole", "blocked", "reject", "adblock":
			return Block, ""
		}
		return Tunnel, ""
	}

	var c Config
	switch routing.DomainStrategy {
	case "", "AsIs":
	case "IPIfNonMatch":
		c.DomainStrategy = IPIfNonMatch
	case "IPOnDemand":
		c.DomainStrategy = IPOnDemand
	default:
		warnf("domainStrategy %q is not known; names are not looked up", routing.DomainStrategy)
	}
	if len(file.Outbounds) > 0 {
		// Xray sends what no rule fits to the first outbound.
		if action, id := actionOf(file.Outbounds[0].Tag); id == "" && action != Tunnel {
			c.Default = action
		} else if id != "" {
			warnf("what no rule fits goes through the connected profile, not %q", id)
		}
	}

	for i, x := range routing.Rules {
		n := i + 1
		if asks := x.unsupported(); len(asks) > 0 {
			warnf("rule %d is left out: Novra cannot tell %s", n, strings.Join(asks, ", "))
			continue
		}
		var r Rule
		tag := x.OutboundTag
		switch {
		case tag != "":
		case x.BalancerTag != "":
			tag = x.BalancerTag
			if _, ok := profiles[tag]; !ok {
				warnf("rule %d: balancer %q is the connected profile's tunnel", n, tag)
			}
		default:
			warnf("rule %d is left out: it has no outboundTag", n)
			continue
		}
		r.Action, r.Outbound = actionOf(tag)
		if r.Outbound != "" {
			r.Action = ""
		}

		for _, d := range append(x.Domain, x.Domains...) {
			entry, err := xrayDomain(d)
			if err != nil {
				warnf("rule %d: %v; left out", n, err)
				continue
			}
			r.Domain = append(r.Domain, entry)
		}
		for _, a := range x.IP {
			if err := newNeeds().ip(a); err != nil {
				warnf("rule %d: %v; left out", n, err)
				continue
			}
			r.IP = append(r.IP, a)
		}
		ports, err := xrayPorts(x.Port)
		if err != nil {
			warnf("rule %d is left out: port: %v", n, err)
			continue
		}
		r.Port = ports
		switch strings.ReplaceAll(strings.ToLower(x.Network), " ", "") {
		case "", "tcp,udp", "udp,tcp":
		case "tcp":
			r.Network = "tcp"
		case "udp":
			r.Network = "udp"
		default:
			warnf("rule %d is left out: network %q", n, x.Network)
			continue
		}
		for _, p := range x.Protocol {
			p = strings.ToLower(p)
			if !protocols[p] {
				warnf("rule %d: protocol %q is not one Novra tells; left out", n, p)
				continue
			}
			r.Protocol = append(r.Protocol, p)
		}
		if len(x.Protocol) > 0 && len(r.Protocol) == 0 {
			warnf("rule %d is left out: none of its protocols is one Novra tells", n)
			continue
		}
		hadDest := len(x.Domain)+len(x.Domains)+len(x.IP) > 0
		if hadDest && len(r.Domain)+len(r.IP) == 0 {
			warnf("rule %d is left out: none of its destinations could be read", n)
			continue
		}
		if len(r.Domain) > 0 && len(r.IP) > 0 {
			warnf("rule %d names both names and addresses: Xray asks for both, Novra fits either", n)
		}
		if len(r.Domain)+len(r.IP)+len(r.Port)+len(r.Protocol) == 0 && r.Network == "" {
			// A rule that fits everything ends the rules.
			c.Default, _ = actionOf(tag)
			if r.Outbound != "" {
				c.Default = Tunnel
				warnf("rule %d fits everything; what it fits goes through the connected profile, not %q", n, r.Outbound)
			}
			if n < len(routing.Rules) {
				warnf("rules after rule %d are never reached and are left out", n)
			}
			break
		}
		c.Rules = append(c.Rules, r)
	}
	if c.Default == Tunnel {
		c.Default = ""
	}
	if err := c.Validate(); err != nil {
		return Config{}, warn, fmt.Errorf("xray: %w", err)
	}
	return c, warn, nil
}

// xrayDomain writes an Xray domain entry as Novra reads it.
func xrayDomain(d string) (string, error) {
	d = strings.TrimSpace(d)
	kind, value, prefixed := strings.Cut(d, ":")
	if !prefixed {
		// Xray takes a name with no prefix for a part of names.
		if d == "" {
			return "", errors.New("an empty name")
		}
		return "keyword:" + strings.ToLower(d), nil
	}
	if kind == "regexp" {
		value = d[len("regexp:"):]
	}
	entry := kind + ":" + value
	if err := newNeeds().domain(entry); err != nil {
		return "", err
	}
	return entry, nil
}

// xrayPorts reads Xray's port: a number, or text of ports and ranges with
// commas between them.
func xrayPorts(raw json.RawMessage) ([]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		text := strconv.Itoa(n)
		if _, err := parsePorts(text); err != nil {
			return nil, err
		}
		return []string{text}, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return nil, fmt.Errorf("%s is neither a number nor text", raw)
	}
	var out []string
	for _, p := range strings.Split(text, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(p, "0-"); ok {
			// Xray counts port 0, which nothing is asked for on.
			p = "1-" + rest
		}
		if _, err := parsePorts(p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
