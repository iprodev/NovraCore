// SPDX-License-Identifier: AGPL-3.0-or-later

package tundev

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/iprodev/novracore/internal/sockmark"
)

// dnsState is the file in StateDir that holds each network service's
// resolvers while the device has taken them over.
const dnsState = "tundev-dns.json"

// Open opens a utun device and sends the system's traffic into it. What
// it changed is put back by Close, and what a run that was killed left
// behind is put back first.
func Open(cfg Config) (*Device, error) {
	cfg = cfg.withDefaults()
	if os.Geteuid() != 0 {
		return nil, errors.New("tundev: opening a tunnel device needs root")
	}
	restoreDNS(cfg)
	out := &outward{find: func() int { return defaultIndex(unix.AF_INET, "") }}
	if out.index() == 0 {
		return nil, errors.New("tundev: the system has no default route to send the tunnel's own traffic by")
	}
	// The system names utun devices itself; another name is not taken.
	dev, err := tun.CreateTUN("utun", cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("tundev: %w", err)
	}
	name, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("tundev: %w", err)
	}
	out.find = func() int { return defaultIndex(unix.AF_INET, name) }
	d := newDevice(cfg, dev, name)
	sockmark.SetInterface(out.index)
	d.restore = append(d.restore, func() { sockmark.SetInterface(nil) })
	if err := d.route(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// route gives the device its addresses, sends the system's traffic into
// it and makes its other address the system's resolver.
func (d *Device) route() error {
	a4 := d.cfg.Addr4
	if err := run("ifconfig", d.name, "inet", a4.Addr().String(), peer(a4).String(), "netmask", netmask(a4), "mtu", strconv.Itoa(d.cfg.MTU), "up"); err != nil {
		return fmt.Errorf("tundev: the device's address: %w", err)
	}
	v6 := run("ifconfig", d.name, "inet6", d.cfg.Addr6.Addr().String(), "prefixlen", strconv.Itoa(d.cfg.Addr6.Bits())) == nil
	if !v6 {
		d.cfg.Logger.Warn("the tunnel device could not be given an IPv6 address: what applications send over IPv6 goes around the tunnel")
	}
	for _, six := range []bool{false, true} {
		if six && !v6 {
			continue
		}
		family := "-inet"
		if six {
			family = "-inet6"
		}
		for _, p := range halves[six] {
			if err := run("route", "-q", "-n", "add", family, p.String(), "-interface", d.name); err != nil {
				if six {
					d.cfg.Logger.Warn("IPv6 could not be routed into the tunnel device: it goes around the tunnel", "err", err)
					break
				}
				return fmt.Errorf("tundev: the route %s into %s: %w", p, d.name, err)
			}
		}
	}
	return d.takeDNS(peer(a4))
}

// takeDNS makes server the resolver of every network service, and puts
// back what each had when the device closes.
func (d *Device) takeDNS(server netip.Addr) error {
	services, err := networkServices()
	if err != nil {
		d.cfg.Logger.Warn("the network services could not be listed: names are asked of the network's resolvers, around the tunnel", "err", err)
		return nil
	}
	before := map[string][]string{}
	for _, svc := range services {
		before[svc] = serviceDNS(svc)
	}
	if d.cfg.StateDir != "" {
		if b, err := json.Marshal(before); err == nil {
			os.WriteFile(filepath.Join(d.cfg.StateDir, dnsState), b, 0o600)
		}
	}
	d.restore = append(d.restore, func() { putDNS(d.cfg, before) })
	for _, svc := range services {
		if err := run("networksetup", "-setdnsservers", svc, server.String()); err != nil {
			d.cfg.Logger.Warn("a network service's resolver could not be changed: its names are asked around the tunnel", "service", svc, "err", err)
		}
	}
	flushDNS()
	d.cfg.Logger.Info("the system's resolver is the tunnel's while the device is up", "resolver", server)
	return nil
}

// recoverState puts back the resolvers a run that was killed took over.
func recoverState(cfg Config) { restoreDNS(cfg) }

// restoreDNS puts back the resolvers a run that was killed took over.
func restoreDNS(cfg Config) {
	if cfg.StateDir == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(cfg.StateDir, dnsState))
	if err != nil {
		return
	}
	var before map[string][]string
	if json.Unmarshal(b, &before) == nil {
		cfg.Logger.Info("the resolvers a run that ended badly took over are put back")
		putDNS(cfg, before)
	} else {
		os.Remove(filepath.Join(cfg.StateDir, dnsState))
	}
}

func putDNS(cfg Config, before map[string][]string) {
	for svc, servers := range before {
		args := append([]string{"-setdnsservers", svc}, servers...)
		if len(servers) == 0 {
			args = append(args, "Empty")
		}
		if err := run("networksetup", args...); err != nil {
			cfg.Logger.Warn("a network service's resolvers could not be put back", "service", svc, "err", err)
		}
	}
	if cfg.StateDir != "" {
		os.Remove(filepath.Join(cfg.StateDir, dnsState))
	}
	flushDNS()
}

// networkServices are the network services that are turned on.
func networkServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	return parseServices(out), nil
}

// parseServices reads networksetup's list: a line of explanation first,
// and a service that is turned off marked with an asterisk.
func parseServices(out []byte) []string {
	var services []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			if strings.Contains(line, "asterisk") {
				continue
			}
		}
		if line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services
}

// serviceDNS returns the resolvers set on a service, none if it takes
// the network's.
func serviceDNS(svc string) []string {
	out, err := exec.Command("networksetup", "-getdnsservers", svc).Output()
	if err != nil {
		return nil
	}
	return parseDNS(out)
}

func parseDNS(out []byte) []string {
	var servers []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if _, err := netip.ParseAddr(line); err == nil {
			servers = append(servers, line)
		}
	}
	return servers
}

func flushDNS() {
	exec.Command("dscacheutil", "-flushcache").Run()
	exec.Command("killall", "-HUP", "mDNSResponder").Run()
}

// defaultIndex returns the index of the interface the system's default
// route of a family goes out of, leaving out the device named skip and
// routes scoped to one interface; zero if there is none.
func defaultIndex(family int, skip string) int {
	rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		return 0
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&unix.RTF_UP == 0 || rm.Flags&unix.RTF_GATEWAY == 0 || rm.Flags&unix.RTF_IFSCOPE != 0 {
			continue
		}
		if len(rm.Addrs) <= unix.RTAX_NETMASK || !isZero(rm.Addrs[unix.RTAX_DST]) {
			continue
		}
		if mask := rm.Addrs[unix.RTAX_NETMASK]; mask != nil && !isZero(mask) {
			continue
		}
		iface, err := net.InterfaceByIndex(rm.Index)
		if err != nil || iface.Name == skip || strings.HasPrefix(iface.Name, "utun") && skip == "" {
			continue
		}
		return rm.Index
	}
	return 0
}

func isZero(a route.Addr) bool {
	switch a := a.(type) {
	case *route.Inet4Addr:
		return a.IP == [4]byte{}
	case *route.Inet6Addr:
		return a.IP == [16]byte{}
	}
	return false
}

func netmask(p netip.Prefix) string {
	m := net.CIDRMask(p.Bits(), 32)
	return net.IP(m).String()
}

// run runs a system program and says what it said when it fails.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
