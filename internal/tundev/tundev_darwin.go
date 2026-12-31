// SPDX-License-Identifier: AGPL-3.0-or-later

package tundev

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/iprodev/novracore/internal/hostdns"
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
	d := newDevice(cfg, dev, name)
	scoped := &scopedRoutes{log: cfg.Logger}
	d.restore = append(d.restore, scoped.remove)
	out.find = func() int {
		index, gateway, kept := defaultRoute(unix.AF_INET, name)
		if index != 0 {
			if !kept {
				scoped.add(index, gateway)
			}
			if index6, gateway6, kept := defaultRoute(unix.AF_INET6, name); index6 == index && !kept {
				scoped.add(index6, gateway6)
			}
		}
		return index
	}
	out.refresh()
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
	t := &takenDNS{cfg: d.cfg, server: server, stop: make(chan struct{}), stopped: make(chan struct{}), before: map[string][]string{}}
	if _, err := t.take(); err != nil {
		d.cfg.Logger.Warn("the network services could not be listed: names are asked of the network's resolvers, around the tunnel", "err", err)
		return nil
	}
	hostdns.SetNetwork(t.network)
	d.restore = append(d.restore, func() { hostdns.SetNetwork(nil) }, t.giveBack)
	go t.watch()
	d.cfg.Logger.Info("the system's resolver is the tunnel's while the device is up", "resolver", server)
	return nil
}

// takenDNS are the network services whose resolver is the device's while it
// is up.
type takenDNS struct {
	cfg           Config
	server        netip.Addr // the device's
	stop, stopped chan struct{}

	mu     sync.Mutex
	before map[string][]string // what was set by hand on each
	// The network's own resolvers as the system said last (network), and
	// when, by the clock on the wall: a laptop sleeps, and wakes elsewhere.
	said []string
	at   time.Time
}

// take makes the device's the resolver of every service that has it not yet,
// and returns those.
func (t *takenDNS) take() ([]string, error) {
	services, err := networkServices()
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	services = slices.DeleteFunc(services, func(svc string) bool { _, ok := t.before[svc]; return ok })
	if len(services) == 0 {
		return nil, nil
	}
	for _, svc := range services {
		t.before[svc] = serviceDNS(svc)
	}
	if t.cfg.StateDir != "" {
		if b, err := json.Marshal(t.before); err == nil {
			os.WriteFile(filepath.Join(t.cfg.StateDir, dnsState), b, 0o600)
		}
	}
	for _, svc := range services {
		if err := run("networksetup", "-setdnsservers", svc, t.server.String()); err != nil {
			t.cfg.Logger.Warn("a network service's resolver could not be changed: its names are asked around the tunnel", "service", svc, "err", err)
		}
	}
	flushDNS()
	return services, nil
}

// watchEvery is how often it is looked at whom the system asks.
const watchEvery = 5 * time.Second

// watch takes over the services that come while the device is up, as that of
// an adapter does that is plugged in for the first time: until then the
// system asks the resolver of its network, around the tunnel. They are
// looked for once for each other resolver the system comes to name, which
// may as well be one that someone sets by hand meanwhile: that stays.
func (t *takenDNS) watch() {
	defer close(t.stopped)
	tick := time.NewTicker(watchEvery)
	defer tick.Stop()
	looked := ""
	for {
		select {
		case <-t.stop:
			return
		case <-tick.C:
		}
		file, _ := os.ReadFile("/etc/resolv.conf")
		names := string(file)
		if !strings.Contains(names, "nameserver ") || strings.Contains(names, "nameserver "+t.server.String()) {
			looked = ""
			continue
		}
		if names == looked {
			continue
		}
		looked = names
		if services, err := t.take(); err != nil {
			t.cfg.Logger.Warn("the network services could not be listed: names are asked of the network's resolvers, around the tunnel", "err", err)
		} else if len(services) > 0 {
			t.cfg.Logger.Info("a network service has come: its resolver is the tunnel's too", "services", services)
		}
	}
}

// giveBack puts back what was set on each service.
func (t *takenDNS) giveBack() {
	close(t.stop)
	<-t.stopped
	t.mu.Lock()
	defer t.mu.Unlock()
	putDNS(t.cfg, t.before)
}

// network returns the resolvers of the network the machine is on, as
// host:port, none where it is on none: those that were set by hand on the
// service its traffic goes by, or else those the network gave that service,
// which the system keeps apart from what is set. It is asked at most once in
// a while, as outward asks.
func (t *takenDNS) network() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now := time.Now().Round(0); now.Sub(t.at).Abs() >= 2*time.Second {
		t.at, t.said = now, t.ask()
	}
	return t.said
}

// ask is network, asking. Called with t.mu held.
func (t *takenDNS) ask() []string {
	service := entry(scutil("State:/Network/Global/IPv4", "State:/Network/Global/IPv6"), "PrimaryService")
	if service == "" {
		return nil
	}
	said := scutil("Setup:/Network/Service/"+service, "State:/Network/Service/"+service+"/DNS")
	addrs := t.before[entry(said, "UserDefinedName")]
	if len(addrs) == 0 {
		addrs = entries(said, "ServerAddresses")
	}
	var servers []string
	for _, text := range addrs {
		if addr, err := netip.ParseAddr(text); err == nil {
			servers = append(servers, netip.AddrPortFrom(addr, 53).String())
		}
	}
	return servers
}

// scutil returns what the system's configuration has under each of keys,
// one after the other, as the program of that name writes it.
func scutil(keys ...string) []byte {
	cmd := exec.Command("scutil")
	cmd.Stdin = strings.NewReader("open\nshow " + strings.Join(keys, "\nshow ") + "\nquit\n")
	out, _ := cmd.Output()
	return out
}

// entry returns the first value of name in what scutil wrote, a line
// "name : value"; none if there is none.
func entry(out []byte, name string) string {
	for _, line := range strings.Split(string(out), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), " : "); ok && key == name {
			return value
		}
	}
	return ""
}

// entries returns the values of the first list under name, which stands
// over several lines: "name : <array> {", "0 : value", "1 : value", "}".
func entries(out []byte, name string) []string {
	var values []string
	within := false
	for _, line := range strings.Split(string(out), "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " : ")
		switch {
		case within && key == "}":
			return values
		case within:
			values = append(values, value)
		case key == name && value == "<array> {":
			within = true
		}
	}
	return values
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
	index, _, _ := defaultRoute(family, skip)
	return index
}

// defaultRoute returns the interface the system's default route of a
// family goes out of, as defaultIndex, and the router it goes to; no
// address for a route to the link itself. kept is whether there is one to
// that router that is scoped to the interface, too (scopedRoutes).
func defaultRoute(family int, skip string) (index int, gateway netip.Addr, kept bool) {
	rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		return 0, netip.Addr{}, false
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return 0, netip.Addr{}, false
	}
	scoped := map[int]netip.Addr{} // the router of each interface's own
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&unix.RTF_UP == 0 || rm.Flags&unix.RTF_GATEWAY == 0 {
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
		var router netip.Addr
		switch a := rm.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			router = netip.AddrFrom4(a.IP)
		case *route.Inet6Addr:
			router = netip.AddrFrom16(a.IP)
			if router.IsLinkLocalUnicast() {
				router = router.WithZone(iface.Name)
			}
		}
		if rm.Flags&unix.RTF_IFSCOPE != 0 {
			scoped[rm.Index] = router
		} else if index == 0 {
			index, gateway = rm.Index, router
		}
	}
	own, there := scoped[index]
	return index, gateway, there && own == gateway
}

// scopedRoutes are the default routes scoped to an interface the device
// adds. A socket bound to an interface (IP_BOUND_IF) goes by the routes
// scoped to it; the system keeps one for each interface but the one its
// unscoped default route goes out of, and for that one a bound socket
// would find the device's routes, which are not its interface's, and
// fail. So the device gives it one, and takes it away again.
//
// An interface that goes down takes its routes with it, as Wi-Fi does when
// a laptop sleeps or goes to another network, and the system brings back
// none but its own. So whether the route is there is looked at each time
// the way out is (outward), and not remembered.
type scopedRoutes struct {
	log   *slog.Logger
	mu    sync.Mutex
	added map[string][]string // by family and interface
	said  map[string]bool     // that one could not be added
}

// add adds a default route scoped to the interface index names, to
// gateway, or to the link itself without one, in the place of one to the
// router of a network before.
func (s *scopedRoutes) add(index int, gateway netip.Addr) {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return
	}
	family := "-inet"
	if gateway.Is6() {
		family = "-inet6"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	scope := []string{"-ifscope", iface.Name}
	args := []string{family, "default"}
	if gateway.IsValid() {
		args = append(args, gateway.String())
	} else {
		args = append(args, "-interface", iface.Name)
	}
	args = append(args, scope...)
	key := family + " " + iface.Name
	said, ok := changeRoute("add", args...)
	if strings.Contains(said, "File exists") {
		changeRoute("delete", append([]string{family, "default"}, scope...)...)
		said, ok = changeRoute("add", args...)
	}
	switch {
	case ok:
		if s.added == nil {
			s.added = map[string][]string{}
		}
		s.added[key] = args
		s.log.Info("the engine's own traffic has a default route of its interface", "interface", iface.Name)
	case !s.said[key]:
		if s.said == nil {
			s.said = map[string]bool{}
		}
		s.said[key] = true
		s.log.Warn("no default route scoped to the engine's interface: its own traffic may not get out", "interface", iface.Name, "err", said)
	}
}

// changeRoute has the system's route program add or delete a route, and
// returns what it said and whether that was done: it may end as if it were
// where it was not.
func changeRoute(what string, args ...string) (said string, ok bool) {
	out, err := exec.Command("route", append([]string{"-n", what}, args...)...).CombinedOutput()
	said = strings.TrimSpace(string(out))
	return said, err == nil && !strings.Contains(said, "writing to routing socket")
}

// remove takes away the routes add added.
func (s *scopedRoutes) remove() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, args := range s.added {
		changeRoute("delete", args...)
	}
	s.added, s.said = nil, nil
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
