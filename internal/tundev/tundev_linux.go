// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux && !android

package tundev

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// headroom is the room left before a packet for the header the device
// puts there.
const headroom = 16

// Device is a tunnel device of the system's, with the routing that sends
// the system's traffic into it.
type Device struct {
	cfg  Config
	tun  tun.Device
	name string

	// What was read from the device and not handed out yet: the device
	// gives several packets at a time.
	bufs  [][]byte
	sizes []int
	next  int
	count int

	writeMu sync.Mutex
	scratch [][]byte

	once     sync.Once
	closeErr error
	restore  []func()
}

// Open opens a tunnel device and sends the system's traffic into it. What
// it changed is put back by Close, and what an earlier run left behind is
// taken away first.
func Open(cfg Config) (*Device, error) {
	cfg = cfg.withDefaults()
	dev, err := tun.CreateTUN(cfg.Name, cfg.MTU)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			// Root, or what root has here: the right to administer the
			// network and the use of /dev/net/tun, which a service's
			// sandbox may take away even from root.
			return nil, fmt.Errorf("tundev: opening a tunnel device needs root, with CAP_NET_ADMIN and the use of /dev/net/tun: %w", err)
		}
		return nil, fmt.Errorf("tundev: %w", err)
	}
	name, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("tundev: %w", err)
	}
	d := &Device{cfg: cfg, tun: dev, name: name}
	batch := dev.BatchSize()
	d.bufs, d.sizes = make([][]byte, batch), make([]int, batch)
	for i := range d.bufs {
		d.bufs[i] = make([]byte, headroom+max(cfg.MTU, 1500)+256)
	}
	d.scratch = [][]byte{make([]byte, headroom+65535)}
	if err := d.route(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// route gives the device its addresses and sends the system's traffic
// into it.
func (d *Device) route() error {
	link, err := netlink.LinkByName(d.name)
	if err != nil {
		return fmt.Errorf("tundev: %s: %w", d.name, err)
	}
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipNet(d.cfg.Addr4)}); err != nil {
		return fmt.Errorf("tundev: address %s: %w", d.cfg.Addr4, err)
	}
	// A system may have IPv6 turned off; then only IPv4 goes into the
	// device, and there is no IPv6 to go around it either.
	v6 := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipNet(d.cfg.Addr6), Flags: unix.IFA_F_NODAD}) == nil
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil && !v6 {
		d.cfg.Logger.Warn("the tunnel device could not be given an IPv6 address: what applications send over IPv6 goes around the tunnel")
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("tundev: bringing %s up: %w", d.name, err)
	}

	clean(d.cfg.Table, d.cfg.Priority, d.cfg.Mark)
	d.restore = append(d.restore, func() { clean(d.cfg.Table, d.cfg.Priority, d.cfg.Mark) })
	families := []int{unix.AF_INET}
	if v6 {
		families = append(families, unix.AF_INET6)
	}
	for _, family := range families {
		everything := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		if family == unix.AF_INET6 {
			everything = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		}
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: everything, Table: d.cfg.Table, Scope: netlink.SCOPE_UNIVERSE}); err != nil {
			return fmt.Errorf("tundev: the route into %s: %w", d.name, err)
		}
		// The engine's own packets, which carry its mark, go by the
		// main table and by nothing else: not into the device, and not
		// there either when the network under the tunnel is gone,
		// where they would come back to the engine to be sent again.
		// The mark is asked for in rules of its own. A rule can be
		// turned round with "not", but that turns round all it asks,
		// and "not marked, and for port 53" cannot be said that way.
		own := d.rule(family, d.cfg.Priority)
		own.Mark, own.Table = d.cfg.Mark, unix.RT_TABLE_MAIN
		if err := netlink.RuleAdd(own); err != nil {
			return fmt.Errorf("tundev: the rule for the engine's own packets: %w", err)
		}
		nowhere := d.rule(family, d.cfg.Priority+1)
		nowhere.Mark, nowhere.Type = d.cfg.Mark, unix.RTN_UNREACHABLE
		if err := netlink.RuleAdd(nowhere); err != nil {
			return fmt.Errorf("tundev: the rule for the engine's own packets: %w", err)
		}
		// Every DNS query, also one for a resolver on the local
		// network, over UDP or TCP alike: the rule names the port and
		// no protocol. (The library sends a protocol in four bytes,
		// where the kernel reads one: on a big-endian machine, as many
		// MIPS routers are, it would read 0.) An old kernel cannot
		// tell packets by port in a rule; there such a query goes to
		// its resolver as before.
		dns := d.rule(family, d.cfg.Priority+2)
		dns.Dport = netlink.NewRulePortRange(53, 53)
		if err := netlink.RuleAdd(dns); err != nil {
			d.cfg.Logger.Warn("this kernel cannot route DNS queries by their port: queries to a resolver on the local network will not go through the tunnel", "err", err)
		}
		// What the main table reaches without its default route.
		local := d.rule(family, d.cfg.Priority+3)
		local.Table, local.SuppressPrefixlen = unix.RT_TABLE_MAIN, 0
		if err := netlink.RuleAdd(local); err != nil {
			return fmt.Errorf("tundev: the rule for the local network: %w", err)
		}
		// The rest.
		if err := netlink.RuleAdd(d.rule(family, d.cfg.Priority+4)); err != nil {
			return fmt.Errorf("tundev: the rule into %s: %w", d.name, err)
		}
	}
	d.loosen()
	return nil
}

// rules is how many priorities the rules of a device take.
const rules = 5

// rule returns a rule of this device's that looks in the engine's table.
func (d *Device) rule(family, priority int) *netlink.Rule {
	r := netlink.NewRule()
	r.Family, r.Priority, r.Table = family, priority, d.cfg.Table
	return r
}

// clean takes away the rules of a device with this table and these
// priorities, in both families: this device's when it closes, and those a
// run that was killed left behind. The routes of a device go with the
// device.
func clean(table, priority int, mark uint32) {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		list, err := netlink.RuleList(family)
		if err != nil {
			continue
		}
		for i := range list {
			r := list[i]
			ours := r.Table == table
			if r.Priority >= priority && r.Priority < priority+rules && (r.Mark == mark || r.Table == unix.RT_TABLE_MAIN && r.SuppressPrefixlen == 0) {
				ours = true
			}
			if ours {
				r.Family = family
				netlink.RuleDel(&r)
			}
		}
	}
}

// loosen sees to it that the answers to the engine's own packets are not
// dropped. They arrive on the network's interface from addresses that,
// for a packet without a mark, are routed into the device; a system that
// checks strictly that a packet arrived where its answer would leave
// drops them. Where the check is strict it is made loose, which asks only
// that the sender could be reached somehow, and made strict again when
// the device closes.
func (d *Device) loosen() {
	const dir = "/proc/sys/net/ipv4/conf"
	read := func(iface string) string {
		b, _ := os.ReadFile(filepath.Join(dir, iface, "rp_filter"))
		return strings.TrimSpace(string(b))
	}
	set := func(iface string) {
		path := filepath.Join(dir, iface, "rp_filter")
		if err := os.WriteFile(path, []byte("2"), 0o644); err != nil {
			d.cfg.Logger.Warn("the system checks the path of packets strictly and that could not be changed: the tunnel may not connect", "setting", "net.ipv4.conf."+iface+".rp_filter", "err", err)
			return
		}
		d.cfg.Logger.Info("the check of the path of packets was made loose while the tunnel device is up", "setting", "net.ipv4.conf."+iface+".rp_filter")
		d.restore = append(d.restore, func() { os.WriteFile(path, []byte("1"), 0o644) })
	}
	// The strictest of "all" and the interface's own counts.
	if read("all") == "1" {
		set("all")
		return
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if name := entry.Name(); name != "all" && name != "default" && name != "lo" && name != d.name && read(name) == "1" {
			set(name)
		}
	}
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// Name returns the device's name.
func (d *Device) Name() string { return d.name }

// MTU returns the size of the largest packet.
func (d *Device) MTU() int { return d.cfg.MTU }

// ReadPacket returns the next packet the system sent into the device. It
// is called from one goroutine.
func (d *Device) ReadPacket(p []byte) (int, error) {
	for d.next >= d.count {
		n, err := d.tun.Read(d.bufs, d.sizes, headroom)
		if err != nil {
			if errors.Is(err, tun.ErrTooManySegments) {
				continue // what fitted was dropped with the rest
			}
			return 0, err
		}
		d.next, d.count = 0, n
	}
	size := min(d.sizes[d.next], len(d.bufs[d.next])-headroom)
	n := copy(p, d.bufs[d.next][headroom:headroom+size])
	d.next++
	return n, nil
}

// WritePacket hands the system a packet.
func (d *Device) WritePacket(p []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	buf := d.scratch[0][:headroom+len(p)]
	copy(buf[headroom:], p)
	_, err := d.tun.Write([][]byte{buf}, headroom)
	return err
}

// Close takes the device away and puts the system's routing back.
func (d *Device) Close() error {
	d.once.Do(func() {
		for i := len(d.restore) - 1; i >= 0; i-- {
			d.restore[i]()
		}
		d.closeErr = d.tun.Close()
	})
	return d.closeErr
}
