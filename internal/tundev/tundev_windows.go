// SPDX-License-Identifier: AGPL-3.0-or-later

package tundev

import (
	"errors"
	"fmt"
	"math"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/iprodev/novracore/internal/sockmark"
)

// Open opens a Wintun adapter and sends the system's traffic into it.
// wintun.dll has to be beside the program. The adapter and what it was
// given go when it closes, and with the process if that is killed.
func Open(cfg Config) (*Device, error) {
	cfg = cfg.withDefaults()
	out := &outward{find: func() int { return defaultIndex(0) }}
	if out.index() == 0 {
		return nil, errors.New("tundev: the system has no default route to send the tunnel's own traffic by")
	}
	dev, err := tun.CreateTUN(cfg.Name, cfg.MTU)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("tundev: opening a tunnel device needs an administrator: %w", err)
		}
		return nil, fmt.Errorf("tundev: %w (wintun.dll has to be beside the program)", err)
	}
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		dev.Close()
		return nil, errors.New("tundev: not a Wintun adapter")
	}
	luid := winipcfg.LUID(native.LUID())
	name, _ := dev.Name()
	out.find = func() int { return defaultIndex(luid) }
	d := newDevice(cfg, dev, name)
	sockmark.SetInterface(out.index)
	d.restore = append(d.restore, func() { sockmark.SetInterface(nil) })
	if err := d.routeWindows(luid); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// routeWindows gives the adapter its addresses, sends the system's
// traffic into it and makes its other address its resolver. The adapter
// is put first, so that the system asks its resolver before others.
func (d *Device) routeWindows(luid winipcfg.LUID) error {
	a4 := d.cfg.Addr4
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{a4}); err != nil {
		return fmt.Errorf("tundev: the device's address: %w", err)
	}
	v6 := luid.SetIPAddressesForFamily(windows.AF_INET6, []netip.Prefix{d.cfg.Addr6}) == nil
	if !v6 {
		d.cfg.Logger.Warn("the tunnel device could not be given an IPv6 address: what applications send over IPv6 goes around the tunnel")
	}
	for _, six := range []bool{false, true} {
		if six && !v6 {
			continue
		}
		family, gateway := winipcfg.AddressFamily(windows.AF_INET), netip.IPv4Unspecified()
		if six {
			family, gateway = windows.AF_INET6, netip.IPv6Unspecified()
		}
		if iface, err := luid.IPInterface(family); err == nil {
			iface.UseAutomaticMetric = false
			iface.Metric = 0
			if iface.NLMTU == 0 || iface.NLMTU > uint32(d.cfg.MTU) {
				iface.NLMTU = uint32(d.cfg.MTU)
			}
			if six {
				// Answers to router solicitations are not waited for.
				iface.DadTransmits = 0
				iface.ManagedAddressConfigurationSupported = false
				iface.OtherStatefulConfigurationSupported = false
			}
			if err := iface.Set(); err != nil {
				d.cfg.Logger.Warn("the tunnel device could not be put first", "err", err)
			}
		}
		for _, p := range halves[six] {
			if err := luid.AddRoute(p, gateway, 0); err != nil {
				if six {
					d.cfg.Logger.Warn("IPv6 could not be routed into the tunnel device: it goes around the tunnel", "err", err)
					break
				}
				return fmt.Errorf("tundev: the route %s into the device: %w", p, err)
			}
		}
	}
	if err := luid.SetDNS(windows.AF_INET, []netip.Addr{peer(a4)}, nil); err != nil {
		d.cfg.Logger.Warn("the tunnel device could not be made the system's resolver: names are asked around the tunnel", "err", err)
	} else {
		forgetNames()
		d.cfg.Logger.Info("the system's resolver is the tunnel's while the device is up", "resolver", peer(a4))
	}
	return nil
}

var dnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// forgetNames has the system forget the names it looked up before the device
// was its resolver, as `ipconfig /flushdns` does.
func forgetNames() {
	if dnsFlushResolverCache.Find() == nil {
		dnsFlushResolverCache.Call()
	}
}

// defaultIndex returns the index of the interface the system's IPv4
// default route with the lowest metric goes out of, leaving out the
// device; zero if there is none.
func defaultIndex(skip winipcfg.LUID) int {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return 0
	}
	best, index := uint32(math.MaxUint32), 0
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 || r.InterfaceLUID == skip {
			continue
		}
		iface, err := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil || !iface.Connected {
			continue
		}
		if m := r.Metric + iface.Metric; m < best {
			best, index = m, int(r.InterfaceIndex)
		}
	}
	return index
}
