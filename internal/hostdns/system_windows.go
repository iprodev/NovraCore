// SPDX-License-Identifier: AGPL-3.0-or-later

package hostdns

import (
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// systemResolvers returns the resolvers of the network interfaces that
// are up and have a gateway, as host:port, leaving out Novra's own device
// (whose address is in the benchmark block, 198.18.0.0/15) and resolvers
// on this machine.
func systemResolvers() []string {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		return nil
	}
	ours := netip.MustParsePrefix("198.18.0.0/15")
	var servers []string
	seen := map[netip.Addr]bool{}
	for _, a := range adapters {
		if a.OperStatus != winipcfg.IfOperStatusUp || a.FirstGatewayAddress == nil {
			continue
		}
		for dns := a.FirstDNSServerAddress; dns != nil; dns = dns.Next {
			addr, ok := netip.AddrFromSlice(dns.Address.IP())
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsUnspecified() || ours.Contains(addr) || addr.Is6() && addr.IsLinkLocalUnicast() || seen[addr] {
				continue
			}
			seen[addr] = true
			servers = append(servers, netip.AddrPortFrom(addr, 53).String())
		}
	}
	return servers
}
