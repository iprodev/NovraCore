// SPDX-License-Identifier: AGPL-3.0-or-later

package tundev

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/hostdns"
)

// What scutil writes of a service: its name, and what its network gave it.
func TestScutilIsRead(t *testing.T) {
	said := []byte(`<dictionary> {
  UserDefinedName : Wi-Fi : 2
}
<dictionary> {
  DomainName : home.test
  SearchDomains : <array> {
    0 : home.test
  }
  ServerAddresses : <array> {
    0 : 192.0.2.1
    1 : fe80::1%en0
  }
  SortList : <array> {
    0 : 192.0.2.0/255.255.255.0
  }
}
`)
	if got := entry(said, "UserDefinedName"); got != "Wi-Fi : 2" {
		t.Errorf("the service's name: %q", got)
	}
	if got, want := entries(said, "ServerAddresses"), []string{"192.0.2.1", "fe80::1%en0"}; !slices.Equal(got, want) {
		t.Errorf("its resolvers: %q, want %q", got, want)
	}
	for _, none := range []string{"  No such key\n", ""} {
		if name, list := entry([]byte(none), "PrimaryService"), entries([]byte(none), "ServerAddresses"); name != "" || list != nil {
			t.Errorf("of %q: %q and %q", none, name, list)
		}
	}
}

// awaitRoute waits for the machine to have a default route, and returns the interface it goes
// out of: a change of its network services takes it away for some seconds.
func awaitRoute(t *testing.T) *net.Interface {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if iface, err := net.InterfaceByIndex(defaultIndex(unix.AF_INET, "")); err == nil {
			return iface
		}
		if time.Now().After(deadline) {
			t.Fatal("this machine has no default route")
		}
	}
}

// The engine's own sockets go by a default route scoped to their interface, which goes with it
// when it goes down, as Wi-Fi does when a laptop sleeps or goes to another network. It is there
// again once the way out has been looked at, and to the router of the network the machine is on.
//
// It changes the machine's routes for a while, so it runs only where NOVRA_SYSTEM_TEST is 1
// (CI's machines), as root.
func TestTheScopedRouteComesBack(t *testing.T) {
	if os.Getenv("NOVRA_SYSTEM_TEST") != "1" {
		t.Skip("changes the machine's routes: NOVRA_SYSTEM_TEST=1 to run it")
	}
	iface := awaitRoute(t)
	// Where the network has no IPv6, a router that is not there does: nothing is sent to it.
	if defaultIndex(unix.AF_INET6, "") == 0 {
		router := "fe80::5%" + iface.Name
		if err := run("route", "-n", "add", "-inet6", "default", router); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { run("route", "-n", "delete", "-inet6", "default", router) })
	}
	for family, name := range map[int]string{unix.AF_INET: "-inet", unix.AF_INET6: "-inet6"} {
		t.Run(name, func(t *testing.T) {
			index, gateway, kept := defaultRoute(family, "")
			iface, err := net.InterfaceByIndex(index)
			if err != nil || !gateway.IsValid() || kept {
				t.Skipf("no router on an interface without a route of its own there: %d, %v, %v", index, gateway, kept)
			}
			s := &scopedRoutes{log: slog.New(slog.DiscardHandler)}
			defer s.remove()
			there := func(what string, want bool) {
				t.Helper()
				if i, g, kept := defaultRoute(family, ""); i != index || g != gateway || kept != want {
					t.Fatalf("%s: interface %d (of %d), the same router %v, a route of its own %v, want %v", what, i, index, g == gateway, kept, want)
				}
			}
			s.add(index, gateway)
			there("at first", true)
			// As the system does when the interface goes down.
			gone := func() {
				t.Helper()
				if err := run("route", "-n", "delete", name, "default", "-ifscope", iface.Name); err != nil {
					t.Fatal(err)
				}
				there("once it is gone", false)
			}
			gone()
			s.add(index, gateway)
			there("again", true)
			// One to the router of another network is in its place.
			gone()
			if err := run("route", "-n", "add", name, "default", gateway.Next().String(), "-ifscope", iface.Name); err != nil {
				t.Fatal(err)
			}
			there("to another router", false)
			s.add(index, gateway)
			there("to the right one", true)
			s.remove()
			there("after the device", false)
		})
	}
}

// With the device's own resolver set on every network service, the resolvers of the network are
// those of the one the machine is on, also once that is another; and where someone has set
// theirs by hand, those. A service that comes meanwhile, as of an adapter plugged in for the
// first time, is given the device's as well.
//
// It changes the machine's network settings for a while, so it runs only where
// NOVRA_SYSTEM_TEST is 1 (CI's machines), as root.
func TestResolversBehindTheDevice(t *testing.T) {
	if os.Getenv("NOVRA_SYSTEM_TEST") != "1" {
		t.Skip("changes the machine's network settings: NOVRA_SYSTEM_TEST=1 to run it")
	}
	awaitRoute(t)
	service := entry(scutil("State:/Network/Global/IPv4"), "PrimaryService")
	name := entry(scutil("Setup:/Network/Service/"+service), "UserDefinedName")
	key := "State:/Network/Service/" + service + "/DNS"
	was := entries(scutil(key), "ServerAddresses")
	if service == "" || name == "" || len(was) == 0 || len(serviceDNS(name)) > 0 {
		t.Skipf("not a machine whose network gives it its resolvers: service %q, resolvers %d", name, len(was))
	}
	// gives has the network give these from now on, as another's DHCP server would.
	gives := func(servers ...string) {
		t.Helper()
		cmd := exec.Command("scutil")
		cmd.Stdin = strings.NewReader("open\nd.init\nd.add ServerAddresses * " + strings.Join(servers, " ") + "\nset " + key + "\nquit\n")
		if out, err := cmd.CombinedOutput(); err != nil || len(bytes.TrimSpace(out)) > 0 {
			t.Fatalf("scutil: %v: %s", err, out)
		}
	}
	byHand := func(servers ...string) {
		t.Helper()
		if len(servers) == 0 {
			servers = []string{"Empty"}
		}
		if err := run("networksetup", append([]string{"-setdnsservers", name}, servers...)...); err != nil {
			t.Fatal(err)
		}
	}
	var await func(what string, addrs ...string)
	t.Cleanup(func() {
		byHand()
		gives(was...)
		awaitRoute(t) // for the tests after this one
		await("after the test", was...)
	})
	await = func(what string, addrs ...string) {
		t.Helper()
		var want, got []string
		for _, a := range addrs {
			want = append(want, netip.AddrPortFrom(netip.MustParseAddr(a), 53).String())
		}
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if got = hostdns.Upstreams(); slices.Equal(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %v, want %v", what, got, want)
			}
		}
	}
	ours := peer(Config{}.withDefaults().Addr4).String()
	// asks waits until the system asks the device's resolver, or no longer does.
	asks := func(what string, want bool) {
		t.Helper()
		for deadline := time.Now().Add(watchEvery + 10*time.Second); ; time.Sleep(50 * time.Millisecond) {
			file, _ := os.ReadFile("/etc/resolv.conf")
			if strings.Contains(string(file), "nameserver ") && strings.Contains(string(file), "nameserver "+ours) == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: that the system asks the device's resolver is not %v", what, want)
			}
		}
	}
	take := func() (giveBack func()) {
		t.Helper()
		d := &Device{cfg: Config{StateDir: t.TempDir()}.withDefaults()}
		if err := d.takeDNS(peer(d.cfg.Addr4)); err != nil {
			t.Fatal(err)
		}
		giveBack = sync.OnceFunc(func() {
			for _, f := range slices.Backward(d.restore) {
				f()
			}
		})
		t.Cleanup(giveBack)
		asks("with the device up", true)
		return giveBack
	}

	await("before the device", was...)
	giveBack := take()
	await("with the device up", was...)
	gives("192.0.2.53", "192.0.2.54")
	await("on another network", "192.0.2.53", "192.0.2.54")
	gives("192.0.2.55")
	await("and on one more", "192.0.2.55")
	giveBack()
	await("after the device", "192.0.2.55")
	asks("after the device", false)

	byHand("192.0.2.9")
	await("set by hand", "192.0.2.9")
	giveBack = take()
	gives("192.0.2.56")
	time.Sleep(3 * time.Second)
	await("set by hand, on another network", "192.0.2.9")
	giveBack()
	if got := serviceDNS(name); !slices.Equal(got, []string{"192.0.2.9"}) {
		t.Errorf("what was set by hand is %v after the device", got)
	}
	byHand()
	gives(was...)

	giveBack = take()
	port, _ := exec.Command("networksetup", "-listnetworkserviceorder").Output()
	_, rest, _ := strings.Cut(string(port), ") "+name+"\n(Hardware Port: ")
	hardware, _, ok := strings.Cut(rest, ", Device: ")
	if !ok {
		t.Fatalf("the port of the service %q:\n%s", name, port)
	}
	const other = "Novra test"
	if err := run("networksetup", "-createnetworkservice", other, hardware); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { run("networksetup", "-removenetworkservice", other) })
	services, err := networkServices()
	if err != nil {
		t.Fatal(err)
	}
	first := slices.DeleteFunc(services, func(svc string) bool { return svc == other })
	if err := run("networksetup", append([]string{"-ordernetworkservices", other}, first...)...); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(watchEvery + 15*time.Second); !slices.Equal(serviceDNS(other), []string{ours}); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("a service that came meanwhile has %v set", serviceDNS(other))
		}
	}
	asks("once another service has come", true)
	await("on it", was...)
	giveBack()
	if got := serviceDNS(other); len(got) > 0 {
		t.Errorf("the service that came has %v set after the device", got)
	}
	asks("after the device again", false)
}
