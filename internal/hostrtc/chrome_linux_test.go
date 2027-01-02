// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/transport"
)

// As root, in a network of its own, which has no card: a browser that finds no address of the
// device gathers for ever, and says nothing, straight or through a relay. So does Chrome 83,
// which Android 11 came with, in an app of today. The page says after two seconds that it can
// open no channel, and from then on at once; and when the browser finds an address, it is the
// one that opens them again.
func TestABrowserThatFindsNoAddress(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	chromePath(t)
	runtime.LockOSThread() // and the thread ends with the test
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip(err)
	}
	link := func(name string) netlink.Link {
		l, err := netlink.LinkByName(name)
		if err == nil {
			err = netlink.LinkSetUp(l)
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return l
	}
	link("lo")

	// Names in the place of addresses, which Chrome has on a desktop alone, need a network to begin with.
	host := pageInChrome(t, "", "--disable-features=WebRtcHideLocalIpsWithMdns")
	answer, relay := echoServer(t, "127.0.0.1"), relayOn(t, net.IPv4(127, 0, 0, 1), true)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	for i, servers := range []string{"", relay, ""} {
		start := time.Now()
		_, err := host.Bridge.Dial(ctx, answer, servers)
		took := time.Since(start)
		var why transport.RTCUnable
		if !errors.As(err, &why) || !strings.Contains(string(why), "finds no address of the device") {
			t.Fatalf("without a network: %v", err)
		}
		// Chrome begins with the first.
		if i > 0 && took > time.Second {
			t.Errorf("said after %v, the %d. time", took, i+1)
		}
	}

	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "card0"}, PeerName: "card0peer"}); err != nil {
		t.Skipf("a stand-in for a network card: %v", err)
	}
	link("card0peer")
	card := link("card0")
	at, _ := netlink.ParseAddr("192.0.2.2/24")
	if err := netlink.AddrAdd(card, at); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: card.Attrs().Index, Gw: net.IPv4(192, 0, 2, 1)}); err != nil {
		t.Fatal(err)
	}
	answer = echoServer(t, "192.0.2.2")
	for from := time.Now(); ; time.Sleep(200 * time.Millisecond) {
		conn, err := host.Bridge.Dial(ctx, answer, "")
		if err == nil {
			t.Logf("with a network, the browser opened one after %v", time.Since(from).Round(100*time.Millisecond))
			echoes(t, conn)
			return
		}
		if time.Since(from) > 20*time.Second {
			t.Fatalf("with a network: %v", err)
		}
	}
}
