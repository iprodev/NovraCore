// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"context"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// As root, in a network of its own, which has no card at first. A browser finds no address of the
// device there, gathers for ever and says nothing, as one that cannot find any (Chrome 83 in an app
// on Android 11). The engine's own is tried beside it after two seconds, straight and through a
// relay; and since it is for want of a network, the browser's goes on, and opens when there is one.
func TestABrowserWithoutANetwork(t *testing.T) {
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
	answer, relay := echoServer(t, "0.0.0.0", "192.0.2.2"), relayOn(t, net.IPv4(127, 0, 0, 1), true)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	dial(ctx, host, "", "no JSON") // once the page is there
	for _, servers := range []string{relay, ""} {
		tctx, over := context.WithTimeout(ctx, 4*time.Second)
		_, own, err := dial(tctx, host, answer, servers)
		over()
		if err == nil || !strings.Contains(own.why, "has found no address of the device") || own.took > 3*time.Second {
			t.Fatalf("without a network: %v; the engine's own was asked after %v, for %q", err, own.took, own.why)
		}
	}

	type opened struct {
		conn net.Conn
		err  error
	}
	done := make(chan opened, 1)
	go func() {
		conn, _, err := dial(ctx, host, answer, "")
		done <- opened{conn, err}
	}()
	time.Sleep(2 * time.Second)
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
	from := time.Now()
	select {
	case o := <-done:
		if o.err != nil {
			t.Fatalf("with a network: %v", o.err)
		}
		t.Logf("with a network, the browser's opened after %v", time.Since(from).Round(100*time.Millisecond))
		echoes(t, o.conn)
	case <-time.After(20 * time.Second):
		t.Fatal("with a network, the browser's did not open")
	}
}
