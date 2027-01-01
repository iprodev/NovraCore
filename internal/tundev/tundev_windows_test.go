// SPDX-License-Identifier: AGPL-3.0-or-later

package tundev

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/iprodev/novracore/internal/ingress"
	"github.com/iprodev/novracore/internal/transport"
)

// knows is a resolver by which every name but those that begin with "no-" is at one address, and
// which keeps the names it was asked for.
type knows struct {
	at    [4]byte
	mu    sync.Mutex
	asked map[string]int
}

func (k *knows) Exchange(_ context.Context, query []byte, _ bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	name := q.Name.String()
	k.mu.Lock()
	if k.asked == nil {
		k.asked = map[string]int{}
	}
	k.asked[name]++
	k.mu.Unlock()
	head := dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}
	if len(name) > 3 && name[:3] == "no-" {
		head.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, head)
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	if head.RCode == dnsmessage.RCodeSuccess && q.Type == dnsmessage.TypeA {
		b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, dnsmessage.AResource{A: k.at})
	}
	answer, _ := b.Finish()
	return answer
}

func (k *knows) times(name string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.asked[name+"."]
}

// refuses is a way on that leads nowhere: the device of the test answers names alone.
type refuses struct{}

func (refuses) Sniffs() bool                         { return false }
func (refuses) Names() bool                          { return false }
func (refuses) NameOnly(transport.Address) bool      { return false }
func (refuses) RefusesPacket(transport.Address) bool { return true }
func (refuses) DialStream(context.Context, transport.Address, ingress.Seen) (net.Conn, error) {
	return nil, errors.ErrUnsupported
}
func (refuses) DialPacket(context.Context, transport.Address, ingress.Seen) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

// While the device is up the system asks its resolver for every name, and no other: not that of
// the network under it either, which it asked before and asks again after.
//
// It changes the machine's network settings for a while, so it runs only where
// NOVRA_SYSTEM_TEST is 1 (CI's machines), as an administrator. NOVRA_WINTUN names wintun.dll.
func TestTheDeviceAloneIsAskedForNames(t *testing.T) {
	if os.Getenv("NOVRA_SYSTEM_TEST") != "1" {
		t.Skip("changes the machine's network settings: NOVRA_SYSTEM_TEST=1 to run it")
	}
	dll, err := os.ReadFile(os.Getenv("NOVRA_WINTUN"))
	if err != nil {
		t.Fatalf("wintun.dll (NOVRA_WINTUN): %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(self), "wintun.dll"), dll, 0o644); err != nil {
		t.Fatal(err)
	}

	// The network's resolver is one of this test's.
	network := &knows{at: [4]byte{192, 0, 2, 1}}
	conn, err := net.ListenPacket("udp4", "127.0.0.2:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err == nil {
				conn.WriteTo(network.Exchange(t.Context(), b[:n], true), from)
			}
		}
	}()
	under, err := winipcfg.LUIDFromIndex(uint32(defaultIndex(0)))
	if err != nil {
		t.Skipf("this machine is on no network: %v", err)
	}
	if err := under.SetDNS(windows.AF_INET, []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { under.SetDNS(windows.AF_INET, nil, nil) }) // what the network gives it

	run := rand.Uint32()
	look := func(name string) (string, time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		began := time.Now()
		got, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
		if err != nil {
			var dns *net.DNSError
			if errors.As(err, &dns) && dns.IsNotFound {
				return "no such name", time.Since(began)
			}
			return err.Error(), time.Since(began)
		}
		return fmt.Sprint(got), time.Since(began)
	}
	// asks looks up names that no one looked up before, and wants them of the one resolver.
	asks := func(when string, whose, not *knows) {
		t.Helper()
		at := fmt.Sprint([]netip.Addr{netip.AddrFrom4(whose.at)})
		for i := range 5 {
			name := fmt.Sprintf("%s-%d-%08x.test", when, i, run)
			if got, took := look(name); got != at || whose.times(name) == 0 || not.times(name) > 0 || took > 3*time.Second {
				t.Errorf("%s: %s after %v, want %s; asked of the right one %d times, of the other %d", name, got, took.Round(time.Millisecond), at, whose.times(name), not.times(name))
			}
			name = "no-" + name
			if got, took := look(name); got != "no such name" || not.times(name) > 0 || took > 3*time.Second {
				t.Errorf("%s: %s after %v; asked of the other %d times", name, got, took.Round(time.Millisecond), not.times(name))
			}
		}
	}
	rule := func() bool {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, policies+`\`+ourPolicy, registry.QUERY_VALUE)
		if err == nil {
			k.Close()
		}
		return err == nil
	}

	device := &knows{at: [4]byte{192, 0, 2, 2}}
	Recover("", nil)
	asks("before", network, device)
	d, err := Open(Config{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	in, err := ingress.Start(d, refuses{}, device, nil, nil)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	asks("within", device, network)
	in.Close()
	d.Close()
	if rule() {
		t.Error("the rule for names is still there after the device")
	}
	asks("after", network, device)

	// A run that was killed leaves the rule behind: the next takes it away.
	if err := askAlone(peer(Config{}.withDefaults().Addr4)); err != nil {
		t.Fatal(err)
	}
	Recover("", nil)
	if rule() {
		t.Error("the rule for names of a run that was killed is still there")
	}
	asks("recovered", network, device)
}
