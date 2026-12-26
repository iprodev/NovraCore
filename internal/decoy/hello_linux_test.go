// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
)

// first is a connection that keeps the first thing written to it, and has no other.
type first struct {
	net.Conn
	hello []byte
}

var errKept = errors.New("kept")

func (f *first) Write(b []byte) (int, error) {
	if f.hello == nil {
		f.hello = bytes.Clone(b)
	}
	return 0, errKept
}

func (f *first) Read([]byte) (int, error)         { return 0, errKept }
func (f *first) Close() error                     { return nil }
func (f *first) SetDeadline(time.Time) error      { return nil }
func (f *first) SetReadDeadline(time.Time) error  { return nil }
func (f *first) SetWriteDeadline(time.Time) error { return nil }

// helloOf is a ClientHello for name as a way sends it.
func helloOf(t testing.TB, f carrier.Fingerprint, name string, within int) []byte {
	t.Helper()
	var c first
	if _, _, err := (carrier.Options{Fingerprint: f, NameWithin: within}).HandshakeTLS(context.Background(), &c, name, []string{"http/1.1"}); !errors.Is(err, errKept) {
		t.Fatal(err)
	}
	return c.hello
}

// Of thousands of ClientHellos as Chrome sends them, for short names and long, the
// name is in what the decoy stands for each time; its domain is whole in no packet;
// and the message is the one that was meant. As they come by chance it is behind that
// in about half: which the decoy hides nothing of. The other browsers have it ahead by
// themselves. NOVRA_HELLOS is how many, where it is set.
func TestTheNameIsBehindTheDecoy(t *testing.T) {
	label := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('a' + rand.IntN(26))
		}
		return string(b)
	}
	many := 2000
	if n, err := strconv.Atoi(os.Getenv("NOVRA_HELLOS")); err == nil {
		many = n
	}
	fake, err := carrier.HelloFor("www.seen.test", 1400)
	if err != nil {
		t.Fatal(err)
	}
	orders, behind := map[int]int{}, 0
	for i := range many {
		domain := label(1+rand.IntN(20)) + ".test"
		name := domain
		for i%3 > 0 && len(name) < 30*(i%3) || i%50 == 0 && len(name) < 180 {
			name = label(1+rand.IntN(60)) + "." + name
		}
		f := carrier.FingerprintChrome
		if i%100 == 99 {
			f = carrier.FingerprintFirefox
		}
		b := helloOf(t, f, name, decoy.NameWithin)
		at := bytes.Index(b, []byte(name))
		if at < 0 || at+len(name) > decoy.NameWithin {
			t.Fatalf("%s: the name of %d bytes ends at %d", f, len(name), at+len(name))
		}
		orders[at]++
		out, err := decoy.Recut(b, len(fake))
		if err != nil {
			t.Fatal(err)
		}
		if msg, n := message(out); !bytes.Equal(msg, b[5:]) || n != 3 {
			t.Fatalf("%s: a message of %d bytes in %d records, and one of %d was meant", name, len(msg), n, len(b)-5)
		}
		if bytes.Contains(out[:len(fake)], []byte(domain)) || bytes.Contains(out[len(fake):], []byte(domain)) {
			t.Fatalf("%s: its domain is whole in a packet", name)
		}
		if out[len(fake)] != 0x16 || out[len(fake)+1] != 3 || len(fake)+5+int(binary.BigEndian.Uint16(out[len(fake)+3:])) != len(out) {
			t.Fatal("the packet behind the decoy does not begin with a record")
		}
		if i%20 == 0 {
			b := helloOf(t, carrier.FingerprintChrome, name, 0)
			if bytes.Index(b, []byte(name))+len(name) > len(fake)-10 {
				behind++
			}
		}
	}
	if len(orders) < 20 {
		t.Errorf("the name is in %d places alone: it is another order each time", len(orders))
	}
	if part := float64(behind) / float64(many/20); part < 0.2 || part > 0.7 {
		t.Errorf("as they come it is behind the decoy in %.0f %%", part*100)
	} else {
		t.Logf("as they come it is behind the decoy in %.0f %%; in %d places of those", part*100, len(orders))
	}
	// As long a name as there is.
	name := strings.Repeat(label(60)+".", 4) + "example"
	for range 50 {
		b := helloOf(t, carrier.FingerprintChrome, name, decoy.NameWithin)
		if at := bytes.Index(b, []byte(name)); at < 0 || at+len(name) > decoy.NameWithin {
			t.Fatalf("a name of %d bytes ends at %d", len(name), at+len(name))
		}
	}
}
