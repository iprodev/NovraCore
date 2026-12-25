// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"context"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
)

// The forms in two pieces to a real CDN, from this system.
func TestLiveForms(t *testing.T) {
	hosts := strings.Fields(os.Getenv("NOVRA_FORMS_HOSTS"))
	if len(hosts) == 0 {
		t.Skip("no names")
	}
	t.Logf("%s/%s", runtime.GOOS, runtime.GOARCH)
	for h, host := range hosts[:min(len(hosts), 2)] {
		addrs, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", host)
		if err != nil || len(addrs) == 0 {
			t.Fatalf("host %d is not looked up", h)
		}
		at := net.JoinHostPort(addrs[0].String(), "443")
		for range 3 {
			for _, f := range []struct {
				name string
				with func(c *net.TCPConn) net.Conn
			}{
				{"whole", func(c *net.TCPConn) net.Conn { return c }},
				{"split", func(c *net.TCPConn) net.Conn { return decoy.Split(c, 2) }},
				{"records", func(c *net.TCPConn) net.Conn { return decoy.Records(c, 5) }},
				{"disorder", func(c *net.TCPConn) net.Conn { return decoy.Disorder(c) }},
			} {
				began := time.Now()
				raw, err := net.DialTimeout("tcp4", at, 5*time.Second)
				if err != nil {
					t.Errorf("host %d: TCP was not made", h)
					continue
				}
				tcp := time.Since(began)
				c := f.with(raw.(*net.TCPConn))
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				began = time.Now()
				conn, _, err := carrier.Options{}.HandshakeTLS(ctx, c, host, []string{"http/1.1"})
				took := time.Since(began)
				cancel()
				as := ""
				if d, ok := c.(*decoy.Conn); ok && d.AsItIs() != nil {
					as = ", as it is: " + d.AsItIs().Error()
				}
				port := raw.LocalAddr().(*net.TCPAddr).Port
				if err != nil {
					t.Errorf("port %d, host %d, %s: no handshake in %v%s", port, h, f.name, took, as)
					raw.Close()
					continue
				}
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				conn.Write([]byte("HEAD / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"))
				b := make([]byte, 12)
				n, _ := conn.Read(b)
				t.Logf("port %d, host %d, %s: TCP %v, handshake %v%s, then %q", port, h, f.name, tcp.Round(100*time.Microsecond), took.Round(100*time.Microsecond), as, b[:n])
				conn.Close()
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
}
