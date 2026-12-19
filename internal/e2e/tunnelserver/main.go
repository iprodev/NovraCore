// SPDX-License-Identifier: AGPL-3.0-or-later

// Command tunnelserver is the server side of a tunnel for the tests that
// need one as a program of its own, in a network of its own. It is the
// core's server package with a main and nothing more: it serves, or with
// -keygen makes the key file, or with -link prints a link for a resolver.
// The server people run is novra-server, which has a repository of its
// own (github.com/iprodev/novraserver).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/server"
)

func main() {
	zone := flag.String("zone", "", "the tunnel's zone")
	key := flag.String("key", "", "the file that holds the private key")
	listen := flag.String("listen", ":53", "the address to answer DNS on")
	keygen := flag.Bool("keygen", false, "make the key file, and do nothing else")
	file := flag.String("config", "", "serve as this server file says (the other options are not read)")
	link := flag.String("link", "", "print a link with this resolver, and do nothing else")
	bind := flag.Bool("bind", false, "send to destinations out of the interface this machine reaches the internet by, past a tunnel device of a client beside it (macOS, Windows)")
	flag.Parse()

	if addr := os.Getenv("NOVRA_PPROF"); addr != "" {
		go http.ListenAndServe(addr, nil)
	}
	if *file != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		s, err := server.Open(*file, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
		if err == nil {
			err = s.Run(ctx)
		}
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "tunnelserver:", err)
			os.Exit(1)
		}
		return
	}
	if *keygen {
		private, _, err := server.GenerateKey()
		if err == nil {
			err = os.WriteFile(*key, []byte(server.FormatKey(private)+"\n"), 0o600)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "tunnelserver:", err)
			os.Exit(1)
		}
		return
	}

	text, err := os.ReadFile(*key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnelserver:", err)
		os.Exit(1)
	}
	private, err := server.ParseKey(strings.TrimSpace(string(text)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnelserver:", err)
		os.Exit(1)
	}
	if *link != "" {
		public, err := server.PublicKey(private)
		if err == nil {
			var l string
			if l, err = server.Link(server.LinkOptions{Zone: *zone, PublicKey: public, Resolvers: []string{*link}, Name: "Test"}); err == nil {
				fmt.Println(l)
				return
			}
		}
		fmt.Fprintln(os.Stderr, "tunnelserver:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := server.Config{
		Zone:       *zone,
		Listen:     *listen,
		PrivateKey: private,
		// The tests' destinations are on private addresses.
		Policy: server.Policy{AllowPrivate: true},
		Logger: slog.New(slog.NewTextHandler(os.Stderr, nil)),
	}
	if *bind {
		index, err := outward()
		if err != nil {
			fmt.Fprintln(os.Stderr, "tunnelserver:", err)
			os.Exit(1)
		}
		if iface, err := net.InterfaceByIndex(index); err == nil {
			fmt.Fprintln(os.Stderr, "tunnelserver: sending out of", iface.Name, index)
		}
		sockmark.SetInterface(func() int { return index })
		cfg.Control = sockmark.Dialer().Control
	}
	err = server.Run(ctx, cfg)
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "tunnelserver:", err)
		os.Exit(1)
	}
}

// outward returns the index of the interface this machine reaches the
// internet by, before a tunnel device takes everything: the one whose
// address a socket towards the internet is given.
func outward() (int, error) {
	probe, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return 0, err
	}
	local := probe.LocalAddr().(*net.UDPAddr).IP
	probe.Close()
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
				return iface.Index, nil
			}
		}
	}
	return 0, fmt.Errorf("no interface has %s", local)
}
