// SPDX-License-Identifier: AGPL-3.0-or-later

// Command novra is the Novra command-line client.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iprodev/novracore/cli"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/platform"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/service"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundev"
	"github.com/iprodev/novracore/internal/version"
)

const usage = `usage:
  novra version                     print build information
  novra connect [-listen ADDR] [-auth USER:PASSWORD] [-v] <link|file|profile>
                                    connect a profile, here in this terminal,
                                    and keep it connected until stopped:
                                    SOCKS5 on ADDR (127.0.0.1:1080 unless the
                                    settings say otherwise). The chain that
                                    connected is tried first next time. To
                                    share the tunnel with other devices,
                                    listen on a network address, which
                                    needs -auth.
  novra profile add [-id ID] [-replace] <link|file|URL>
                                    keep a profile, under the ID in it or
                                    the one given; prints the ID it got,
                                    which is the next free one if the ID is
                                    taken and -replace is not said. A URL
                                    is a subscription: a page that gives
                                    the link, fetched again now and then.
  novra profile refresh <profile>   fetch a profile's subscription again
  novra profile list                the profiles kept, and their chains
  novra profile show [-link] <profile>
                                    a profile, as JSON or as a link
  novra profile remove <profile>
  novra up [-keep-trying] <profile> have novrad connect a profile, and wait
                                    until it is connected or has failed.
                                    With -keep-trying it does not fail: it
                                    tries until it connects.
  novra down                        have novrad take the connection down
  novra service [-dir DIR] [-socket PATH] [-socket-group GROUP] [-v]
                                    be novrad: run the engine until stopped,
                                    for novra up, status and the rest. For
                                    where there is room for one program.
  novra status [-json]              what novrad is doing
  novra speed [-json] [-url URL]    measure the connection: latency, and
                                    download and upload over four
                                    connections at once, through the tunnel
                                    to Cloudflare's speed test (or URL, a
                                    server that answers as it does). About
                                    twenty seconds; at most 90 MB.
  novra faster [-json]              for WARP over MASQUE: measure the way to
                                    the endpoint in use and others, and move
                                    the connection to one that is faster by
                                    enough, which is remembered for the
                                    network
  novra log                         follow novrad: states and log lines
  novra settings                    print the settings
  novra settings set <name> <value> change one: socks5.listen 127.0.0.1:1081,
                                    connect_on_start warp, routing.direct
                                    ir,private (or cn, ru, any country's
                                    code), tun.enabled true (the whole
                                    system's traffic; as root or an
                                    administrator), system_proxy true
                                    (macOS and Windows: the system's proxy
                                    settings point at the engine while it
                                    is connected),
                                    discovery.enabled false (no search for
                                    resolvers when a chain's own do not
                                    reach its server), discovery.lists
                                    system,iran, ways.mode split (a Novra
                                    server's session over several of its
                                    ways at once; standby, the default,
                                    keeps one more up to take over; one,
                                    a way at a time), ways.most 3,
                                    warp.http2.ports 443,8443 (where WARP is
                                    looked for, a list of your own in the
                                    place of Novra's; empty for Novra's
                                    again). They take effect with the next
                                    connection.
  novra route [-udp] [-protocol tls|http|quic|bittorrent] <host[:port]>...
                                    what the routing rules of the settings
                                    make of destinations: tunnel, direct or
                                    block, and which rule said so
  novra route import [-apply] [-outbound TAG=PROFILE]... <file|->
                                    read the routing of an Xray
                                    configuration (whole, or its routing
                                    section) and print the rules Novra makes
                                    of it, with what it cannot do as Xray
                                    would; -apply puts them into the
                                    settings. Outbounds of the freedom
                                    protocol, or tagged direct, are reached
                                    directly; blackhole, or block, refused;
                                    the rest go through the tunnel, or that
                                    of PROFILE for TAG.
  novra geo info                    the lists the rules read with geosite:,
                                    geoip: and a country's code: built in,
                                    or downloaded
  novra geo update [geosite|geoip] [-url URL]
                                    download the lists (through the tunnel
                                    while connected) from where the settings
                                    say (routing.geo), or v2fly's
  novra scan (-link LINK | -zone ZONE)
             [-c 64] [-timeout 4s] [-fingerprint NAME] [-stealth]
             [-record txt|aaaa|a|auto] [-all] [-top N]
             [-lists system,iran,global] [file|-]
                                    find resolvers that carry the tunnel; the
                                    file lists resolvers and CIDR ranges.
                                    -lists adds those of the lists Novra
                                    comes with: system is this network's
                                    own, iran public resolvers in Iran,
                                    global those of the large operators.
                                    With -link and -top N, print the link
                                    with the N fastest of them.
  novra link decode <link>          print the profile inside a novra:// link
  novra link encode <file|->        print the novra:// link for a profile JSON file
  novra warp register [-masque] [-over LINK] [-endpoint HOST:PORT]
                                    register a new Cloudflare WARP device and
                                    print a link that exits through WARP. The
                                    one link reaches WARP three ways, tried
                                    in this order: WireGuard, MASQUE (HTTP/3
                                    on UDP 443), and MASQUE over HTTP/2 (TCP
                                    443, slow, for where the others do not
                                    connect); with -masque, WireGuard comes
                                    last. Straight from this network, or with
                                    -over through the tunnel of LINK, which
                                    must end in the relay exit. -endpoint
                                    names another endpoint for the tunnel
                                    that is tried first. The link holds the
                                    device's keys.
  novra warp prefer <wireguard|masque|masque-h2> <link|file>
                                    print a WARP link with that tunnel tried
                                    first: for a network where the one the
                                    link tries first does not connect.
  novra warp scan [-masque|-wireguard] [-n 256] [-timeout 2s] [-all]
                  [-check] [-set] <link|file> [endpoints]
                                    find WARP endpoints that answer, for the
                                    tunnel the link tries first or the one
                                    named, by starting a handshake with each:
                                    N of WARP's known addresses and ranges,
                                    or those in a file (IP:port, IP or CIDR).
                                    -check opens a tunnel through each that
                                    answered and says which carried data.
                                    With -set, print the link with the
                                    fastest through which a tunnel carried
                                    data. For WireGuard, a device that is on
                                    MASQUE is brought to WireGuard first.

resolvers:
  192.0.2.1  192.0.2.1:5353         DNS over UDP
  tcp://192.0.2.1                   DNS over TCP
  tls://192.0.2.1                   DNS over TLS
  tls://dns.example#192.0.2.1       the same, with a certificate for a name
  https://192.0.2.1/dns-query       DNS over HTTPS
  https://dns.example/dns-query#192.0.2.1

TLS and HTTPS resolvers see the handshake of a browser: chrome unless the
profile or -fingerprint says firefox, safari, or go for Go's own.

profiles and settings:
  They are kept in a directory of your own (novra, in your settings
  directory); -dir DIR names another, for these commands and for novrad.
  novra profile and novra settings work with or without novrad running;
  up, down, status and log talk to novrad.
`

// buildTimeout bounds connecting one chain.
const buildTimeout = 60 * time.Second

// errUsage marks errors caused by wrong arguments; they exit with status 2,
// after the part of the usage text they are about and the reason.
var errUsage = cli.ErrUsage

func main() {
	hostdns.Install()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, cli.Args(), os.Stdin, os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit status.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := dispatch(ctx, args, stdin, stdout, stderr)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		cli.Report(stderr, "novra", usage, args, err)
		return 2
	default:
		fmt.Fprintln(stderr, "novra:", err)
		return 1
	}
}

func dispatch(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "version":
		_, err := fmt.Fprintln(stdout, version.String("novra"))
		return err
	case "connect":
		return connect(ctx, args[1:], stdin, stderr)
	case "profile":
		return profileCmd(ctx, args[1:], stdin, stdout)
	case "up":
		return upCmd(ctx, args[1:], stdout, stderr)
	case "down":
		return downCmd(ctx, args[1:])
	case "status":
		return statusCmd(ctx, args[1:], stdout)
	case "speed":
		return speedCmd(ctx, args[1:], stdout)
	case "faster":
		return fasterCmd(ctx, args[1:], stdout)
	case "log":
		return logCmd(ctx, args[1:], stdout)
	case "settings":
		return settingsCmd(ctx, args[1:], stdout)
	case "route":
		return routeCmd(ctx, args[1:], stdin, stdout)
	case "geo":
		return geoCmd(ctx, args[1:], stdout)
	case "scan":
		return scanCmd(ctx, args[1:], stdin, stdout, stderr)
	case "link":
		return link(args[1:], stdin, stdout)
	case "warp":
		return warpCmd(ctx, args[1:], stdin, stdout, stderr)
	case "service":
		return service.Command(ctx, args[1:], stderr, version.String("novra"))
	case "help", "-h", "--help":
		_, err := fmt.Fprint(stdout, usage)
		return err
	default:
		return cli.Bad("there is no command %q", args[0])
	}
}

// connect runs the engine in this process: it connects a profile and keeps
// it connected until the program is stopped.
func connect(ctx context.Context, args []string, stdin io.Reader, stderr io.Writer) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "")
	auth := fs.String("auth", "", "")
	verbose := fs.Bool("v", false, "")
	dir := dirFlag(fs)
	if err := cli.Parse(fs, args, 1, 1, "the link"); err != nil {
		return err
	}
	username, password, err := parseAuth(*auth)
	if err != nil {
		return err
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(redact.NewHandler(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level})))

	// The store gives the settings and the memory of which chain
	// connects where, and takes a profile's ID for the profile. A link
	// connects without one.
	settings := config.DefaultSettings()
	var memory engine.Memory
	st, err := openStore(*dir)
	if err != nil {
		log.Debug("no store; connecting without settings and without memory", "err", err)
	} else {
		if settings, err = st.Settings(); err != nil {
			return err
		}
		memory = st
	}
	if *listen != "" {
		settings.SOCKS5.Listen = *listen
	}
	if username != "" {
		settings.SOCKS5.Username, settings.SOCKS5.Password = username, password
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	p, err := loadProfile(fs.Arg(0), stdin)
	if err != nil {
		// Not a link and not a file: the ID of a stored profile.
		stored, notStored := config.Profile{}, error(store.ErrNotFound)
		if st != nil && !config.IsLink(fs.Arg(0)) {
			stored, notStored = st.Profile(fs.Arg(0))
		}
		if notStored != nil {
			return err
		}
		p = stored
	}

	geoDir := ""
	if st != nil {
		geoDir = filepath.Join(st.Dir(), "geo")
	}
	if st != nil {
		if device, err := st.Device(); err == nil {
			session.SetDevice(device)
		}
	}
	stateDir := ""
	if st != nil {
		stateDir = st.Dir()
	}
	eng := engine.New(engine.Config{
		Registry: builtin.Registry(), Logger: log, Memory: memory, Network: platform.NetworkID,
		OpenTUN: service.OpenTUNIn(stateDir), Mark: tundev.DefaultMark, GeoDir: geoDir,
		SystemProxy: service.SystemProxyIn(stateDir, log),
	})
	updates := eng.Subscribe()
	defer updates.Cancel()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		eng.Run(ctx)
		close(done)
	}()
	defer func() { cancel(); <-done }()
	var others map[string]config.Profile
	if st != nil {
		if others, err = engine.Others(settings.Routing, p.ID, st.Profile); err != nil {
			return fmt.Errorf("routing: %w", err)
		}
	}
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{Others: others}); err != nil {
		return err
	}
	// Until it is up, a failure ends the program with the reasons.
	// Once it is up it is kept up, and made again when it is lost.
	for {
		select {
		case u := <-updates.C:
			if u.Status != nil && u.Status.State == engine.StateFailed {
				return errors.New(u.Status.Error)
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// buildFirst connects the profile's chains in order of preference, raced
// as the engine races them, and returns the first that works.
func buildFirst(ctx context.Context, p config.Profile, log *slog.Logger) (*chain.Chain, error) {
	reg := builtin.Registry()
	env := transport.Env{Logger: log}
	tries := make([]int, len(p.Chains))
	holds := make([][]string, len(p.Chains))
	for i, c := range p.Chains {
		tries[i], holds[i] = i, chain.Holds(reg, c)
	}
	tries = config.DNSLast(p.Chains, tries) // they carry little
	// A form in which a filter is not to read the name is for where the others
	// fail.
	turn := func(i int) chain.Turn {
		if s := p.Chains[i].Session; s != nil && hellos.Hides(s.Form()) {
			return chain.NotYet
		}
		return chain.InTurn
	}
	r := chain.Race(ctx, tries, holds, turn, chain.RaceAfter, func(ctx context.Context, i int) (*chain.Chain, error) {
		bctx, cancel := context.WithTimeout(ctx, buildTimeout)
		defer cancel()
		ch, err := chain.Build(bctx, reg, env, p.Chains[i])
		if err != nil && ctx.Err() == nil {
			log.Warn("chain failed", "chain", i, "err", err)
		}
		return ch, err
	})
	if ctx.Err() != nil {
		if r.Chain != nil {
			r.Chain.Close()
		}
		return nil, ctx.Err()
	}
	if r.Chain != nil {
		return r.Chain, nil
	}
	errs := make([]error, len(r.Failures))
	for k, f := range r.Failures {
		errs[k] = fmt.Errorf("chain %d: %w", f.Index, f.Err)
	}
	return nil, fmt.Errorf("no chain could connect: %w", errors.Join(errs...))
}

// parseAuth splits "user:password". The empty string means no
// authentication.
func parseAuth(s string) (username, password string, err error) {
	if s == "" {
		return "", "", nil
	}
	username, password, ok := strings.Cut(s, ":")
	if !ok || username == "" || password == "" || len(username) > 255 || len(password) > 255 {
		return "", "", fmt.Errorf("%w: -auth wants USER:PASSWORD, each of 1 to 255 bytes", errUsage)
	}
	return username, password, nil
}

// loadProfile reads a novra:// link, a profile JSON file, or JSON on stdin.
func loadProfile(arg string, stdin io.Reader) (config.Profile, error) {
	if config.IsLink(arg) {
		return config.DecodeLink(arg)
	}
	raw, err := readInput(arg, stdin)
	if err != nil {
		return config.Profile{}, err
	}
	var p config.Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return config.Profile{}, fmt.Errorf("read profile: %w", err)
	}
	return p, p.Validate()
}

func link(args []string, stdin io.Reader, stdout io.Writer) error {
	switch {
	case len(args) == 0:
		return cli.Bad("say decode or encode")
	case args[0] != "decode" && args[0] != "encode":
		return cli.Bad("there is no command %q", "link "+args[0])
	case len(args) == 1:
		return cli.Bad("what to %s is missing", args[0])
	case len(args) > 2:
		return cli.Bad("unexpected argument %q", args[2])
	}
	switch args[0] {
	case "decode":
		p, err := config.DecodeLink(args[1])
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(p)

	case "encode":
		raw, err := readInput(args[1], stdin)
		if err != nil {
			return err
		}
		var p config.Profile
		if err := json.Unmarshal(raw, &p); err != nil {
			return fmt.Errorf("read profile: %w", err)
		}
		l, err := config.EncodeLink(p)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, l)
		return err
	}
	return nil
}

// readInput reads a file, or stdin when path is "-".
func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}
