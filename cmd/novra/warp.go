// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/iprodev/novracore/cli"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/provision"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

// warpCmd handles "novra warp".
func warpCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return cli.Bad("say register, scan or prefer")
	}
	switch args[0] {
	case "register":
		return warpRegister(ctx, args[1:], stdin, stdout, stderr)
	case "scan":
		return warpScan(ctx, args[1:], stdin, stdout, stderr)
	case "prefer":
		return warpPrefer(args[1:], stdin, stdout)
	}
	return cli.Bad("there is no command %q", "warp "+args[0])
}

// warpRegister registers a device and prints a link that exits through it:
// one device and one link, with an exit for each of the two tunnels WARP
// speaks.
func warpRegister(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("warp register", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	over := fs.String("over", "", "")
	endpoint := fs.String("endpoint", "", "")
	api := fs.String("api", warp.DefaultAPI, "")
	masqueFirst := fs.Bool("masque", false, "")
	if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
		return err
	}
	if *endpoint != "" {
		if _, err := transport.ParseAddress(*endpoint); err != nil {
			return fmt.Errorf("%w: -endpoint: %v", errUsage, err)
		}
	}

	// The chain WARP is reached through: nothing but the network, or the
	// tunnel of another link.
	client := &warp.Client{BaseURL: *api}
	below := config.Chain{Carrier: config.Stage{Type: carrier.DirectName}}
	id, name := "warp", "WARP"
	if *over != "" {
		p, err := loadProfile(*over, stdin)
		if err != nil {
			return err
		}
		below = p.Chains[0]
		if below.Exit.Type != exit.RelayName {
			return fmt.Errorf("-over: the link ends in the %s exit; WARP needs the relay exit, which carries datagrams", below.Exit.Type)
		}
		// Register through the tunnel as well: where it is needed, the
		// API is usually out of reach too.
		ch, err := buildFirst(ctx, p, slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
		if err != nil {
			return err
		}
		defer ch.Close()
		dialer, err := ch.Dialer()
		if err != nil {
			return err
		}
		client.Dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			dst, err := transport.ParseAddress(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialStream(ctx, dst)
		}
		below.Via = append([]config.Stage{below.Exit}, below.Via...)
		id, name = "warp-"+p.ID, "WARP over "+p.Name
	}
	if *masqueFirst {
		id, name = strings.Replace(id, "warp", "warp-masque", 1), strings.Replace(name, "WARP", "WARP (MASQUE first)", 1)
	}
	if len(id) > 64 {
		id = id[:64]
	}

	fmt.Fprintln(stderr, "registering a new WARP device; this accepts Cloudflare's terms of service for WARP")
	profile, err := provision.WARP(ctx, provision.WARPOptions{
		Client: client, Below: below, ID: id, Name: name, MASQUEFirst: *masqueFirst, Endpoint: *endpoint,
		Note: func(text string) { fmt.Fprintln(stderr, text) },
	})
	if err != nil {
		return err
	}
	link, err := config.EncodeLink(profile)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "the link reaches WARP over %s; where that does not connect it tries %s, and then %s\n",
		tunnelName(profile.Chains[0].Exit.Type), tunnelName(profile.Chains[1].Exit.Type), tunnelName(profile.Chains[2].Exit.Type))
	fmt.Fprintln(stderr, "it holds this device's keys: it is yours alone, do not share it")
	_, err = fmt.Fprintln(stdout, link)
	return err
}

// warpPrefer prints a link again with the chain of one of WARP's tunnels in
// front, so that it is the one tried first. A link keeps no memory of what
// worked: on a network where its first tunnel is blocked, every start
// waits for that one to fail and moves the device there and back.
func warpPrefer(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("warp prefer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	what := "the link"
	if len(args) == 0 {
		what = "the tunnel to prefer"
	}
	if err := cli.Parse(fs, args, 2, 2, what); err != nil {
		return err
	}
	want, ok := map[string]string{
		"wireguard": exit.WarpWGName, "wg": exit.WarpWGName,
		"masque": exit.WarpMASQUEName, "h3": exit.WarpMASQUEName,
		"masque-h2": exit.WarpMASQUEH2Name, "h2": exit.WarpMASQUEH2Name,
	}[strings.ToLower(fs.Arg(0))]
	if !ok {
		return cli.Bad("the tunnel is wireguard, masque or masque-h2, not %q", fs.Arg(0))
	}
	profile, err := loadProfile(fs.Arg(1), stdin)
	if err != nil {
		return err
	}
	var first, rest []config.Chain
	for _, c := range profile.Chains {
		if c.Exit.Type == want {
			first = append(first, c)
		} else {
			rest = append(rest, c)
		}
	}
	if len(first) == 0 {
		return fmt.Errorf("the link does not reach WARP over %s; one made with novra warp register does", tunnelName(want))
	}
	profile.Chains = append(first, rest...)
	link, err := config.EncodeLink(profile)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, link)
	return err
}

// tunnelName is what a WARP exit's tunnel is called in what people read.
func tunnelName(stage string) string {
	switch stage {
	case exit.WarpMASQUEName:
		return "MASQUE"
	case exit.WarpMASQUEH2Name:
		return "MASQUE over HTTP/2"
	}
	return "WireGuard"
}

// warpScan finds WARP endpoints that answer, for one of the tunnels of a
// link, and can write the best of them into the link.
func warpScan(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("warp scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	count := fs.Int("n", 256, "")
	timeout := fs.Duration("timeout", 2*time.Second, "")
	all := fs.Bool("all", false, "")
	set := fs.Bool("set", false, "")
	forMASQUE := fs.Bool("masque", false, "")
	forWireGuard := fs.Bool("wireguard", false, "")
	if err := cli.Parse(fs, args, 1, 2, "the link"); err != nil {
		return err
	}
	if *count < 0 {
		return cli.Bad("-n: want 0 or more")
	}
	if *forMASQUE && *forWireGuard {
		return cli.Bad("-masque and -wireguard: one tunnel at a time")
	}
	profile, err := loadProfile(fs.Arg(0), stdin)
	if err != nil {
		return err
	}

	// The tunnel to find endpoints for: the one asked for, or the one
	// the link tries first. MASQUE here is MASQUE over HTTP/3; the
	// endpoints of the tunnel over HTTP/2 are not looked for.
	want := ""
	switch {
	case *forMASQUE:
		want = exit.WarpMASQUEName
	case *forWireGuard:
		want = exit.WarpWGName
	}
	at := -1
	for i, c := range profile.Chains {
		if c.Exit.Type == want || (want == "" && (c.Exit.Type == exit.WarpWGName || c.Exit.Type == exit.WarpMASQUEName)) {
			at = i
			break
		}
	}
	if at < 0 {
		switch want {
		case exit.WarpMASQUEName:
			return errors.New("the link does not reach WARP over MASQUE (HTTP/3); one made with novra warp register does")
		case exit.WarpWGName:
			return errors.New("the link does not reach WARP over WireGuard; one made with novra warp register does")
		}
		return fmt.Errorf("the link exits through %s, not WARP; make one with novra warp register", profile.Chains[0].Exit.Type)
	}
	c := profile.Chains[at]
	if len(c.Via) > 0 || c.Carrier.Type != carrier.DirectName {
		return errors.New("this link reaches WARP through a tunnel: the endpoint is reached from the far end of it, so there is nothing to find from here")
	}

	var (
		prober     warp.EndpointProber
		candidates []netip.AddrPort
		ports      []uint16
	)
	if c.Exit.Type == exit.WarpMASQUEName {
		var options struct {
			SNI  string   `json:"sni"`
			Pins []string `json:"pins"`
		}
		if err := json.Unmarshal(c.Exit.Options, &options); err != nil {
			return err
		}
		pins, err := exit.MASQUEPins(options.Pins)
		if err != nil {
			return fmt.Errorf("the link's pins: %v", err)
		}
		prober = &masque.Prober{ServerName: options.SNI, Pins: pins}
		candidates, ports = warp.MASQUECandidates(*count), warp.MASQUEPorts
	} else {
		var device struct {
			PrivateKey    string `json:"private_key"`
			PeerPublicKey string `json:"peer_public_key"`
			Reserved      []int  `json:"reserved"`
			Device        *struct {
				ID    string `json:"id"`
				Token string `json:"token"`
				API   string `json:"api"`
			} `json:"device"`
		}
		if err := json.Unmarshal(c.Exit.Options, &device); err != nil {
			return err
		}
		wg := &warp.Prober{}
		if wg.PrivateKey, err = base64.StdEncoding.DecodeString(device.PrivateKey); err != nil {
			return fmt.Errorf("the link's private key: %v", err)
		}
		if wg.PeerPublicKey, err = base64.StdEncoding.DecodeString(device.PeerPublicKey); err != nil {
			return fmt.Errorf("the link's peer key: %v", err)
		}
		for i := 0; i < len(device.Reserved) && i < len(wg.Reserved); i++ {
			wg.Reserved[i] = byte(device.Reserved[i])
		}
		// Endpoints answer the handshake of a key they know, and a
		// device that was last used over MASQUE has its MASQUE key
		// there: it is brought back first, as the WireGuard exit would.
		if d := device.Device; d != nil && d.ID != "" && d.Token != "" && exit.PlausibleAPI(d.API) {
			if err := scanOnWireGuard(ctx, &warp.Client{BaseURL: d.API}, d.ID, d.Token, wg.PrivateKey, stderr); err != nil {
				fmt.Fprintf(stderr, "%v; if the device is on MASQUE, no endpoint will answer\n", err)
			}
		}
		prober = wg
		candidates, ports = warp.Candidates(*count), warp.EndpointPorts
	}
	tunnel := tunnelName(c.Exit.Type)

	if fs.NArg() == 2 {
		raw, err := readInput(fs.Arg(1), stdin)
		if err != nil {
			return err
		}
		if candidates, err = warp.ParseEndpoints(bytes.NewReader(raw), ports); err != nil {
			return err
		}
	}
	if len(candidates) == 0 {
		return errors.New("no endpoints to probe")
	}
	fmt.Fprintf(stderr, "probing %d WARP endpoints over %s\n", len(candidates), tunnel)

	var answered []warp.ScanResult
	warp.Scan(ctx, candidates, prober, *timeout, func(r warp.ScanResult) {
		switch {
		case r.Err == nil:
			answered = append(answered, r)
			fmt.Fprintf(stdout, "ok    %-22s %5dms\n", r.Endpoint, r.RTT.Milliseconds())
		case *all:
			fmt.Fprintf(stdout, "fail  %-22s %v\n", r.Endpoint, r.Err)
		}
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	fmt.Fprintf(stderr, "%d of %d endpoints answered the handshake\n", len(answered), len(candidates))
	if !*set {
		return nil
	}
	if len(answered) == 0 {
		return errors.New("no endpoint answered; the link is unchanged")
	}
	sort.SliceStable(answered, func(i, j int) bool { return answered[i].RTT < answered[j].RTT })

	// The link again, with the fastest endpoint. For MASQUE the
	// handshake that was answered says nothing of the device, so the
	// fastest is the fastest that gives the device a tunnel and carries
	// something through it.
	withEndpoint := func(endpoint netip.AddrPort) (json.RawMessage, error) {
		fields := map[string]json.RawMessage{}
		if err := json.Unmarshal(c.Exit.Options, &fields); err != nil {
			return nil, err
		}
		var err error
		if fields["endpoint"], err = json.Marshal(endpoint.String()); err != nil {
			return nil, err
		}
		return json.Marshal(fields)
	}
	options, err := withEndpoint(answered[0].Endpoint)
	if err != nil {
		return err
	}
	if c.Exit.Type == exit.WarpMASQUEName {
		if options, err = masqueThatCarries(ctx, answered, withEndpoint, stderr); err != nil {
			return err
		}
	}
	profile.Chains[at].Exit = config.Stage{Type: c.Exit.Type, Options: options}
	link, err := config.EncodeLink(profile)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, link)
	return err
}

const (
	// masqueTrials is how many of the fastest endpoints a scan for MASQUE
	// tries a tunnel through before it gives up, and masqueTrialTimeout
	// how long each is given.
	masqueTrials       = 3
	masqueTrialTimeout = 45 * time.Second
)

// masqueThatCarries returns the options of the MASQUE exit with the first
// of the endpoints, fastest first, that gives the link's device a tunnel
// and answers a question through it: what novra connect would find.
func masqueThatCarries(ctx context.Context, answered []warp.ScanResult, withEndpoint func(netip.AddrPort) (json.RawMessage, error), stderr io.Writer) (json.RawMessage, error) {
	env := transport.Env{Logger: slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))}
	var last error
	for i := 0; i < len(answered) && i < masqueTrials; i++ {
		endpoint := answered[i].Endpoint
		options, err := withEndpoint(endpoint)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(stderr, "trying a tunnel through %s\n", endpoint)
		tctx, cancel := context.WithTimeout(ctx, masqueTrialTimeout)
		st, err := exit.WarpMASQUESpec.New(tctx, env, carrier.Direct{}, options)
		if err == nil {
			err = st.(transport.Warmer).Warm(tctx)
			st.Close()
		}
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			return options, nil
		}
		fmt.Fprintf(stderr, "no tunnel through %s: %v\n", endpoint, err)
		last = err
	}
	return nil, fmt.Errorf("endpoints answered the handshake, but none of the fastest gave the device a tunnel that carries anything (%w); the link is unchanged", last)
}

// scanCallTimeout bounds what a scan asks of the API before it starts.
const scanCallTimeout = 20 * time.Second

// scanOnWireGuard asks the API which tunnel a device is on and, if that is
// MASQUE, has its WireGuard key enrolled again.
func scanOnWireGuard(ctx context.Context, api *warp.Client, id, token string, private []byte, stderr io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, scanCallTimeout)
	defer cancel()
	onMASQUE, err := api.OnMASQUE(ctx, id, token)
	if err != nil || !onMASQUE {
		return err
	}
	public, err := (&warp.Device{PrivateKey: private}).PublicKey()
	if err != nil {
		return err
	}
	fmt.Fprintln(stderr, "the device is on MASQUE; moving it to WireGuard for the scan (the MASQUE exit moves it back when it is used)")
	return api.EnrollWireGuard(ctx, id, token, public)
}
