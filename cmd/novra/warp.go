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
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/platform"
	"github.com/iprodev/novracore/internal/provision"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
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
	api := fs.String("api", "", "")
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
	// tunnel of another link. Straight over the network the API is asked in
	// each form that the engine has it asked in.
	logged := slog.New(redact.NewHandler(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	client := engine.New(engine.Config{Network: platform.NetworkID, Logger: logged}).WARPClient()
	client.BaseURL = *api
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
		ch, err := buildFirst(ctx, p, logged)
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
		Client: &client, Below: below, ID: id, Name: name, MASQUEFirst: *masqueFirst, Endpoint: *endpoint,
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
	check := fs.Bool("check", false, "")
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
		prober warp.EndpointProber
		// from is where endpoints are looked for.
		from = places.Initial().HTTP3
		// resolvers are what a trial of a WireGuard endpoint asks through
		// the tunnel; the MASQUE exit asks by itself.
		resolvers []netip.Addr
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
		noise, err := exit.NoiseOf(c.Exit.Options)
		if err != nil {
			return fmt.Errorf("the link's noise: %v", err)
		}
		// The probe's flow begins as the tunnel's does.
		prober = &masque.Prober{ServerName: options.SNI, Pins: pins, Before: noise.Send}
	} else {
		var device struct {
			PrivateKey    string   `json:"private_key"`
			PeerPublicKey string   `json:"peer_public_key"`
			Reserved      []int    `json:"reserved"`
			Form          string   `json:"form"`
			DNS           []string `json:"dns"`
			Device        *struct {
				ID    string `json:"id"`
				Token string `json:"token"`
				API   string `json:"api"`
			} `json:"device"`
		}
		if err := json.Unmarshal(c.Exit.Options, &device); err != nil {
			return err
		}
		wg := &warp.Prober{Form: device.Form}
		if wg.PrivateKey, err = base64.StdEncoding.DecodeString(device.PrivateKey); err != nil {
			return fmt.Errorf("the link's private key: %v", err)
		}
		if wg.PeerPublicKey, err = base64.StdEncoding.DecodeString(device.PeerPublicKey); err != nil {
			return fmt.Errorf("the link's peer key: %v", err)
		}
		for i := 0; i < len(device.Reserved) && i < len(wg.Reserved); i++ {
			wg.Reserved[i] = byte(device.Reserved[i])
		}
		// The noise the tunnel sends before its handshake goes before
		// the probe's too.
		if wg.Noise, err = exit.NoiseOf(c.Exit.Options); err != nil {
			return fmt.Errorf("the link's noise: %v", err)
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
		from = places.Initial().WireGuard
		// What a trial asks inside the tunnel: the link's own resolvers, or
		// those there are, of the family every WARP device has an address in.
		for _, list := range [][]string{device.DNS, places.Initial().Resolvers} {
			for _, text := range list {
				if a, err := netip.ParseAddr(text); err == nil && a.Is4() && len(resolvers) < 4 {
					resolvers = append(resolvers, a)
				}
			}
			if len(resolvers) > 0 {
				break
			}
		}
	}
	tunnel := tunnelName(c.Exit.Type)

	if *count == 0 {
		*count = 1 << 16 // as good as all
	}
	candidates := from.Endpoints(*count, sockmark.HasIPv6(ctx))
	if fs.NArg() == 2 {
		raw, err := readInput(fs.Arg(1), stdin)
		if err != nil {
			return err
		}
		if candidates, err = warp.ParseEndpoints(bytes.NewReader(raw), from.Ports); err != nil {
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
	if !*set && !*check {
		return nil
	}
	if len(answered) == 0 {
		if !*set {
			return nil
		}
		return errors.New("no endpoint answered; the link is unchanged")
	}
	sort.SliceStable(answered, func(i, j int) bool { return answered[i].RTT < answered[j].RTT })

	// A handshake that is answered is no proof that anything passes
	// after it: a trial opens the tunnel through an endpoint, as
	// connecting would, and asks a question through it.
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
	t := trial{spec: exit.WarpMASQUESpec, resolvers: resolvers, withEndpoint: withEndpoint, stderr: stderr}
	if c.Exit.Type == exit.WarpWGName {
		t.spec = exit.WarpWGSpec
	}
	if *check {
		// Every one that answered, fastest first, and with -set the
		// fastest that carried goes into the link.
		var carried []warp.ScanResult
		for _, r := range answered {
			err := t.try(ctx, r.Endpoint)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				fmt.Fprintf(stdout, "dead  %-22s %v\n", r.Endpoint, err)
				continue
			}
			carried = append(carried, r)
			fmt.Fprintf(stdout, "data  %-22s %5dms\n", r.Endpoint, r.RTT.Milliseconds())
		}
		fmt.Fprintf(stderr, "through %d of the %d that answered, a tunnel carried data\n", len(carried), len(answered))
		if !*set {
			return nil
		}
		if len(carried) == 0 {
			return errors.New("no tunnel through any of them carried anything; the link is unchanged")
		}
		answered = carried[:1]
	}
	options, err := t.first(ctx, answered)
	if err != nil {
		return err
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
	// trials is how many of the fastest endpoints -set tries a tunnel
	// through before it gives up, and trialTimeout how long each is
	// given: for MASQUE, moving the device to it as well.
	trials       = 3
	trialTimeout = 45 * time.Second
)

// trial opens the tunnel of a WARP exit through an endpoint and asks a
// question through it: what novra connect would find.
type trial struct {
	spec transport.Spec
	// resolvers are asked inside a WireGuard tunnel; the MASQUE exit asks
	// by itself as it connects.
	resolvers    []netip.Addr
	withEndpoint func(netip.AddrPort) (json.RawMessage, error)
	stderr       io.Writer
}

// try opens a tunnel through the endpoint and reports why nothing came
// through it, or nil.
func (t trial) try(ctx context.Context, endpoint netip.AddrPort) error {
	options, err := t.withEndpoint(endpoint)
	if err != nil {
		return err
	}
	fmt.Fprintf(t.stderr, "trying a tunnel through %s\n", endpoint)
	env := transport.Env{Logger: slog.New(redact.NewHandler(slog.NewTextHandler(t.stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))}
	ctx, cancel := context.WithTimeout(ctx, trialTimeout)
	defer cancel()
	st, err := t.spec.New(ctx, env, carrier.Direct{}, options)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		return err
	}
	if t.spec.Name == exit.WarpWGName {
		return exit.Carries(ctx, st, t.resolvers...)
	}
	return nil
}

// first returns the exit's options with the first of the endpoints,
// fastest first, through which a tunnel carries something.
func (t trial) first(ctx context.Context, answered []warp.ScanResult) (json.RawMessage, error) {
	var last error
	for i := 0; i < len(answered) && i < trials; i++ {
		err := t.try(ctx, answered[i].Endpoint)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			return t.withEndpoint(answered[i].Endpoint)
		}
		fmt.Fprintf(t.stderr, "no tunnel through %s: %v\n", answered[i].Endpoint, err)
		last = err
	}
	return nil, fmt.Errorf("endpoints answered the handshake, but through none of the fastest did a tunnel carry anything (%w); the link is unchanged", last)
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
