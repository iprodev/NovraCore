// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

// WarpWGName is the name of the WireGuard exit in profiles.
const WarpWGName = "warp-wg"

// WarpWGSpec registers the WireGuard exit: a WireGuard tunnel to a peer
// such as a Cloudflare WARP endpoint, run entirely in this process. The
// stage below only has to carry datagrams to the peer; a network stack in
// user space turns the IP packets of the tunnel back into the streams and
// datagrams asked for.
var WarpWGSpec = transport.Spec{
	Kind:     transport.KindExit,
	Name:     WarpWGName,
	Requires: transport.CapDatagram,
	Provides: transport.CapStream | transport.CapDatagram,
	New:      newWireGuard,
	Holds:    warpHolds,
}

const (
	// wireGuardKeySize is the size of WireGuard's keys.
	wireGuardKeySize = 32
	// defaultWireGuardMTU is the MTU WARP uses inside its tunnel, and the
	// smallest IPv6 allows.
	defaultWireGuardMTU = 1280
	maxWireGuardMTU     = 1420
	// wireGuardKeepalive keeps the path open through NATs and, over a
	// tunnel that polls, keeps answers coming.
	wireGuardKeepalive = 25 * time.Second
	// wireGuardFirstWait is how long Warm waits for the first handshake
	// before it asks the API whether the device is on WireGuard at all,
	// when the link names the device. A handshake that is going to come
	// is there in less.
	wireGuardFirstWait = 3 * time.Second
	// greetAnew is for how long after a handshake was begun that one goes again
	// where the tunnel is greeted on another port (goesOn): its answer may be late.
	// Then another is begun, as an endpoint takes each but once, and its answer may
	// be lost.
	greetAnew = 1500 * time.Millisecond
	// handshakePoll is how often Warm looks for the first handshake, and
	// wireGuardHandshakeTimeout how long it waits for it: WireGuard tries
	// again every five seconds, so this is three tries.
	handshakePoll             = 50 * time.Millisecond
	wireGuardHandshakeTimeout = 15 * time.Second
)

// defaultWireGuardDNS are the resolvers used inside the tunnel for names
// to connect to.
var defaultWireGuardDNS = []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"}

type wireGuardOptions struct {
	// PrivateKey and PeerPublicKey are in base64, as WireGuard writes
	// keys.
	PrivateKey    string `json:"private_key"`
	PeerPublicKey string `json:"peer_public_key"`
	// Endpoint is the peer's host:port.
	Endpoint string `json:"endpoint"`
	// Addresses are this device's addresses inside the tunnel.
	Addresses []string `json:"addresses"`
	// Reserved, if given, are the three bytes WARP puts in the reserved
	// field of every WireGuard message to tell its clients apart.
	Reserved []int `json:"reserved"`
	// Form is how the messages go: WireGuard's own (default), or "tagged", as
	// WARP's own client has them now (warp.FormTagged), which has no place for
	// the reserved bytes.
	Form string `json:"form"`
	// DNS are the resolvers used inside the tunnel (default
	// Cloudflare's).
	DNS []string `json:"dns"`
	// MTU of the tunnel (default 1280).
	MTU int `json:"mtu"`
	// Device, if given, is the WARP device the key belongs to: when no
	// handshake comes because the device is on MASQUE, the exit asks the
	// API to bring it back to WireGuard.
	Device *deviceOptions `json:"device"`
	// Noise is what goes before the handshake (warp.Noise): without it the
	// flow begins as a call does (warp.CallNoise); {"count": 0} sends
	// nothing. Through a tunnel nothing is sent: no censor sees the
	// handshake.
	Noise *noiseOptions `json:"noise"`
}

// noiseOptions are those of warp.Noise; what is left out is as in
// warp.RandomNoise.
type noiseOptions struct {
	// First is what the first datagram imitates: "quic", "dns" or "stun",
	// with which nothing of the rest is sent.
	First *string `json:"first"`
	Count *int    `json:"count"`
	// Size and DelayMS are each the least and the most.
	Size    []int `json:"size"`
	DelayMS []int `json:"delay_ms"`
}

// NoiseOf returns the noise the options of an exit to WARP over WireGuard, or over
// MASQUE over HTTP/3, say for a tunnel over the network itself: what a probe of
// its endpoints sends too, so as to be seen as the tunnel is.
func NoiseOf(options json.RawMessage) (warp.Noise, error) {
	var opts struct {
		Noise *noiseOptions `json:"noise"`
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		return warp.Noise{}, err
	}
	return noiseOf(opts.Noise, carrier.DirectName)
}

// noiseOf returns the noise options say for a flow over the stage named below:
// none but over the network itself.
func noiseOf(o *noiseOptions, below string) (warp.Noise, error) {
	n := warp.CallNoise
	if o != nil {
		var err error
		if n, err = o.noise(); err != nil {
			return n, err
		}
	}
	if below != carrier.DirectName {
		return warp.Noise{}, nil
	}
	return n, nil
}

// noise returns the noise o says.
func (o *noiseOptions) noise() (warp.Noise, error) {
	n := warp.RandomNoise
	if o.First != nil {
		n.First = *o.First
	}
	if n.First == warp.NoiseSTUN {
		return warp.Noise{First: warp.NoiseSTUN}, nil
	}
	if o.Count != nil {
		n.Count = *o.Count
	}
	if o.Size != nil {
		if len(o.Size) != 2 {
			return n, errors.New("size: want the least and the most, in bytes")
		}
		n.MinSize, n.MaxSize = o.Size[0], o.Size[1]
	}
	if o.DelayMS != nil {
		if len(o.DelayMS) != 2 {
			return n, errors.New("delay_ms: want the least and the most")
		}
		n.MinDelay, n.MaxDelay = time.Duration(o.DelayMS[0])*time.Millisecond, time.Duration(o.DelayMS[1])*time.Millisecond
	}
	return n, n.Validate()
}

// wireGuard is the WireGuard exit stage.
type wireGuard struct {
	dev      *device.Device
	net      *netstack.Stack
	endpoint transport.Address
	log      *slog.Logger
	// device is the WARP device the key belongs to, if the link says,
	// and public the public half of the key, which is what the API is
	// given.
	device *warpDevice
	public []byte
	// firstWait and wait are how long Warm waits for the handshake
	// before it asks the API, and in all.
	firstWait, wait time.Duration
	// filler fills the tunnel once it is up, if asked to, until ctx, done when
	// the stage is closed, is.
	*filler
	ctx    context.Context
	cancel context.CancelFunc
	// goesOn is nil through a tunnel.
	*goesOn
	form string
	up   time.Time // since when the tunnel is
}

func newWireGuard(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	if _, ok := below.(transport.PacketDialer); !ok || !below.Capabilities().Has(transport.CapDatagram) {
		return nil, fmt.Errorf("exit %s: stage below (%T) carries no datagrams", WarpWGName, below)
	}
	var opts wireGuardOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: exit %s: %s", transport.ErrBadOptions, WarpWGName, fmt.Sprintf(format, args...))
	}

	private, err := wireGuardKey(opts.PrivateKey)
	if err != nil {
		return nil, bad("private_key: %v", err)
	}
	public, err := wireGuardKey(opts.PeerPublicKey)
	if err != nil {
		return nil, bad("peer_public_key: %v", err)
	}
	endpoint, err := transport.ParseAddress(opts.Endpoint)
	if err != nil {
		return nil, bad("endpoint: %v", err)
	}
	addresses, err := parseIPs(opts.Addresses)
	if err != nil || len(addresses) == 0 {
		return nil, bad("addresses: want at least one IP address")
	}
	dns := opts.DNS
	if len(dns) == 0 {
		dns = defaultWireGuardDNS
	}
	resolvers, err := parseIPs(dns)
	if err != nil {
		return nil, bad("dns: %v", err)
	}
	var reserved [3]byte
	switch len(opts.Reserved) {
	case 0:
	case 3:
		for i, v := range opts.Reserved {
			if v < 0 || v > 255 {
				return nil, bad("reserved: want three bytes")
			}
			reserved[i] = byte(v)
		}
	default:
		return nil, bad("reserved: want three bytes")
	}
	if !warp.ValidForm(opts.Form) {
		return nil, bad("form: want %q or none", warp.FormTagged)
	}
	noise, err := noiseOf(opts.Noise, below.Name())
	if err != nil {
		return nil, bad("noise: %v", err)
	}
	mtu := opts.MTU
	if mtu == 0 {
		mtu = defaultWireGuardMTU
	}
	if mtu < defaultWireGuardMTU || mtu > maxWireGuardMTU {
		return nil, bad("mtu: want %d to %d", defaultWireGuardMTU, maxWireGuardMTU)
	}

	lists := env.WARPOf()
	account, err := newWarpDevice(WarpWGName, opts.Device, below, lists.API)
	if err != nil {
		return nil, err
	}
	own, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, bad("private_key: %v", err)
	}

	log := env.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	log = log.With("component", WarpWGName)

	stack, err := netstack.New(addresses, resolvers, mtu)
	if err != nil {
		return nil, fmt.Errorf("exit %s: %w", WarpWGName, err)
	}
	way := newPath(ctx, env, below, endpoint, noise)
	bind := newLinkBind(way.dial, endpoint.String(), reserved, way.before(), log)
	if opts.Form == warp.FormTagged {
		bind.tagged = warp.NewTagged(own.PublicKey().Bytes(), public)
	}
	bind.answered = sync.OnceFunc(func() { phase.Mark(ctx, phase.Answer) })
	dev := device.NewDevice(stack.TUN(), bind, &device.Logger{
		Verbosef: func(format string, args ...any) { log.Debug(fmt.Sprintf(format, args...)) },
		Errorf:   func(format string, args ...any) { log.Warn(fmt.Sprintf(format, args...)) },
	})

	var conf strings.Builder
	fmt.Fprintf(&conf, "private_key=%s\n", hex.EncodeToString(private))
	fmt.Fprintf(&conf, "public_key=%s\n", hex.EncodeToString(public))
	fmt.Fprintf(&conf, "endpoint=%s\n", endpoint)
	fmt.Fprintf(&conf, "persistent_keepalive_interval=%d\n", int(wireGuardKeepalive.Seconds()))
	conf.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")
	if err := dev.IpcSet(conf.String()); err != nil {
		dev.Close()
		return nil, fmt.Errorf("exit %s: %w", WarpWGName, err)
	}
	// Up opens the path to the peer through the stage below.
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("exit %s: reaching %s: %w", WarpWGName, endpoint, err)
	}
	if len(opts.DNS) == 0 {
		resolvers = nil
	}
	w := &wireGuard{
		dev: dev, net: stack, endpoint: endpoint, log: log,
		device: account, public: own.PublicKey().Bytes(),
		firstWait: wireGuardFirstWait, wait: wireGuardHandshakeTimeout,
		filler: newFiller(env, below, stack, resolvers, lists.Lists, log),
	}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	if w.form = "WireGuard's own"; opts.Form == warp.FormTagged {
		w.form = "the newer"
	}
	if way.straight {
		w.goesOn = newGoesOn(way, stack, w.asker, func() time.Duration { took, _ := bind.answers(); return took }, log)
		peer := dev.LookupPeer(device.NoisePublicKey(public))
		w.greet = func() {
			if bind.again(greetAnew) {
				return
			}
			if bind.asks() < device.RekeyTimeout {
				peer.ExpireCurrentKeypairs() // the library begins none so soon after the last else
			}
			peer.SendHandshakeInitiation(false)
		}
		w.greeted = func() time.Time { _, at := bind.answers(); return at }
	}
	return w, nil
}

// wireGuardKey decodes a key written the way WireGuard writes them.
func wireGuardKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != wireGuardKeySize {
		return nil, fmt.Errorf("want %d bytes in base64", wireGuardKeySize)
	}
	return key, nil
}

func parseIPs(list []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address", s)
		}
		out = append(out, ip)
	}
	return out, nil
}

func (w *wireGuard) Name() string { return WarpWGName }

func (w *wireGuard) Capabilities() transport.Capability {
	return transport.CapStream | transport.CapDatagram
}

// Moving implements transport.Mover.
func (w *wireGuard) Moving() bool { return w.goesOn != nil && w.goesOn.Moving() }

// Close ends the tunnel and everything dialled through it.
func (w *wireGuard) Close() error {
	w.cancel()
	w.dev.Close()
	if !w.up.IsZero() && w.goesOn != nil {
		w.log.Info("a tunnel to WARP is over", append([]any{"form", w.form, "lived", time.Since(w.up).Round(time.Second).String()}, w.told()...)...)
	}
	return nil
}

// Warm waits for the first handshake, so that a tunnel that cannot come up
// is reported when the chain is built and not when it is first used.
//
// WireGuard does not say why no handshake comes: the endpoint out of reach
// and a device whose key Cloudflare no longer has look the same. When the
// link names the device and no handshake has come after a first wait, the
// API is asked while the wait goes on. A device that is on MASQUE, as a
// link for both exits leaves it once its MASQUE exit was used, is brought
// back to WireGuard, and the handshake has its whole time again from then.
// An API that cannot be reached costs nothing: the handshake is waited for
// as long as it is without the device's name, or until the API has
// answered, whichever is later.
func (w *wireGuard) Warm(ctx context.Context) error {
	if err := w.handshake(ctx); err != nil {
		return err
	}
	phase.Mark(ctx, phase.Handshake)
	w.up = time.Now()
	w.filler.begin(w.ctx)
	if w.goesOn != nil {
		go w.goesOn.run(w.ctx)
	}
	return nil
}

// handshake waits for the first handshake, as Warm says.
func (w *wireGuard) handshake(ctx context.Context) error {
	if w.device == nil {
		return w.awaitHandshake(ctx, w.wait)
	}
	if w.awaitHandshake(ctx, w.firstWait) == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	asked := make(chan error, 1)
	go func() { asked <- w.toWireGuard(ctx) }()

	left := time.NewTimer(w.wait - w.firstWait)
	defer left.Stop()
	poll := time.NewTicker(handshakePoll)
	defer poll.Stop()
	// over is whether the wait has run out, and unmoved why a device
	// that is on MASQUE could not be brought back.
	var (
		over    bool
		unmoved error
	)
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("exit %s: no handshake with %s: %w", WarpWGName, w.endpoint, ctx.Err())
		case err := <-asked:
			asked = nil
			switch {
			case err == nil:
				left.Reset(w.wait)
				over = false
			case errors.Is(err, errDeviceInPlace):
			default:
				unmoved = err
				w.log.Debug("the device stays as it is", "err", err)
			}
		case <-left.C:
			over = true
		case <-poll.C:
		}
		done, err := w.handshaken()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if over && asked == nil {
			if unmoved != nil {
				return fmt.Errorf("exit %s: no handshake with %s: %w", WarpWGName, w.endpoint, unmoved)
			}
			return fmt.Errorf("exit %s: no handshake with %s: %w", WarpWGName, w.endpoint, context.DeadlineExceeded)
		}
	}
}

// errDeviceInPlace says the device is on the tunnel it was to be moved to.
var errDeviceInPlace = errors.New("the device is on this tunnel already")

// toWireGuard asks the API which tunnel the device is on and, if that is
// MASQUE, has the WireGuard key enrolled again.
func (w *wireGuard) toWireGuard(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, w.device.patience)
	defer cancel()
	onMASQUE, err := w.device.api.OnMASQUE(ctx, w.device.id, w.device.token)
	if err != nil {
		return fmt.Errorf("asking which tunnel the device is on failed: %w", err)
	}
	if !onMASQUE {
		return errDeviceInPlace
	}
	w.log.Info("the device is on MASQUE; moving it to WireGuard")
	if err := w.device.api.EnrollWireGuard(ctx, w.device.id, w.device.token, w.public); err != nil {
		return fmt.Errorf("the device is on MASQUE, and moving it to WireGuard failed: %w", err)
	}
	return nil
}

// handshaken reports whether the peer has answered a handshake.
func (w *wireGuard) handshaken() (bool, error) {
	state, err := w.dev.IpcGet()
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && v != "0" {
			return true, nil
		}
	}
	return false, nil
}

// awaitHandshake waits for the first handshake for as long as it is given.
func (w *wireGuard) awaitHandshake(ctx context.Context, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	t := time.NewTicker(handshakePoll)
	defer t.Stop()
	for {
		done, err := w.handshaken()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		select {
		case <-t.C:
		case <-ctx.Done():
			return fmt.Errorf("exit %s: no handshake with %s: %w", WarpWGName, w.endpoint, ctx.Err())
		}
	}
}

// DialStream connects to dst over TCP from inside the tunnel. A name is
// looked up inside the tunnel too.
func (w *wireGuard) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return w.net.DialContext(ctx, "tcp", dst.String())
}

// DialPacket opens a UDP socket inside the tunnel, connected to dst.
func (w *wireGuard) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	conn, err := w.net.DialContext(ctx, "udp", dst.String())
	if err != nil {
		return nil, err
	}
	return transport.ConnectedPacketConn(conn), nil
}
