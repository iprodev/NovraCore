// SPDX-License-Identifier: AGPL-3.0-or-later

// Package testpeer provides far ends for tests of exits: real
// implementations of the protocols, set up to stand in for the services
// the exits are meant for.
package testpeer

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/iprodev/novracore/internal/netstack"
)

// WireGuardKeys returns a new WireGuard key pair.
func WireGuardKeys(t testing.TB) (private, public []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

// reservedBind is the bind of a peer that, like a WARP endpoint, expects
// three bytes of its choosing in the reserved field of what it receives,
// and puts bytes of its own in what it sends.
type reservedBind struct {
	conn.Bind
	want  [3]byte
	wrong atomic.Int64 // messages that came with other bytes
	// silent drops what comes after the handshake, as a censor that lets
	// handshakes through may.
	silent atomic.Bool
	// noise counts the datagrams that are no WireGuard message, and
	// beforeInitiation the initiations that some came before.
	noise, beforeInitiation atomic.Int64
	// quiet, when set, drops initiations that no noise came before, as a
	// censor that knows WireGuard's first message may.
	quiet atomic.Bool
	// require, when set, drops initiations whose noise did not begin
	// with a datagram it accepts.
	require atomic.Pointer[func([]byte) bool]
	// flows are what came since the last initiation, by where it came
	// from, as a censor sees each flow on its own.
	mu    sync.Mutex
	flows map[string]*flow

	tagged tagged
}

// flow is the noise that came on one flow since its last initiation.
type flow struct {
	count int
	first []byte
}

// wgData is the type of WireGuard's messages that carry the tunnel's
// packets.
const wgData = 4

func (b *reservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	for i, fn := range fns {
		fns[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				from := ""
				if eps[j] != nil {
					from = eps[j].DstToString()
				}
				kind, newer := byte(0), false
				if sizes[j] >= 4 && packets[j][0] >= 1 && packets[j][0] <= 4 {
					kind = packets[j][0]
				} else if kind = taggedKind(packets[j][:sizes[j]]); kind != 0 {
					newer = true
				}
				if kind == 0 {
					// Not WireGuard: noise, which WireGuard drops.
					b.noise.Add(1)
					b.mu.Lock()
					if b.flows == nil {
						b.flows = map[string]*flow{}
					}
					f := b.flows[from]
					if f == nil {
						f = &flow{first: bytes.Clone(packets[j][:sizes[j]])}
						b.flows[from] = f
					}
					f.count++
					b.mu.Unlock()
					sizes[j] = 0
					continue
				}
				if kind == 1 {
					b.mu.Lock()
					f := b.flows[from]
					delete(b.flows, from)
					b.mu.Unlock()
					if f != nil {
						b.beforeInitiation.Add(1)
					} else if b.quiet.Load() {
						sizes[j] = 0 // an initiation in the clear: dropped
						continue
					}
					if require := b.require.Load(); require != nil && (f == nil || !(*require)(f.first)) {
						sizes[j] = 0 // not what the censor lets by
						continue
					}
				}
				if newer {
					sizes[j] = b.tagged.take(packets[j][:sizes[j]], eps[j], func(out []byte) { b.Bind.Send([][]byte{out}, eps[j]) })
				} else {
					if [3]byte(packets[j][1:4]) != b.want {
						b.wrong.Add(1)
					}
					packets[j][1], packets[j][2], packets[j][3] = 0, 0, 0
				}
				if kind == wgData && b.silent.Load() {
					sizes[j] = 0 // too short to be anything: dropped
				}
			}
			return n, err
		}
	}
	return fns, actual, err
}

func (b *reservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	out := make([][]byte, len(bufs))
	for i, buf := range bufs {
		out[i] = buf
		if len(buf) < 8 {
			continue
		}
		if t, ok := b.tagged.give(buf); ok {
			out[i] = t
		} else {
			buf[1], buf[2], buf[3] = 0xaa, 0xbb, 0xcc
		}
	}
	return b.Bind.Send(out, ep)
}

// WireGuard is the far end of a tunnel: a WireGuard device at 10.9.0.1
// with the services of inside.go behind it. Its one client has the address
// 10.9.0.2.
type WireGuard struct {
	// Endpoint is the UDP address the peer listens on.
	Endpoint string
	Public   []byte
	bind     *reservedBind

	mu     sync.Mutex
	dev    *device.Device
	client []byte // the key of the client it accepts, if any
}

// Admit makes key the key of the one client the peer accepts, as
// registering it with the API does; without a key it accepts none.
func (p *WireGuard) Admit(t testing.TB, key []byte) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	conf := ""
	if p.client != nil {
		conf += fmt.Sprintf("public_key=%x\nremove=true\n", p.client)
	}
	if key != nil {
		conf += fmt.Sprintf("public_key=%x\nallowed_ip=10.9.0.2/32\n", key)
	}
	if err := p.dev.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
	p.client = key
	if key != nil {
		p.bind.tagged.mark.Init(device.NoisePublicKey(key))
	}
}

// Silence makes the peer go on answering handshakes and drop everything
// that comes through the tunnel, or ends that.
func (p *WireGuard) Silence(on bool) { p.bind.silent.Store(on) }

// Noise counts the datagrams that came that are no WireGuard message, and
// the handshake initiations that some came before.
func (p *WireGuard) Noise() (datagrams, initiations int64) {
	return p.bind.noise.Load(), p.bind.beforeInitiation.Load()
}

// RequireFirst makes the peer drop handshake initiations unless the noise
// before them began with a datagram that accept accepts, as a censor that
// lets a flow by for what its first datagram looks like would; nil ends
// that.
func (p *WireGuard) RequireFirst(accept func(first []byte) bool) {
	if accept == nil {
		p.bind.require.Store(nil)
		return
	}
	p.bind.require.Store(&accept)
}

// DropBare makes the peer drop handshake initiations that no noise came
// before, as a censor that recognises WireGuard's first message would, or
// ends that.
func (p *WireGuard) DropBare(on bool) { p.bind.quiet.Store(on) }

// WrongReserved counts the messages that reached the peer without the
// reserved bytes it expects.
func (p *WireGuard) WrongReserved() int64 { return p.bind.wrong.Load() }

// StartWireGuard starts a peer that accepts the client with clientPublic,
// or none until one is admitted if that is nil, and expects reserved in
// the reserved field of every message.
func StartWireGuard(t testing.TB, clientPublic []byte, reserved [3]byte) *WireGuard {
	t.Helper()
	private, public := WireGuardKeys(t)
	// A free UDP port for the peer to listen on.
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()

	stack, err := netstack.New(insideAddresses, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	bind := &reservedBind{Bind: conn.NewDefaultBind(), want: reserved}
	bind.tagged.start(device.NoisePublicKey(public))
	dev := device.NewDevice(stack.TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=%d\n", private, port)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}

	serveInside(t, stack)
	p := &WireGuard{Endpoint: fmt.Sprintf("127.0.0.1:%d", port), Public: public, bind: bind, dev: dev}
	p.Admit(t, clientPublic)
	return p
}
