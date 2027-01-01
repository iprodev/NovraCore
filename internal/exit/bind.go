// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/iprodev/novracore/internal/warp"
)

// wgInitiation is the type of WireGuard's first handshake message, and wgResponse
// that of the answer to it.
const wgInitiation, wgResponse = 1, 2

const (
	// linkDialTimeout bounds opening the path to the peer; it may lead
	// through a slow tunnel.
	linkDialTimeout = 30 * time.Second
	// linkRetryDelay is the pause before the path is opened again after
	// it failed.
	linkRetryDelay = time.Second
)

// linkBind carries WireGuard's messages over a datagram socket obtained
// from the stage below, instead of a UDP socket of its own. There is one
// peer, and whatever arrives comes from it.
//
// It also keeps WARP's reserved bytes: bytes 1 to 3 of every message, zero
// in WireGuard itself, are set on the way out and cleared on the way in. Or,
// with tagged, it has the messages go in the newer form of WARP's own client.
type linkBind struct {
	dial     func(context.Context) (net.PacketConn, error)
	endpoint linkEndpoint
	reserved [3]byte
	tagged   *warp.Tagged
	// noise goes before every handshake initiation (warp.Noise).
	noise warp.Noise
	log   *slog.Logger
	// answered, if set, is called with each message that comes.
	answered func()

	mu     sync.Mutex
	link   net.PacketConn
	ctx    context.Context // of the current Open
	cancel context.CancelFunc
	// asked is the last handshake begun, as it went, until it is answered, begun
	// when it was, and repeated whether it went more than once. took is how long the
	// last that did not took to be answered, and shaken when the last was.
	asked    []byte
	begun    time.Time
	repeated bool
	took     time.Duration
	shaken   time.Time
}

func newLinkBind(dial func(context.Context) (net.PacketConn, error), peer string, reserved [3]byte, noise warp.Noise, log *slog.Logger) *linkBind {
	return &linkBind{dial: dial, endpoint: linkEndpoint(peer), reserved: reserved, noise: noise, log: log}
}

// Open opens the path to the peer. It fails if the path cannot be opened,
// so that a tunnel that cannot work is reported when it is set up.
func (b *linkBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx != nil && b.ctx.Err() == nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	ctx, cancel := context.WithCancel(context.Background())
	dctx, stop := context.WithTimeout(ctx, linkDialTimeout)
	link, err := b.dial(dctx)
	stop()
	if err != nil {
		cancel()
		return nil, 0, err
	}
	b.link, b.ctx, b.cancel = link, ctx, cancel
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		return b.receive(ctx, packets, sizes, eps)
	}
	return []conn.ReceiveFunc{receive}, 0, nil
}

func (b *linkBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cancel != nil {
		b.cancel()
	}
	if b.link != nil {
		b.link.Close()
		b.link = nil
	}
	return nil
}

// current returns the path to the peer, opening it again if it was lost,
// for as long as ctx lasts.
func (b *linkBind) current(ctx context.Context) (net.PacketConn, error) {
	for {
		b.mu.Lock()
		link := b.link
		b.mu.Unlock()
		if link != nil {
			return link, nil
		}
		select {
		case <-time.After(linkRetryDelay):
		case <-ctx.Done():
			return nil, net.ErrClosed
		}
		dctx, stop := context.WithTimeout(ctx, linkDialTimeout)
		link, err := b.dial(dctx)
		stop()
		if err != nil {
			b.log.Debug("opening the path to the peer failed", "peer", string(b.endpoint), "err", err)
			continue
		}
		b.mu.Lock()
		if ctx.Err() != nil {
			b.mu.Unlock()
			link.Close()
			return nil, net.ErrClosed
		}
		b.link = link
		b.mu.Unlock()
		return link, nil
	}
}

// drop forgets a path that failed.
func (b *linkBind) drop(link net.PacketConn) {
	b.mu.Lock()
	if b.link == link {
		b.link = nil
	}
	b.mu.Unlock()
	link.Close()
}

// receive returns the next message from the peer. It only fails when the
// bind is closed; a lost path is opened again.
func (b *linkBind) receive(ctx context.Context, packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	for {
		link, err := b.current(ctx)
		if err != nil {
			return 0, err
		}
		n, _, err := link.ReadFrom(packets[0])
		if err != nil {
			b.drop(link)
			if ctx.Err() != nil {
				return 0, net.ErrClosed
			}
			continue
		}
		if b.tagged != nil {
			msg, again := b.tagged.Receive(packets[0][:n])
			if again != nil {
				link.WriteTo(again, nil)
			}
			if msg == nil && again == nil {
				continue // nothing of the tunnel's
			}
			n = len(msg)
		} else if n >= 4 {
			packets[0][1], packets[0][2], packets[0][3] = 0, 0, 0
		}
		if b.answered != nil {
			b.answered()
		}
		if n == 0 {
			continue
		}
		if packets[0][0] == wgResponse {
			b.mu.Lock()
			if b.shaken, b.asked = time.Now(), nil; !b.repeated {
				b.took = b.shaken.Sub(b.begun)
			}
			b.mu.Unlock()
		}
		sizes[0], eps[0] = n, b.endpoint
		return 1, nil
	}
}

// Send sends messages to the peer. Without a path they are lost, like any
// datagram; WireGuard sends again. The noise goes before an initiation.
func (b *linkBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	b.mu.Lock()
	link, ctx := b.link, b.ctx
	b.mu.Unlock()
	if link == nil {
		return nil
	}
	for _, buf := range bufs {
		begins := len(buf) > 0 && buf[0] == wgInitiation
		if begins && !b.noise.None() && ctx != nil {
			if err := b.noise.Send(ctx, func(p []byte) error { _, err := link.WriteTo(p, nil); return err }); err != nil && ctx.Err() == nil {
				b.drop(link)
				return err
			}
		}
		if b.tagged != nil {
			if buf = b.tagged.Send(buf); buf == nil {
				continue
			}
		} else if len(buf) >= 4 {
			buf[1], buf[2], buf[3] = b.reserved[0], b.reserved[1], b.reserved[2]
		}
		if begins {
			b.mu.Lock()
			b.asked, b.begun, b.repeated = append(b.asked[:0], buf...), time.Now(), false
			b.mu.Unlock()
		}
		if _, err := link.WriteTo(buf, nil); err != nil {
			b.drop(link)
			return err
		}
	}
	return nil
}

// again has the handshake that was begun within the last within, and was not answered,
// go once more, over the path as it is now: in the tagged form as the first of a
// connection. It reports whether there was one.
func (b *linkBind) again(within time.Duration) bool {
	b.mu.Lock()
	link, msg, recent := b.link, bytes.Clone(b.asked), time.Since(b.begun) < within
	b.repeated = b.repeated || recent
	b.mu.Unlock()
	if b.tagged != nil {
		msg = b.tagged.Again() // and what is begun next goes so too
	}
	if msg == nil || !recent || link == nil {
		return false
	}
	link.WriteTo(msg, nil)
	return true
}

// asks is how long ago the last handshake was begun.
func (b *linkBind) asks() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return time.Since(b.begun)
}

// answers is how long the endpoint took to answer a handshake, and when it last
// answered one.
func (b *linkBind) answers() (took time.Duration, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.took, b.shaken
}

func (b *linkBind) ParseEndpoint(string) (conn.Endpoint, error) { return b.endpoint, nil }
func (b *linkBind) SetMark(uint32) error                        { return nil }
func (b *linkBind) BatchSize() int                              { return 1 }

// linkEndpoint is the one peer of a linkBind, by its host:port.
type linkEndpoint string

func (linkEndpoint) ClearSrc()             {}
func (linkEndpoint) SrcToString() string   { return "" }
func (e linkEndpoint) DstToString() string { return string(e) }
func (e linkEndpoint) DstToBytes() []byte  { return []byte(e) }
func (linkEndpoint) DstIP() netip.Addr     { return netip.Addr{} }
func (linkEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
