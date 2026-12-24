// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"context"
	"errors"
	"net"
	"time"
)

const (
	// farthest is the most routers counted, and countWithin the time given.
	farthest    = 32
	countWithin = 3 * time.Second
	// settleLeast is how long the connections through fewer routers are
	// waited for at the least, once one is made.
	settleLeast = 100 * time.Millisecond
)

// errTooFar: no connection was made, through however many routers.
var errTooFar = errors.New("decoy: how far the server is could not be told")

// Distance counts the routers to addr, by the fewest that a connection to it
// goes through: as many are begun at once as there may be routers, each going
// through one more than the one before, and none is used.
func Distance(ctx context.Context, d *net.Dialer, network, addr string) (int, error) {
	if !supported {
		return 0, errTooFar
	}
	return distance(ctx, func(ctx context.Context, ttl int) (net.Conn, error) {
		own := *d
		own.Control = ttlControl(ttl, d.Control)
		return own.DialContext(ctx, network, addr)
	})
}

// distance is Distance, by what dial makes through at most ttl routers.
func distance(ctx context.Context, dial func(ctx context.Context, ttl int) (net.Conn, error)) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, countWithin)
	defer cancel()
	made := make(chan int, farthest)
	began := time.Now()
	for ttl := 1; ttl <= farthest; ttl++ {
		go func() {
			c, err := dial(ctx, ttl)
			if err != nil {
				made <- 0
				return
			}
			if tcp, ok := c.(*net.TCPConn); ok {
				tcp.SetLinger(0)
			}
			c.Close()
			made <- ttl
		}()
	}
	fewest := 0
	var settled <-chan time.Time
	for range farthest {
		select {
		case ttl := <-made:
			if ttl == 0 {
				continue
			}
			if fewest == 0 {
				settled = time.After(max(settleLeast, time.Since(began)/2))
			}
			if fewest == 0 || ttl < fewest {
				fewest = ttl
			}
		case <-settled:
			return fewest, nil
		case <-ctx.Done():
			if fewest > 0 {
				return fewest, nil
			}
			return 0, errTooFar
		}
	}
	if fewest == 0 {
		return 0, errTooFar
	}
	return fewest, nil
}
