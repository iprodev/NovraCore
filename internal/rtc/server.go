// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/datachannel"
	"github.com/pion/dtls/v3"
	"github.com/pion/logging"
	"github.com/pion/sctp"

	"github.com/iprodev/novracore/internal/udpsrc"
)

const (
	// checkedFor is how long after its last check an address may start
	// DTLS.
	checkedFor = time.Minute
	// quietFor ends a peer heard nothing from this long: a browser
	// checks consent every few seconds (RFC 7675) and gives up after 30.
	quietFor = 30 * time.Second
	// handshakeFor is how long DTLS and SCTP may take to be set up.
	handshakeFor = 20 * time.Second
	// maxPeers is the most peers at once unless Server.Peers says.
	maxPeers = 4096
	// receiveBuffer is how much SCTP takes in before the sender waits.
	receiveBuffer = 4 << 20
)

// quiet is where pion's logs go: nowhere.
var quiet logging.LoggerFactory = func() logging.LoggerFactory {
	f := logging.NewDefaultLoggerFactory()
	f.DefaultLogLevel = logging.LogLevelDisabled
	return f
}()

// Server serves data channels on a UDP socket as an ICE-lite media server
// does. A peer whose ICE check names this server and is signed with its
// password may go on to DTLS; each data channel it then opens is handed
// on as a stream. Anything else gets no answer.
type Server struct {
	Credentials Credentials
	Certificate tls.Certificate
	// Handle is given each data channel, as a stream; the stream ends
	// with the peer.
	Handle func(ctx context.Context, c net.Conn)
	Logger *slog.Logger
	// Peers is the most peers at once; 4096 unless set.
	Peers int
}

type peer struct {
	addr net.Addr
	// back is how addr is answered: from the address of this machine it sent to last
	// (udpsrc.Addr).
	back  atomic.Pointer[net.Addr]
	q     *queueConn
	heard atomic.Int64 // when last heard from, in Unix nanoseconds
}

// Serve answers on pc until it is closed or ctx is done.
func (s *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	logger := s.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	most := s.Peers
	if most <= 0 {
		most = maxPeers
	}
	var mu sync.Mutex
	peers := map[string]*peer{}
	checked := map[string]time.Time{}
	pruned := time.Now()
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		p, key, now := buf[:n], from.String(), time.Now()
		if IsSTUN(p) {
			resp, ok := s.Credentials.Answer(p, udpsrc.Peer(from))
			if !ok {
				continue
			}
			pc.WriteTo(resp, from)
			mu.Lock()
			checked[key] = now
			if pr := peers[key]; pr != nil {
				pr.heard.Store(now.UnixNano())
			}
			mu.Unlock()
			continue
		}
		mu.Lock()
		pr := peers[key]
		// A new peer starts with a DTLS handshake record, from an address
		// that passed a check.
		if pr == nil && isDTLS(p) && p[0] == 22 && len(peers) < most {
			if at, ok := checked[key]; ok && now.Sub(at) < checkedFor {
				one := &peer{addr: udpsrc.Peer(from)}
				one.back.Store(&from)
				one.q = newQueueConn(func(b []byte) (int, error) { return pc.WriteTo(b, *one.back.Load()) }, one.addr)
				pr, peers[key] = one, one
				go func() {
					s.run(ctx, pr, pc.LocalAddr(), logger)
					mu.Lock()
					if peers[key] == pr {
						delete(peers, key)
					}
					mu.Unlock()
				}()
			}
		}
		if now.Sub(pruned) > checkedFor {
			for k, at := range checked {
				if now.Sub(at) > checkedFor {
					delete(checked, k)
				}
			}
			pruned = now
		}
		mu.Unlock()
		if pr != nil {
			pr.heard.Store(now.UnixNano())
			pr.back.Store(&from)
			pr.q.put(p)
		}
	}
}

// run is one peer: DTLS, SCTP, then its data channels, until it is quiet
// too long or ctx is done.
func (s *Server) run(serving context.Context, pr *peer, local net.Addr, logger *slog.Logger) {
	ctx, cancel := context.WithCancel(serving)
	defer cancel()
	pr.heard.Store(time.Now().UnixNano())
	go func() {
		defer pr.q.Close()
		t := time.NewTicker(quietFor / 6)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if time.Since(time.Unix(0, pr.heard.Load())) > quietFor {
					return
				}
			}
		}
	}()
	conn, err := dtls.Server(pr.q, pr.addr, s.dtlsConfig())
	if err != nil {
		return
	}
	defer conn.Close()
	hctx, hcancel := context.WithTimeout(ctx, handshakeFor)
	defer hcancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		logger.Debug("no DTLS", "error", err)
		return
	}
	assoc, err := sctp.ClientContext(hctx, sctp.WithNetConn(conn), sctp.WithLoggerFactory(quiet),
		sctp.WithMaxReceiveBufferSize(receiveBuffer))
	if err != nil {
		logger.Debug("no SCTP", "error", err)
		return
	}
	hcancel()
	defer assoc.Close()
	for {
		dc, err := datachannel.Accept(assoc, &datachannel.Config{LoggerFactory: quiet})
		if err != nil {
			return
		}
		// Under what the server runs under, not the peer: a session that began
		// here may go on over another.
		go s.Handle(serving, NewStream(dc, local, pr.addr, nil))
	}
}

func (s *Server) dtlsConfig() *dtls.Config {
	// As a pion media server sets DTLS up.
	return &dtls.Config{
		Certificates: []tls.Certificate{s.Certificate},
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{
			dtls.SRTP_AEAD_AES_256_GCM, dtls.SRTP_AEAD_AES_128_GCM, dtls.SRTP_AES128_CM_HMAC_SHA1_80,
		},
		ClientAuth:           dtls.RequireAnyClientCert,
		InsecureSkipVerify:   true,
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		LoggerFactory:        quiet,
	}
}
