// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
)

// SSHName is the name of the session over SSH in profiles.
const SSHName = "ssh"

// SSHSpec registers the session over SSH: a real SSH connection, whose
// handshake is that of OpenSSH as near as the library allows, signed in to
// with a name and password, and the session in a channel of it, as a port
// forwarded through SSH would be.
var SSHSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     SSHName,
	Requires: transport.CapStream,
	Provides: transport.CapTunnel,
	New:      newSSH,
}

const (
	// SSHServerBanner is what a server says it is unless told: the
	// OpenSSH of Ubuntu 24.04, the most common on rented servers.
	SSHServerBanner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	// SSHClientBanner is what a client says it is unless told.
	SSHClientBanner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	// SSHChannel is the kind of channel the session goes in.
	SSHChannel = "direct-tcpip"
)

// SSHAlgorithms are OpenSSH 9.6's choices, in its order, less those the
// library does not have (sntrup761x25519, umac, hmac-sha1-etm).
func SSHAlgorithms() ssh.Config {
	return ssh.Config{
		KeyExchanges: []string{
			ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521,
			ssh.KeyExchangeDHGEXSHA256, ssh.KeyExchangeDH16SHA512, ssh.KeyExchangeDH14SHA256,
		},
		Ciphers: []string{
			ssh.CipherChaCha20Poly1305, ssh.CipherAES128CTR, ssh.CipherAES192CTR, ssh.CipherAES256CTR,
			ssh.CipherAES128GCM, ssh.CipherAES256GCM,
		},
		MACs: []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM, ssh.HMACSHA256, ssh.HMACSHA512},
	}
}

// SSHHostKeyPin is what links pin a server's host key by: the SHA-256 of
// its key, in hex.
func SSHHostKeyPin(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return hex.EncodeToString(sum[:])
}

type sshOptions struct {
	Server   string `json:"server"`
	User     string `json:"user"`
	Password string `json:"password"`
	// HostKey is the pin of the server's host key (SSHHostKeyPin).
	HostKey string `json:"host_key"`
	// Banner is what the client says it is.
	Banner    string `json:"banner"`
	ServerKey string `json:"server_key"`
	UserKey   string `json:"user_key"`
}

// SSH is the client side of the session over SSH.
type SSH struct {
	tunnel
	below  transport.StreamDialer
	server transport.Address
	config *ssh.ClientConfig
	keys   keys
	logger *slog.Logger
}

func newSSH(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	dialer, ok := below.(transport.StreamDialer)
	if !ok || !below.Capabilities().Has(transport.CapStream) {
		return nil, fmt.Errorf("session: stage below (%T) carries no streams", below)
	}
	var opts sshOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: session ssh: %s", transport.ErrBadOptions, fmt.Sprintf(format, a...))
	}
	server, err := transport.ParseAddress(opts.Server)
	if err != nil {
		return nil, bad("server: %v", err)
	}
	if opts.User == "" || opts.Password == "" {
		return nil, bad("user and password: what the server is signed in to with")
	}
	pin, err := hex.DecodeString(opts.HostKey)
	if err != nil || len(pin) != sha256.Size {
		return nil, bad("host_key: the SHA-256 of the server's host key, in hex")
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	banner := opts.Banner
	if banner == "" {
		banner = SSHClientBanner
	}
	s := &SSH{below: dialer, server: server, keys: ks}
	s.config = &ssh.ClientConfig{
		Config:        SSHAlgorithms(),
		User:          opts.User,
		Auth:          []ssh.AuthMethod{ssh.Password(opts.Password)},
		ClientVersion: banner,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got, _ := hex.DecodeString(SSHHostKeyPin(key))
			if subtle.ConstantTimeCompare(got, pin) != 1 {
				return errors.New("session ssh: the server's host key is not the one the link names")
			}
			return nil
		},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		Timeout:           handshakeTimeout,
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s.logger = logger.With("component", SSHName)
	s.tunnel.setup(SSHName, s.dial, env, s.keys, s.logger)
	return s, nil
}

func (s *SSH) Name() string                       { return SSHName }
func (s *SSH) Capabilities() transport.Capability { return transport.CapTunnel }

// forward is what a direct-tcpip channel asks for (RFC 4254, 7.2): where
// to, and from where.
type forward struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

func (s *SSH) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	raw, err := s.below.DialStream(ctx, s.server)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Now()) })
	conn, chans, reqs, err := ssh.NewClientConn(raw, s.server.String(), s.config)
	if err != nil {
		stop()
		raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session ssh: %w", err)
	}
	phase.Mark(ctx, phase.Handshake)
	go ssh.DiscardRequests(reqs)
	go func() {
		for ch := range chans {
			ch.Reject(ssh.Prohibited, "no")
		}
	}()
	ch, chReqs, err := conn.OpenChannel(SSHChannel, ssh.Marshal(forward{Host: "127.0.0.1", Port: 80, OriginHost: "127.0.0.1", OriginPort: 50000}))
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session ssh: the channel was not opened: %w", err)
	}
	go ssh.DiscardRequests(chReqs)
	c := &SSHChannelConn{Channel: ch, Raw: raw}
	secure, agreed, err := s.keys.secure(c)
	stop()
	raw.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return nil, handshakeError(ctx, err)
	}
	return (&leg{conn: secure, raw: c, close: func() {
		ch.Close()
		conn.Close()
	}}).agreedOn(agreed), nil
}

// SSHChannelConn is an SSH channel as a connection: its deadlines are
// those of the connection under the SSH connection, which carries this
// channel alone.
type SSHChannelConn struct {
	ssh.Channel
	Raw net.Conn
}

func (c *SSHChannelConn) LocalAddr() net.Addr                { return c.Raw.LocalAddr() }
func (c *SSHChannelConn) RemoteAddr() net.Addr               { return c.Raw.RemoteAddr() }
func (c *SSHChannelConn) SetDeadline(t time.Time) error      { return c.Raw.SetDeadline(t) }
func (c *SSHChannelConn) SetReadDeadline(t time.Time) error  { return c.Raw.SetReadDeadline(t) }
func (c *SSHChannelConn) SetWriteDeadline(t time.Time) error { return c.Raw.SetWriteDeadline(t) }
