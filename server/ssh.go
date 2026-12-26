// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
)

// SSHHostKeyFile is the SSH inbounds' host key, beside the configuration,
// made the first time it is wanted.
const SSHHostKeyFile = "ssh_host_ed25519_key"

// beforeNo is how long a wrong password waits for its answer, as sshd has it wait.
var beforeNo = time.Second

// sshHostKey reads the SSH host key from dir, or makes it.
func sshHostKey(dir string) (ssh.Signer, error) {
	path := filepath.Join(dir, SSHHostKeyFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(priv, "")
		if err != nil {
			return nil, err
		}
		b = pem.EncodeToMemory(block)
		if err := writeNew(path, b); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		} else if err != nil {
			if b, err = os.ReadFile(path); err != nil {
				return nil, err
			}
		}
	} else if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

// sshInbound serves sessions inside SSH connections: whoever signs in
// with the inbound's name and password may open one channel, in which the
// session's own handshake checks who the user is.
type sshInbound struct {
	banner       string
	user, secret []byte
	key          ssh.Signer
	guessers     *guessers
	session      session.ServerConfig
	handle       func(context.Context, net.Conn)
	log          *slog.Logger
}

func newSSHInbound(in Inbound, key ssh.Signer, guessers *guessers, cfg session.ServerConfig, handle func(context.Context, net.Conn), log *slog.Logger) *sshInbound {
	banner := in.Banner
	if banner == "" {
		banner = session.SSHServerBanner
	}
	return &sshInbound{banner: banner, user: []byte(in.User), secret: []byte(in.Secret), key: key, guessers: guessers, session: cfg, handle: handle, log: log}
}

// config is what one connection is served by; wrong is called for every name, password or key
// that is not the way's.
func (x *sshInbound) config(wrong func()) *ssh.ServerConfig {
	conf := &ssh.ServerConfig{
		Config:        session.SSHAlgorithms(),
		ServerVersion: x.banner,
		MaxAuthTries:  3,
		// Keys are asked about and turned down, as an OpenSSH that also
		// takes passwords does.
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			wrong()
			return nil, errors.New("no")
		},
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			nameOK := subtle.ConstantTimeCompare([]byte(meta.User()), x.user) == 1
			passOK := subtle.ConstantTimeCompare(password, x.secret) == 1
			if nameOK && passOK {
				return nil, nil
			}
			wrong()
			time.Sleep(beforeNo)
			return nil, errors.New("permission denied")
		},
	}
	conf.AddHostKey(x.key)
	return conf
}

func (x *sshInbound) serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		if x.guessers.turnsAway(conn.RemoteAddr()) {
			conn.Close() // with nothing said
			continue
		}
		go x.conn(ctx, conn)
	}
}

func (x *sshInbound) conn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	raw.SetDeadline(time.Now().Add(30 * time.Second))
	guessed := false
	conn, chans, reqs, err := ssh.NewServerConn(raw, x.config(func() {
		guessed = true
		x.guessers.guessed(raw.RemoteAddr())
	}))
	if err != nil {
		// Wrong passwords are counted (guessers). One that broke off before any is what a filter
		// does to a client.
		if !guessed {
			x.log.Debug("not signed in", "from", raw.RemoteAddr().String(), "err", err)
		}
		return
	}
	defer conn.Close()
	raw.SetDeadline(time.Time{})
	go ssh.DiscardRequests(reqs)
	served := false
	for nc := range chans {
		if nc.ChannelType() != session.SSHChannel || served {
			nc.Reject(ssh.Prohibited, "administratively prohibited: open failed")
			continue
		}
		served = true
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(chReqs)
		go func() {
			defer conn.Close()
			c := &session.SSHChannelConn{Channel: ch, Raw: raw}
			c.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
			secured, err := session.Handshake(c, x.session)
			if err != nil {
				var refused *noise.RefusedError
				if errors.As(err, &refused) {
					x.log.Debug("refused", "reason", refused.Reason)
				}
				return
			}
			c.SetDeadline(time.Time{})
			session.Run(ctx, secured, x.session, x.handle)
		}()
	}
}
