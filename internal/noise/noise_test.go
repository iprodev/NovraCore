// SPDX-License-Identifier: AGPL-3.0-or-later

package noise

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

func handshake(t *testing.T, clientKey, serverPriv []byte, clientPrologue, serverPrologue string) (*Conn, *Conn, error, error) {
	t.Helper()
	a, b := net.Pipe()
	type result struct {
		c   *Conn
		err error
	}
	srv := make(chan result, 1)
	go func() {
		c, err := Server(b, serverPriv, serverPrologue)
		if err != nil {
			b.Close()
		}
		srv <- result{c, err}
	}()
	cli, cerr := Client(a, clientKey, clientPrologue)
	if cerr != nil {
		a.Close()
	}
	s := <-srv
	return cli, s.c, cerr, s.err
}

func TestHandshakeAndTraffic(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cli, srv, cerr, serr := handshake(t, pub, priv, PrologueNovra, PrologueNovra)
	if cerr != nil || serr != nil {
		t.Fatalf("handshake: client %v, server %v", cerr, serr)
	}
	defer cli.Close()

	big := bytes.Repeat([]byte("0123456789"), 2000) // several Noise messages
	go func() {
		cli.Write(big)
		cli.Write([]byte("end"))
	}()
	got := make([]byte, len(big)+3)
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:len(big)], big) || string(got[len(big):]) != "end" {
		t.Fatal("server received different bytes")
	}

	go srv.Write([]byte("reply"))
	reply := make([]byte, 5)
	if _, err := io.ReadFull(cli, reply); err != nil || string(reply) != "reply" {
		t.Fatalf("client got %q, %v", reply, err)
	}
}

func TestHandshakeFailsWithWrongKeyOrPrologue(t *testing.T) {
	priv, _, _ := GenerateKey()
	_, otherPub, _ := GenerateKey()
	if _, _, cerr, serr := handshake(t, otherPub, priv, PrologueNovra, PrologueNovra); cerr == nil && serr == nil {
		t.Error("handshake with the wrong server key succeeded")
	}
	pub, _ := PublicKey(priv)
	if _, _, cerr, serr := handshake(t, pub, priv, PrologueDnstt, PrologueNovra); cerr == nil && serr == nil {
		t.Error("handshake with mismatched prologues succeeded")
	}
}

func TestKeys(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKey("  " + FormatKey(priv) + "\n")
	if err != nil || !bytes.Equal(parsed, priv) {
		t.Fatalf("ParseKey round trip: %v", err)
	}
	if again, _ := PublicKey(priv); !bytes.Equal(again, pub) {
		t.Error("PublicKey does not match GenerateKey")
	}
	for _, bad := range []string{"", "zz", FormatKey(priv[:31])} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrBadKey) {
			t.Errorf("ParseKey(%q) error = %v", bad, err)
		}
	}
}
