// SPDX-License-Identifier: AGPL-3.0-or-later

package noise

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"
)

// A channel is sealed with AES where both ends say that they have it, and with ChaCha20
// otherwise; a client and a server from before AES was known agree on all else as ever.
func TestHowAChannelIsSealed(t *testing.T) {
	serverPriv, serverPub, _ := GenerateKey()
	userPriv, _, _ := GenerateKey()
	device, hello := make([]byte, DeviceSize), bytes.Repeat([]byte{9}, MoreSize)
	for _, c := range []struct {
		name          string
		client, serve Features
		more          []byte
		want          Features
	}{
		{"both have it", Ways | AES, Ways | Times | AES, nil, Ways | AES},
		{"both, with more", Ways | Early | AES, Ways | Early | AES, hello, Ways | Early | AES},
		{"the client alone", Ways | AES, Ways | Times, nil, Ways},
		{"the client alone, with more", Ways | Early | AES, Ways | Early, hello, Ways | Early},
		{"the server alone", Ways | Times, Ways | Times | AES, nil, Ways | Times},
		{"neither", Ways, Ways, nil, Ways},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			type accepted struct {
				conn   *Conn
				agreed Features
				more   []byte
				err    error
			}
			done := make(chan accepted, 1)
			go func() {
				conn, _, agreed, more, err := AcceptMore(b, serverPriv, everyone, c.serve)
				done <- accepted{conn, agreed, more, err}
			}()
			begun, err := Begin(serverPub, userPriv, c.client, device, c.more)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.Write(begun.First); err != nil {
				t.Fatal(err)
			}
			cli, agreed, err := begun.Finish(a, time.Now())
			srv := <-done
			if err != nil || srv.err != nil {
				t.Fatal(err, srv.err)
			}
			if agreed != c.want || srv.agreed != c.want || !bytes.Equal(srv.more, c.more) {
				t.Errorf("agreed on %b and %b, want %b; it had %x", agreed, srv.agreed, c.want, srv.more)
			}
			for _, b := range []*box{cli.send, cli.recv, srv.conn.send, srv.conn.recv} {
				if b.aes != (c.want&AES != 0) {
					t.Errorf("sealed with AES: %v", b.aes)
				}
			}
			traffic(t, cli, srv.conn)
			traffic(t, srv.conn, cli)
		})
	}
}

// Both ciphers are those of Noise, with its nonces: what is sealed is what its own channel
// has, message by message.
func TestTheCiphersAreThoseOfNoise(t *testing.T) {
	for _, byAES := range []bool{false, true} {
		cipher := noise.CipherChaChaPoly
		if byAES {
			cipher = noise.CipherAESGCM
		}
		key := [32]byte{1, 2, 3}
		theirs := noise.UnsafeNewCipherState(noise.NewCipherSuite(noise.DH25519, cipher, noise.HashBLAKE2s), key, 0)
		ours := newBox(noise.UnsafeNewCipherState(cipherSuite, key, 0), byAES)
		for i := range 300 {
			said := bytes.Repeat([]byte{byte(i)}, i*7)
			want, err := theirs.Encrypt(nil, nil, said)
			if err != nil {
				t.Fatal(err)
			}
			nonce, err := ours.next()
			if err != nil {
				t.Fatal(err)
			}
			if got := ours.Seal(nil, nonce, said, nil); !bytes.Equal(got, want) {
				t.Fatalf("AES %v: message %d is another", byAES, i)
			}
		}
	}
}

// pieces is a stream that gives what it has in pieces of random sizes, each asked for.
type pieces struct {
	rng  *mrand.Rand
	b    []byte
	most int // the most asked for at once
	end  error
}

func (s *pieces) Read(p []byte) (int, error) {
	s.most = max(s.most, len(p))
	if len(s.b) == 0 {
		return 0, s.end
	}
	n := copy(p, s.b[:min(1+s.rng.IntN(9000), len(s.b))])
	s.b = s.b[n:]
	return n, nil
}

// Messages are read whole and in their order, however long they are and however the stream
// is cut; and nothing is borrowed while the next is waited for.
func TestMessagesAreReadWhole(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(1, 2))
	stream := &pieces{rng: rng, end: io.EOF}
	var sent [][]byte
	for range 3000 {
		n := rng.IntN(5000)
		switch rng.IntN(20) {
		case 0:
			n = rng.IntN(1 << 16)
		case 1, 2, 3, 4, 5, 6, 7, 8:
			n = rng.IntN(60)
		}
		m := make([]byte, n)
		for i := range m {
			m[i] = byte(rng.Uint32())
		}
		sent = append(sent, m)
		stream.b = append(binary.BigEndian.AppendUint16(stream.b, uint16(n)), m...)
	}
	in := &messages{r: stream}
	for i, m := range sent {
		if in.at == in.end {
			stream.most = 0
		}
		first := in.at == in.end
		got, err := in.next()
		if err != nil || !bytes.Equal(got, m) {
			t.Fatalf("message %d of %d bytes: %d bytes, %v", i, len(m), len(got), err)
		}
		if first && len(m)+2 <= waitSize && stream.most > waitSize {
			t.Fatalf("message %d was waited for with %d bytes", i, stream.most)
		}
	}
	for range 2 {
		if _, err := in.next(); err != io.EOF || in.borrowed != nil {
			t.Fatalf("at its end: %v, %v borrowed", err, in.borrowed != nil)
		}
	}

	// Cut in the middle of one.
	for _, there := range []int{1, 2, 700} {
		in := &messages{r: &pieces{rng: rng, b: append([]byte{4, 0}, make([]byte, 1024)...)[:there], end: io.EOF}}
		if _, err := in.next(); err != io.ErrUnexpectedEOF {
			t.Errorf("after %d bytes of a message: %v", there, err)
		}
	}
	// What is wrong with the stream is told, after what came before it.
	bad := errors.New("cut")
	in = &messages{r: &pieces{rng: rng, b: []byte{0, 1, 7}, end: bad}}
	if m, err := in.next(); err != nil || len(m) != 1 || m[0] != 7 {
		t.Errorf("read %x, %v", m, err)
	}
	if _, err := in.next(); err != bad {
		t.Errorf("then %v", err)
	}
}

// ends are the two of a channel over a pipe.
func ends(t testing.TB, offer Features) (cli, srv *Conn) {
	t.Helper()
	serverPriv, serverPub, _ := GenerateKey()
	userPriv, _, _ := GenerateKey()
	a, b := net.Pipe()
	done := make(chan *Conn, 1)
	go func() {
		c, _, _, err := AcceptOffering(b, serverPriv, everyone, offer)
		if err != nil {
			t.Error(err)
		}
		done <- c
	}()
	cli, _, err := ClientFrom(a, serverPub, userPriv, offer, make([]byte, DeviceSize))
	if err != nil {
		t.Fatal(err)
	}
	return cli, <-done
}

// Nothing is made anew for what goes through a channel.
func TestAChannelMakesNothingAnew(t *testing.T) {
	cli, srv := ends(t, Ways|AES)
	defer cli.Close()
	defer srv.Close()
	said, got := make([]byte, 16<<10), make([]byte, 16<<10)
	go func() {
		for {
			if _, err := cli.Write(said); err != nil {
				return
			}
		}
	}()
	each := testing.AllocsPerRun(200, func() {
		if _, err := io.ReadFull(srv, got); err != nil {
			t.Fatal(err)
		}
	})
	if each > 1 {
		t.Errorf("%.1f things made for each 16 KB", each)
	}
}

func BenchmarkChannel(b *testing.B) {
	for name, offer := range map[string]Features{"ChaCha20": Ways, "AES": Ways | AES} {
		b.Run(name, func(b *testing.B) {
			cli, srv := ends(b, offer)
			defer cli.Close()
			said, got := make([]byte, 64<<10), make([]byte, 64<<10)
			b.SetBytes(int64(len(said)))
			go func() {
				for {
					if _, err := cli.Write(said); err != nil {
						return
					}
				}
			}()
			for b.Loop() {
				if _, err := io.ReadFull(srv, got); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
