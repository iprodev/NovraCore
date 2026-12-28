// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
	"github.com/iprodev/novracore/internal/quicgo/http3"
	"github.com/iprodev/novracore/internal/quicgo/quicvarint"

	"github.com/iprodev/novracore/internal/netstack"
)

// MASQUE is a stand-in for a WARP MASQUE endpoint, built from what
// docs/protocols/warp.md says such an endpoint does: it knows its one
// device by the key of the certificate the device presents, answers the
// cf-connect-ip request, and exchanges IP packets with it: over HTTP/3 as
// HTTP datagrams under context ID 0, over HTTP/2 as DATAGRAM capsules in
// the bodies of a CONNECT request and its answer. It is made with an HTTP/3
// server and an HTTP/2 server that have nothing in common with the client
// they are used to test. Behind it are the same services as behind
// WireGuard, and its one client has the address 10.9.0.2.
type MASQUE struct {
	// Endpoint is the UDP address the stand-in listens on for HTTP/3,
	// and EndpointH2 the TCP address it listens on for HTTP/2. KeyPEM is
	// its public key the way the registration API gives an endpoint's,
	// and Pin the SHA-256 of that key's SubjectPublicKeyInfo, in hex.
	Endpoint   string
	EndpointH2 string
	KeyPEM     string
	Pin        string

	device atomic.Pointer[ecdsa.PublicKey]
	inside *netstack.Stack
	// sink takes the packets for the device: the tunnel that is open.
	sink     atomic.Pointer[func([]byte)]
	silent   atomic.Bool
	prefixed atomic.Bool
	cut      atomic.Int32 // attempts still to cut short
	bad      atomic.Int32 // requests over HTTP/2 still to call bad
	// one ends the tunnel over HTTP/2 that is open when another opens,
	// and ending is what ends it.
	one    atomic.Bool
	ending atomic.Pointer[func()]

	mu      sync.Mutex
	conns   []*quic.Conn
	streams map[net.Conn]bool // the connections of the HTTP/2 server
	wrong   []string
	names   []string // server names the handshakes asked for
	tunnels int
	open    int // tunnels over HTTP/2 open now
}

// Prefixed makes the stand-in put the context ID in front of the packets
// it sends over HTTP/2, as an HTTP datagram has it, or ends that. Either
// form has been written of WARP's endpoints.
func (m *MASQUE) Prefixed(on bool) { m.prefixed.Store(on) }

// Wrong lists what requests got wrong, in the stand-in's eyes.
func (m *MASQUE) Wrong() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.wrong...)
}

// ServerNames lists the server names the handshakes asked for.
func (m *MASQUE) ServerNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.names...)
}

// Tunnels counts the tunnels opened so far.
func (m *MASQUE) Tunnels() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunnels
}

// OpenH2 counts the tunnels over HTTP/2 open now.
func (m *MASQUE) OpenH2() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.open
}

// OneSession makes the stand-in end the tunnel over HTTP/2 that is open
// when another opens, as an endpoint that keeps one session for a key
// would, or ends that.
func (m *MASQUE) OneSession(on bool) { m.one.Store(on) }

// Silence makes the stand-in go on accepting tunnels and carry nothing
// through them, or ends that.
func (m *MASQUE) Silence(on bool) { m.silent.Store(on) }

// CutShort makes the stand-in close the next n connections that ask for a
// tunnel, with an error that is no verdict on the device.
func (m *MASQUE) CutShort(n int) { m.cut.Store(int32(n)) }

// BadRequests makes the stand-in answer the next n requests over HTTP/2 as a
// machine that is no endpoint does: 400.
func (m *MASQUE) BadRequests(n int) { m.bad.Store(int32(n)) }

// DropConnections closes every connection, as an endpoint that restarts
// does.
func (m *MASQUE) DropConnections() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.conns {
		c.CloseWithError(0, "dropped")
	}
	m.conns = nil
	for c := range m.streams {
		c.Close()
	}
}

// Admit makes key the key of the one device the stand-in accepts, as
// enrolling it with the API does.
func (m *MASQUE) Admit(key *ecdsa.PublicKey) { m.device.Store(key) }

// StartMASQUE starts a stand-in that accepts the device with this key, or
// none until one is admitted if it is nil.
func StartMASQUE(t testing.TB, device *ecdsa.PublicKey) *MASQUE {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "masque.cloudflareclient.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)

	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	inside, err := netstack.New(insideAddresses, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	serveInside(t, inside)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &MASQUE{
		Endpoint:   udp.LocalAddr().String(),
		EndpointH2: tcp.Addr().String(),
		KeyPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: leaf.RawSubjectPublicKeyInfo})),
		Pin:        hex.EncodeToString(pin[:]),
		inside:     inside,
		streams:    map[net.Conn]bool{},
	}
	m.device.Store(device)

	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			// Any certificate is taken; the handler looks at its key.
			ClientAuth: tls.RequireAnyClientCert,
		}),
		// Packets large enough for the largest the tunnel carries.
		QUICConfig:         &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
		EnableDatagrams:    true,
		AdditionalSettings: map[uint64]uint64{0x276: 1},
		Handler:            http.HandlerFunc(m.handle),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			m.mu.Lock()
			m.conns = append(m.conns, c)
			m.names = append(m.names, c.ConnectionState().TLS.ServerName)
			m.mu.Unlock()
			return ctx
		},
	}
	go srv.Serve(udp)

	// The same endpoint over HTTP/2: the same key, the same device.
	srv2 := &http.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			ClientAuth:   tls.RequireAnyClientCert,
			NextProtos:   []string{"h2"},
			VerifyConnection: func(state tls.ConnectionState) error {
				m.mu.Lock()
				m.names = append(m.names, state.ServerName)
				m.mu.Unlock()
				return nil
			},
		},
		Handler: http.HandlerFunc(m.handleH2),
		ConnState: func(c net.Conn, state http.ConnState) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if state == http.StateClosed || state == http.StateHijacked {
				delete(m.streams, c)
			} else {
				m.streams[c] = true
			}
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go srv2.ServeTLS(tcp, "", "")

	// Packets from the services go to whichever tunnel is open.
	go func() {
		packet := make([]byte, 1500)
		for {
			n, err := inside.ReadPacket(packet)
			if err != nil {
				return
			}
			if sink := m.sink.Load(); sink != nil && !m.silent.Load() {
				(*sink)(packet[:n])
			}
		}
	}()
	t.Cleanup(func() {
		srv.Close()
		srv2.Close()
		udp.Close()
		inside.Close()
	})
	return m
}

// admits reports whether a request comes from the device the stand-in
// knows, and notes it and answers it if not.
func (m *MASQUE) admits(w http.ResponseWriter, r *http.Request) bool {
	what := ""
	device := m.device.Load()
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		what = "no client certificate"
	} else if key, ok := r.TLS.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); !ok || device == nil || !key.Equal(device) {
		what = "a device this endpoint does not know"
	}
	if what == "" {
		return true
	}
	m.mu.Lock()
	m.wrong = append(m.wrong, what)
	m.mu.Unlock()
	w.WriteHeader(http.StatusForbidden)
	return false
}

// handleH2 serves the tunnel over HTTP/2.
func (m *MASQUE) handleH2(w http.ResponseWriter, r *http.Request) {
	if m.cut.Add(-1) >= 0 {
		// The request is reset, with an error that is no verdict.
		panic(http.ErrAbortHandler)
	}
	if m.bad.Add(-1) >= 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !m.admits(w, r) {
		return
	}
	refuse := func(what string) {
		m.mu.Lock()
		m.wrong = append(m.wrong, what)
		m.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
	}
	switch {
	case r.ProtoMajor != 2 || r.Method != http.MethodConnect:
		refuse("request " + r.Method + " " + r.Proto)
		return
	case r.Host != "cloudflareaccess.com:443":
		refuse("authority " + r.Host)
		return
	case r.Header.Get("Cf-Connect-Proto") != "cf-connect-ip":
		refuse("cf-connect-proto " + r.Header.Get("Cf-Connect-Proto"))
		return
	case r.Header.Get("Pq-Enabled") != "false":
		refuse("pq-enabled " + r.Header.Get("Pq-Enabled"))
		return
	case r.Header.Get("User-Agent") != "":
		refuse("user-agent " + r.Header.Get("User-Agent"))
		return
	}
	w.WriteHeader(http.StatusOK)
	flusher := w.(http.Flusher)
	// The address the device has, in an ADDRESS_ASSIGN capsule, and a
	// capsule of a type nobody knows.
	w.Write([]byte{0x01, 0x07, 0x00, 4, 10, 9, 0, 2, 32, 0x3f, 0x02, 0xaa, 0xbb})
	flusher.Flush()
	m.mu.Lock()
	m.tunnels++
	m.open++
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.open--
		m.mu.Unlock()
	}()
	ended := make(chan struct{})
	var endOnce sync.Once
	end := func() { endOnce.Do(func() { close(ended) }) }
	if m.one.Load() {
		if before := m.ending.Swap(&end); before != nil {
			(*before)()
		}
	}

	var writing sync.Mutex
	done := r.Context().Done()
	sink := func(packet []byte) {
		capsule := []byte{0x00}
		size := len(packet)
		if m.prefixed.Load() {
			size++
		}
		capsule = quicvarint.Append(capsule, uint64(size))
		if m.prefixed.Load() {
			capsule = append(capsule, 0x00)
		}
		capsule = append(capsule, packet...)
		writing.Lock()
		defer writing.Unlock()
		select {
		case <-done:
			return
		default:
		}
		w.Write(capsule)
		flusher.Flush()
	}
	m.sink.Store(&sink)
	defer func() {
		// Nothing is written once the handler has returned.
		m.sink.CompareAndSwap(&sink, nil)
		writing.Lock()
		writing.Unlock()
	}()

	go func() {
		defer end()
		body := bufio.NewReader(r.Body)
		for {
			typ, err := quicvarint.Read(body)
			if err != nil {
				return
			}
			size, err := quicvarint.Read(body)
			if err != nil || size > 1<<16 {
				return
			}
			value := make([]byte, size)
			if _, err := io.ReadFull(body, value); err != nil {
				return
			}
			if typ != 0 {
				continue
			}
			if len(value) == 0 || (value[0]>>4 != 4 && value[0]>>4 != 6) {
				m.mu.Lock()
				m.wrong = append(m.wrong, "a capsule that is not an IP packet")
				m.mu.Unlock()
				continue
			}
			if !m.silent.Load() {
				m.inside.WritePacket(value)
			}
		}
	}()
	// Over when the device ends it, or another takes its place.
	<-ended
}

func (m *MASQUE) handle(w http.ResponseWriter, r *http.Request) {
	if m.cut.Add(-1) >= 0 {
		m.mu.Lock()
		last := m.conns[len(m.conns)-1]
		m.mu.Unlock()
		last.CloseWithError(0x101, "cut short") // H3_GENERAL_PROTOCOL_ERROR
		return
	}
	refuse := func(status int, what string) {
		m.mu.Lock()
		m.wrong = append(m.wrong, what)
		m.mu.Unlock()
		w.WriteHeader(status)
	}
	if !m.admits(w, r) {
		return
	}
	switch {
	case r.Method != http.MethodConnect || r.Proto != "cf-connect-ip":
		refuse(http.StatusBadRequest, "request "+r.Method+" "+r.Proto)
		return
	case r.Host != "cloudflareaccess.com" || r.URL.Path != "/":
		refuse(http.StatusBadRequest, "authority and path "+r.Host+r.URL.Path)
		return
	case r.Header.Get("Capsule-Protocol") != "?1":
		refuse(http.StatusBadRequest, "capsule-protocol "+r.Header.Get("Capsule-Protocol"))
		return
	case r.Header.Get("User-Agent") != "":
		refuse(http.StatusBadRequest, "user-agent "+r.Header.Get("User-Agent"))
		return
	}
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	str := w.(http3.HTTPStreamer).HTTPStream()
	m.mu.Lock()
	m.tunnels++
	m.mu.Unlock()
	// The address the device has, said the way CONNECT-IP says it: an
	// ADDRESS_ASSIGN capsule with 10.9.0.2/32.
	str.Write([]byte{0x01, 0x07, 0x00, 4, 10, 9, 0, 2, 32})
	sink := func(packet []byte) {
		// Context ID 0, then the packet.
		str.SendDatagram(append([]byte{0}, packet...))
	}
	m.sink.Store(&sink)
	for {
		b, err := str.ReceiveDatagram(r.Context())
		if err != nil {
			m.sink.CompareAndSwap(&sink, nil)
			return
		}
		if len(b) < 2 || b[0] != 0 {
			m.mu.Lock()
			m.wrong = append(m.wrong, "a datagram that is not an IP packet under context 0")
			m.mu.Unlock()
			continue
		}
		if !m.silent.Load() {
			m.inside.WritePacket(b[1:])
		}
	}
}
