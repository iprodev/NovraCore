# quic-go, the core's own copy

Version: v0.67.0

This is [quic-go](https://github.com/quic-go/quic-go) as it was released, with a
few changes of Novra's. All of the core uses this one copy. It is under the MIT
licence, which stands in `LICENSE` here; what was changed is Novra's.

It is here because quic-go does not let the way it sends be changed from
outside: the way over QUIC and XHTTP over HTTP/3 go by a congestion control of
Novra's (`internal/bbr`), and WARP by quic-go's own.

Its tests, tools and examples are left out, and its import path is the core's.
Nothing else is different from the version named above but what is in
`changes.patch`:

- `internal/congestion/controller.go` (new): `Controller`, a congestion control from
  outside, what it is told (each packet that leaves, is acknowledged or taken for
  lost, how many bytes are under way by quic-go's own count, and when there is
  nothing to send) and what it says (how much may be under way, and when the next
  packet may leave); and how the rest of quic-go has it as one of its own.
- `interface.go`, `config.go`: `Config.NewCongestionController`, which makes one for
  each path; without it nothing is different. WARP does not set it.
- `connection.go`: a connection that has it uses it from its first packet on, and tells
  it when a packet might have left and there was nothing to put into one.
- `moved.go` (new): a server whose connections have it goes on to another port of its
  client's address with the first packet from there that is newer than all before,
  without validating it, and all that is known of the path stays, with what is under
  way. Where the address changes too the new path is validated, and another control
  made for it, as quic-go makes its own anew.
- `packet_size.go` (new), `interface.go`, `config.go`, `server.go`, `connection.go`:
  `Config.MinInitialPacketSize`, for first packets of less than 1200 bytes, which a
  server takes from that size on, and a client may send; and `Conn.SetPacketSize`, for
  how large the packets are of a connection that is made.
- `send_queue.go`: 64 packets may wait for the system to take them, not 8.
- `internal/udp/conn.go`: a `net.PacketConn` that is no socket is given many packets at
  once too, if it says that it takes them so (`udpway.Segments`).
- `internal/ackhandler/packet.go`, `sent_packet_handler.go`: what a `Controller`
  keeps with a packet, and the calls to it. ECN is off with one: it is not told of it.
- `config_test.go`, and our own `moved_test.go`, `packet_size_test.go` and
  `internal/ackhandler/controller_test.go`.

`scripts/quic-go.sh` keeps it: `take v0.68.0` puts a newer version in its place,
makes the changes in it and runs quic-go's own tests and the core's; `changes`
writes `changes.patch` anew after work on the copy; `same` says whether the two
agree. As go.mod does not name quic-go any more, no tool tells of a newer
version or of a security advisory: **`scripts/quic-go.sh news` is to be run
before every release of the core.**
