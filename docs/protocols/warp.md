# Cloudflare WARP as an exit

This is what Novra knows and does about WARP, and how sure each part is.
Cloudflare publishes none of it; it comes from what WARP's own clients are
seen to do and from clients others have written.

Novra is built where Cloudflare cannot be reached for this, so everything
here is tested against stand-ins: a stand-in API, a real WireGuard peer that
behaves like a WARP endpoint as described here, and a real HTTP/3 server set
up the same way. What has been run against Cloudflare was run by a user, in
December 2026 from one network in Sweden: registration, the WireGuard tunnel
(handshake, and pages fetched through it with Cloudflare reporting
`warp=on`), and the MASQUE tunnel over HTTP/3, each with a device of its
own. Not run there yet: moving one device between its two keys, the MASQUE
tunnel over HTTP/2, and the scan for MASQUE endpoints. Each of those says
so again where it is described.

## Registration

| | |
|---|---|
| API | `https://api.cloudflareclient.com` |
| Version in the path | `v0a4471` |
| Headers | `User-Agent: WARP for Android`, `CF-Client-Version: a-6.35-4471`, `Content-Type: application/json; charset=UTF-8` |
| TLS | 1.2 only. The API is known to turn away handshakes unlike its own client's, and TLS 1.2 is what has kept working for third-party clients. Unverified from here. |

Cloudflare's newer clients call the same API as `api.devices.cloudflare.com`;
`novra warp register -api URL` can name it.

**Create a device:** `POST /v0a4471/reg`

```json
{
  "key": "<WireGuard public key, base64>",
  "install_id": "", "fcm_token": "",
  "tos": "2026-12-05T18:00:00.000Z",
  "model": "PC", "serial_number": "<16 hex digits>", "os_version": "",
  "key_type": "curve25519", "tunnel_type": "wireguard",
  "locale": "en_US"
}
```

`tos` is the time the terms of service were accepted: registering accepts
them.

The answer, as far as Novra reads it:

```json
{
  "id": "<device ID>", "token": "<bearer token>",
  "config": {
    "client_id": "<3 bytes, base64>",
    "peers": [{ "public_key": "<base64>",
                "endpoint": { "v4": "162.159.192.5:0", "v6": "[…]:0", "host": "engage.cloudflareclient.com:2408" } }],
    "interface": { "addresses": { "v4": "172.16.0.2", "v6": "2606:4700:110:…" } }
  }
}
```

The endpoint addresses come with port 0; the port is 2408 (others that WARP
listens on include 500, 1701 and 4500).

**Turn WARP on:** `PATCH /v0a4471/reg/<device ID>` with
`Authorization: Bearer <token>` and `{"warp_enabled": true}`.

Registration is rate limited per address. A device is registered once and
kept: `novra warp register` prints a link that holds it.

## One device, two keys

WARP speaks two tunnels, WireGuard and MASQUE (the latter over HTTP/3 or
HTTP/2), and a device has a key for each. **Cloudflare knows a device by
one key at a time**: the one it was last given, for the tunnel it was given
for. The other tunnel's endpoints turn the device away until its key is
enrolled again.

| | |
|---|---|
| To MASQUE | `PATCH /v0a4471/reg/<device ID>` with `{"key": "<P-256 public key, SubjectPublicKeyInfo DER, base64>", "key_type": "secp256r1", "tunnel_type": "masque"}` |
| To WireGuard | the same with `{"key": "<WireGuard public key, base64>", "key_type": "curve25519", "tunnel_type": "wireguard"}` |
| Which is it on | `GET /v0a4471/reg/<device ID>`: the peer's `public_key` is a key in PEM for a device on MASQUE and a WireGuard key otherwise |

All three take `Authorization: Bearer <token>`.

`novra warp register` registers one device and prints one link for it, with
a chain for each way to WARP, in the order they are tried: WireGuard, MASQUE
over HTTP/3, MASQUE over HTTP/2; with `-masque`, WireGuard comes last. It
enrols the MASQUE key once, to learn where the MASQUE endpoint is and which
key it presents, and then brings the device back to the tunnel the link
tries first. The exits in the link carry the device's ID and token (the
`device` option), and with them each looks after itself:

- **`warp-wg`** waits 3 s for the first handshake. If none has come it asks
  the API which tunnel the device is on, while it goes on waiting. A device
  on MASQUE is brought back to WireGuard, and the handshake then has its
  whole 15 s again. WireGuard itself does not say why no handshake comes, so
  this is the only way to tell a device on the other tunnel from an endpoint
  out of reach.
- **`warp-masque`** has the API enrol its key whenever the endpoint answers
  with anything but a tunnel (the alert that ends the handshake for a key
  it does not know, a status, a key that is not pinned, a connection closed
  three times running), and tries again. The API's answer names the key the
  endpoints present, so this also brings a link with an old pin up to date
  for as long as the exit lives. An endpoint that does not answer at all
  costs no request.
- **`warp-masque-h2`** does the same as `warp-masque`, with the same key:
  the two MASQUE exits are one tunnel over two transports, and a device
  that is on MASQUE is there for both. A stream that just ends under it is
  not taken for the endpoint's word, since anything on the way can end a
  stream.
- **`novra warp scan`** for WireGuard brings the device to WireGuard before
  it probes, for the same reason: endpoints answer the handshake of a key
  they know.

The API is reached the way the endpoint is: straight, or through the tunnel
a link puts WARP on. The `device` option can name another address for it
(`api`), which must be an `https` one: it is the one place a link has HTTP
requests made, and they carry the device's token.

What follows from one key at a time:

- Only one of the two tunnels works at any moment, and going from one to
  the other takes a request to the API, which must be reachable then.
- A link has no memory between starts. Where the tunnel it tries first is
  blocked and another is not, every start waits for the first to fail and
  moves the device twice: once when the first exit asks for it and gets
  nowhere, once when the other takes it back. `novra warp prefer
  <wireguard|masque|masque-h2> <link>` prints the link with the tunnel that
  works in front, which avoids that; it changes nothing but the order.
- A link made before this (v0.8 and earlier) has one exit and no `device`
  option. It works as it did, and cannot move its device.

Not known, and coped with: the API can refuse a key as invalid (error code
1001), and it is not known when; another client answers that by making a
new key. If the API refuses a link's MASQUE key, `warp-masque` enrols a new
one and uses it until it is closed. Enrolling a WireGuard key again is what
another client does on every switch back.

## The WireGuard tunnel

Ordinary WireGuard to the peer above, with these particulars:

- **Reserved bytes.** Bytes 1 to 3 of every WireGuard message, zero in
  WireGuard itself, carry the three bytes of `client_id`. The endpoint may
  send bytes of its own there; they are cleared before WireGuard sees a
  message. Consumer WARP is reported to work without them, but they are
  always sent.
- **Addresses inside the tunnel** are the two from the answer. MTU 1280.
- **Allowed IPs** are everything. Names are looked up inside the tunnel, at
  1.1.1.1.
- A keepalive every 25 seconds.
- **Noise before the handshake** (over the network itself, not through a
  tunnel). Before each handshake initiation, five datagrams of 16 to 64
  random bytes, 5 to 20 ms apart; with `"first": "dns"` the first datagram is
  a DNS question for a common name instead. With `"first": "stun"` the flow
  begins as a browser's call does, with two STUN binding requests of 96 bytes,
  and nothing else is sent, whatever `count` says: once ahead of the first
  message on each path to the endpoint, not before each handshake, and again
  ahead of the next message after 15 s in which none went (from core v0.83.0
  on; before, one request of 20 bytes and then the random ones). None begins
  with a byte from 1 to 4, WireGuard's
  message types, so the endpoint drops them. It is meant for censors that
  judge a UDP flow by its first datagrams, and is what AmneziaWG's junk
  packets and imitated first packet do for WARP. A third-party scanner's
  notes say junk alone rarely unblocks anything and the imitated first
  packet does most of the work. Not tried from inside Iran;
  `"noise": {"count": 0}` turns it off.

In a profile:

```json
{ "exit": { "type": "warp-wg",
            "private_key": "<base64>", "peer_public_key": "<base64>",
            "endpoint": "162.159.192.5:2408",
            "addresses": ["172.16.0.2", "2606:4700:110:…"],
            "reserved": [1, 2, 3],
            "noise": { "first": "dns", "count": 5, "size": [16, 64], "delay_ms": [5, 20] } },
  "carrier": { "type": "direct" } }
```

`noise` may be left out (then the default above, without `first`) or
given in part.

## WARP where only DNS gets out

WireGuard's messages are datagrams, and the relay exit carries datagrams
(command 2). So the WireGuard exit can sit on top of a DNS tunnel:

```json
{ "exit": { "type": "warp-wg", … },
  "via": [{ "type": "relay" }],
  "session": { "type": "noise-kcp", … },
  "wire": { "type": "dns", … },
  "carrier": { "type": "dns", … } }
```

The Novra server then sees only WireGuard to Cloudflare, and the address
the world sees is Cloudflare's. `novra warp register -over LINK` makes such
a link from the link of a DNS tunnel, and registers through that tunnel.
WireGuard here rides a reliable stream, which is slower than UDP and
degrades badly under loss; it is the path of last resort.

## Finding endpoints that answer

Many of WARP's endpoints are blocked in censored networks, and which ones
differs between networks and over time. `novra warp scan <link>` finds
endpoints that answer the device of a WARP link:

- **Where it looks.** By default a random sample of what Cloudflare's
  firewall documentation gives for WARP over WireGuard: `162.159.192.0/24`
  (the consumer service) and `162.159.193.0/24` (Zero Trust), on UDP 2408
  and the fallback ports 500, 1701 and 4500. Other candidates can be given
  in a file. Whether a consumer device is accepted throughout both ranges is
  not known; the scan tells.
- **How it asks.** One WireGuard handshake initiation per endpoint, built by
  hand (Noise IKpsk2, WireGuard's prologue, message layout and MAC1) with
  the link's reserved bytes, after the link's noise. An endpoint counts only
  if its response verifies, which takes the peer's private key and an
  endpoint that knows the device. No tunnel is set up.
- **Pacing.** Probes start 30 ms apart: a WireGuard responder ignores
  handshakes from one peer within 20 ms of the last, and endpoints may share
  what they remember of a device.
- **Timestamps** are rounded down the way WireGuard rounds them, so a probe
  never looks newer than a tunnel started right after.

This is verified against a real WireGuard implementation, not against
Cloudflare. And a handshake that verifies is not proof that data passes: a
censor may let handshakes through and drop what follows. So `-set` writes
an endpoint into the link only after a tunnel through it answered a DNS
question (the three fastest are tried), and `-check` does that for every
endpoint that answered.

**The engine searches on its own** when a chain's endpoint does not answer
the device's handshake from where it is: the same endpoint with other noise
(DNS first, a call's beginning, random bytes, none), then 48 of the addresses and
ports above with each kind of noise, paced as the scan is, for at most 30
s. What answers is used, and remembered for the network once the chain has
carried traffic. Where nothing answers the chain is given up at once
instead of waiting for a handshake, so that the MASQUE chains, which need
the same device, are tried sooner.

**For MASQUE** (`novra warp scan -masque <link>`, or no option with a link
that tries MASQUE first) the scan finds endpoints of the tunnel over HTTP/3:

- **Where it looks.** First the two addresses clients are known to be sent
  to, `162.159.198.1` and `162.159.198.2`, on every port MASQUE is
  documented on (UDP 443, 500, 1701, 4500, 4443, 8443, 8095): where only
  port 443 is blocked, one of those is the answer. Then a random sample of
  the rest of `162.159.198.0/24` and of `162.159.197.0/24`, the range
  Cloudflare documents for Zero Trust. Whether the whole of either range
  takes a consumer device is not known.
- **How it asks.** The QUIC handshake a tunnel starts with, to the point
  where the endpoint presents its key. An endpoint counts if the key is one
  of the link's pins. The key the scan presents is one it makes for the
  purpose, so the device is neither needed nor touched, and the endpoint,
  which then has no reason to go on, has answered all the same. Another
  client probes this way.
- **What `-set` adds.** A handshake says nothing of the device. Before an
  endpoint goes into the link, the scan opens a tunnel through it the way
  `novra connect` would, which moves the device to MASQUE if it is not
  there, and asks a question through the tunnel. It tries the three fastest
  endpoints in turn and leaves the link as it was if none carries anything.

The endpoints of the tunnel over HTTP/2 (TCP) are not looked for. The probe
is tested against a QUIC server, not against Cloudflare.

## MASQUE

WARP's newer clients tunnel IP packets over HTTP/3 instead of WireGuard. It
is close to CONNECT-IP (RFC 9484) but not the same. What follows is taken
from two clients others have written and report working: one in Rust on
Cloudflare's own QUIC library, one in Go on the QUIC library Novra uses.
Where the two differ, both forms evidently work, and Novra sends what the Go
one sends. The `warp-masque` exit is tested against stand-ins built from this page,
and has been reported to connect to Cloudflare.

**A second key.** A device that uses MASQUE has an ECDSA P-256 key besides
its WireGuard key, enrolled as [above](#one-device-two-keys). The answer
to the enrolment has the same shape as a registration's, with two
differences that matter: the peer's `endpoint` is the MASQUE endpoint (with
port 0, as always), and the peer's `public_key` is the endpoint's public key
in PEM rather than a WireGuard key. Where the enrolment at registration
fails, the link names the endpoint WARP's clients go to when they are told
nothing, `162.159.198.1`.

**The endpoint.** UDP port 443 at the address the API gives. Cloudflare
documents `162.159.197.0/24` and `2606:4700:102::/48` for MASQUE, with
fallback ports 500, 1701, 4500, 4443, 8443 and 8095.

**QUIC.** Version 1 with datagrams (RFC 9221).

- The client uses connection IDs of 20 bytes. The endpoints have been seen
  to close connections of clients that use none, with `PROTOCOL_VIOLATION`.
- They have also been seen to close an attempt that is in order now and
  then. Novra makes up to three when the endpoint closes the connection or
  the request without a verdict; a TLS alert or an HTTP status is a verdict
  and is not tried again.
- Packets are 1350 bytes at most and that size is not probed: a packet of
  the tunnel's MTU needs 1326, and the exit cannot ask the stage below what
  the path takes. A path that takes less cannot carry the tunnel.
- Keep-alive every 20 s, idle timeout 2 min.

**TLS, inside QUIC.**

- ALPN `h3`. The WARP client sends the server name
  `consumer-masque.cloudflareclient.com`; the `sni` option sends another.
- The client presents a certificate it makes itself from its P-256 key:
  X.509 v3, serial 0, empty subject and issuer, signed with ECDSA-SHA256.
  That is how the endpoint knows the device. A key it does not know is
  said to end the handshake with the alert `access_denied`, or the request
  with status 401 or 403.
- The endpoint presents a self-signed certificate
  (`masque.cloudflareclient.com`) that no authority vouches for. Clients pin
  its key instead. Two keys are known to be served, by the SHA-256 of their
  SubjectPublicKeyInfo:
  `eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555` and
  `2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e`.
  Novra accepts those two and the key the API named at enrolment, which
  `novra warp register` writes into the link as `pins`. When the key
  presented is none of them, the error gives its hash.

**HTTP/3.** Novra speaks the little of it the tunnel needs on QUIC streams
directly (`internal/masque`), because of one way the endpoints depart from
the RFCs: their SETTINGS do not announce extended CONNECT (RFC 9220), and an
HTTP/3 client rightly refuses to send such a request to a server that has
not. Nothing the client does depends on the endpoint's SETTINGS; they are
logged at debug level.

The client opens its control stream with SETTINGS that carry the largest
header section it reads (`0x06` = 65536) and HTTP datagrams under both the
standard identifier (`0x33` = 1) and the draft one (`0x276` = 1), which
WARP's client still sends. It opens no QPACK streams and uses the static
table alone. The tunnel is one extended CONNECT request, with exactly these
fields in this order:

```
:authority = cloudflareaccess.com
:method = CONNECT
:path = /
:scheme = https
:protocol = cf-connect-ip
capsule-protocol = ?1
```

There is no `user-agent`. (WARP's client is said to send an empty one; the
Rust client sends it empty, the Go one's HTTP library leaves an empty one
out, and both get their tunnel.)

A 200 answer opens the tunnel. The request's stream stays open for as long
as the tunnel; when the endpoint ends it, or the connection, the tunnel is
over and Novra opens another, after 1 s and then twice as long each time
that fails, up to 30 s.

**Packets.** Each IP packet is one HTTP datagram on the request stream
(RFC 9297): the quarter stream ID, then context ID 0, then the packet.
Datagrams of other streams or contexts are dropped. MTU 1280.

**Addresses.** The device's addresses inside the tunnel are the ones the
API gave. Capsules on the request stream are read and passed over; if the
endpoint sends `ADDRESS_ASSIGN` with addresses the device does not use,
Novra logs a warning and goes on with the API's.

**Does it carry anything?** An endpoint can accept the tunnel and then drop
every packet. After opening the first tunnel Novra asks a resolver inside it
(the first of `dns`, by default `1.1.1.1`) a question every 700 ms and wants
one answer within 10 s; without one, connecting fails and says so.

### MASQUE over HTTP/2

WARP's clients fall back to TCP where QUIC does not get through, and the
`warp-masque-h2` exit does the same: the same tunnel to the same endpoints
with the same key, on a stream. It needs only a stream from the stage
below, so it also runs on links that carry no datagrams.

What follows is what the Go client mentioned above sends, whose author
reports that it works and that he could not get Cloudflare's own client to
use HTTP/2 to compare; the Rust client agrees with it except where noted.
**It has not been run against Cloudflare from Novra**: the exit is tested
against a stand-in made with an ordinary HTTP/2 server.

**The endpoint.** TCP port 443. The link names the address the API gave for
MASQUE. The API does not say where HTTP/2 is served; the Go client goes to
`162.159.198.2` unless told otherwise, the Rust one to the API's address.

**TLS.** ALPN `h2`, the same server name, the same certificate made from the
device's key, the same pinned endpoint key. A device the endpoint does not
know is said to get the alert `access_denied`. With TLS 1.3 that alert
comes after this end's handshake is over, and Novra takes any alert that
turns a certificate down, there, to mean the device is not known. It also
lets the endpoint speak first: a request sent before the verdict would be
closed on unread, a connection closed that way is reset, and a reset can
cost the client the alert. An endpoint that takes the device sends its
HTTP/2 settings unasked; one that has said nothing after twice the time
the handshake took (at least 250 ms, at most 2 s) is spoken to anyway.

**HTTP/2.** A library's (`golang.org/x/net/http2`), with its own settings.
One plain CONNECT request, not an extended one:

```
:method = CONNECT
:authority = cloudflareaccess.com:443
cf-connect-proto = cf-connect-ip
pq-enabled = false
accept-encoding = gzip
```

There is no `:path`, no `:scheme` and no `user-agent`. (`accept-encoding`
is the library's doing, and the Go client sends it too. The Rust client
sends an empty `user-agent` and no `accept-encoding`.) A 2xx answer opens
the tunnel.

**Packets.** In both directions each IP packet is a DATAGRAM capsule
(RFC 9297, type 0) in the body of the request or of its answer: type,
length, and then the packet itself, without the context ID an HTTP datagram
has over HTTP/3. Reading, Novra also takes a packet behind a context ID of
0, which the Rust client allows for: no IP packet begins with a zero byte.
Capsules of other types are passed over, `ADDRESS_ASSIGN` as over HTTP/3.

**What a stream costs.** A packet lost under the stream holds back every
packet behind it, and the connections inside the tunnel, which recover from
loss themselves, see delay instead. Packets wait in a queue of 128 to be
written; one that finds it full is dropped, which is what tells the senders
inside to slow down. The connection is pinged after 20 s of silence and
given up after 15 s more. This exit is the last in a link's order for those
reasons, and it is there because TCP to port 443 is the last thing a
network blocks.

**Several connections** (experimental, `"connections"`). The exit can open
up to eight such tunnels, each on a TCP connection of its own, with the
same key, and send the packets of each flow into one of them; what comes
back through any is taken. That is the cost above split up: a lost segment
holds back only the flows of its connection, and a path that slows each
connection down gives each its own share. What WARP's endpoints do with a
second session for a key is not known; the stand-in the tests use can be
made to end the one before, and then the exit stays on one and logs that it
did (`the endpoint ended a connection of the tunnel as another opened`).

## From Iran (2026-12-09)

One log, from someone in Iran with a profile made in the app (with another
VPN on, so the API was not reached from Iran itself), on core v0.22.0:

- WireGuard: no handshake answered at 48 addresses and ports of the two
  ranges, with any noise. The API was not asked successfully whether the
  device was on MASQUE (that was logged only at debug then), but nothing
  had moved it there.
- MASQUE over HTTP/3: `timeout: no recent network activity` (QUIC never
  answered).
- MASQUE over HTTP/2: TCP to `162.159.198.2:443` opened, and the TLS
  handshake was never answered in 20 s: what a censor that filters TLS by
  the server name does (`consumer-masque.cloudflareclient.com`).

Since then (core v0.23.0) the ClientHello of the tunnel over HTTP/2 and of
the API goes in pieces (`internal/tlsfrag`): TLS records of 8 to 64 bytes,
the first ending inside the name, written 5 to 20 ms apart. It gets past a
stand-in censor that reads the name from a connection's first bytes. Not
yet tried from Iran.

Since core v0.24.0 the engine also searches on its own (architecture §9.2):
for MASQUE, with and without a server name, the ClientHello in pieces of
other sizes or whole, noise before QUIC, and other endpoints; for
WireGuard, a real QUIC Initial packet as the first noise datagram. And the
app makes WARP profiles with MASQUE first.

Core v0.25.0 mends what a review of that found: the ClientHello in pieces
of 1 to 4 bytes went whole in such pieces, over ten seconds, longer than a
probe waits, so that way was never found (now only as far as the end of
the server name, under a second); the QUIC Initial lacked a transport
parameter every client sends, so a QUIC server closed the connection at
once; in the rounds after a search that found nothing, the chain was built
the blocked way, and the device was moved to WireGuard again each round
(now it is given up at once, the device is left as it is, and is put back
on MASQUE after a search for which it was moved found nothing). The other
chain over MASQUE is searched for at the same time, and a phone names a
mobile network by its operator, whose addresses change.

The first connection from inside Iran (Novra v0.23.0, 2026-12-10): HTTP/3
answered in no way tried in 7 s; the search over HTTP/2, run at the same
time, found 162.159.199.243:443 in a second, with the server name and the
ClientHello whole, so it is the default addresses (162.159.198.1 and .2)
that are blocked there, not the name. That endpoint presented a key not
known before (SHA-256 of its SubjectPublicKeyInfo
`4c9b9a0b422a3054399a8450dcaf685e72345498dd1de816d7507113914d1c9d`) where
the probe had seen a known one; the device was moved to MASQUE, the API's
answer named the key, and the tunnel connected 3 s later. The user found it
very slow. Core v0.26.0: the key the API names is kept for the profile,
and asked for without moving the device; and a search takes the way that
answers fastest within 1.5 s of the first answer, not the first. The key
is not built in: a log line is no proof of whose it is. Why it was slow is
not known yet: on a path of 200 ms with no loss, the tunnel over HTTP/2
here gave 75 to 86 % of one plain TCP connection.

Core v0.27.0 gives a way to find out from the phone: a speed test through
the tunnel (`engine.speed`: latency, download and upload against
Cloudflare's speed test, and the data centre that answered), and, while
connected, a look for a faster way to the endpoint, which the connection
moves to (`engine.faster`). Measured here on the stand-in: a ClientHello in
pieces of 8 to 64 bytes takes about 0.4 s to send, since Go's is about
1.5 kB, which is why a search can find the same endpoint faster with it
whole where that gets through; it costs only the handshake, not the speed
of what goes through the tunnel afterwards. And the tunnel over HTTP/2 can
spread over several TCP connections, experimentally (above), for a path
that slows each connection down.

From Sweden (owner, Novra v0.25.0, 2026-12-10): a WARP profile connected
over WireGuard at once, as before. Connected again 27 s later, the
endpoint that had just carried the tunnel (162.159.192.9:2408) did not
answer the one handshake of the check in 2 s; the search found
162.159.192.98:500 in 2 s, **answering a handshake that a QUIC Initial and
random bytes went before** (23 ms), and the tunnel came up through it. So
Cloudflare's WireGuard endpoints take the handshake after that noise: the
first run of it against Cloudflare. Why the first endpoint was silent is
not known: one datagram lost, or a cookie reply, which the check did not
count. Core v0.28.0 sends the check's handshake again after 1 s, and counts
a cookie reply sealed for it (searches still count only a response).

## Not yet

- **MASQUE to an endpoint's IPv6 address** (enrolment takes the IPv4 one),
  and a scan for the endpoints of MASQUE over HTTP/2.
- **Making the handshakes harder to tell.** The TLS handshake of the MASQUE
  exits is Go's, with the server name WARP's client sends unless `sni` says
  otherwise. Over HTTP/2, and to the API, the ClientHello goes in pieces
  (below); with no server name, noise before QUIC, and ECH (given a
  configuration) are there. A browser's handshake is not, nor a search for
  another server name the network lets by (no list of such names is known
  to work).
- **WARP+ licences and Zero Trust** teams.
