# Cloudflare WARP as an exit

This is what Novra knows and does about WARP, and how sure each part is.
Cloudflare publishes none of it; it comes from what WARP's own clients are
seen to do and from clients others have written.

Novra is built where Cloudflare cannot be reached for this, so everything
here is tested against stand-ins: a stand-in API, a real WireGuard peer that
behaves like a WARP endpoint as described here, and a real HTTP/3 server set
up the same way. What has been run against Cloudflare was run by users, in
December 2026: from one network in Sweden registration, the WireGuard tunnel
(handshake, and pages fetched through it with Cloudflare reporting
`warp=on`) and the MASQUE tunnel over HTTP/3; from Iran the MASQUE tunnel
over HTTP/2, and moving a device to its MASQUE key (below). And where
endpoints are looked for, and how, is held against Cloudflare from a machine
of GitHub's, by hand and without a device
([what it answered](#what-warp-answered-2026-12-24)).

## Registration

| | |
|---|---|
| API | `https://api.devices.cloudflare.com`, as WARP's newer clients call it; then `https://api.cloudflareclient.com`, as it was called first; then the latter at two of Cloudflare's addresses that every name is served at, 104.24.4.6 and 104.18.0.6, for where a network's resolver lies about it or an address is blocked |
| Version in the path | `v0a4471` |
| Headers | `User-Agent: WARP for Android`, `CF-Client-Version: a-6.35-4471`, `Content-Type: application/json; charset=UTF-8` |
| TLS | 1.2 only. The API is known to turn away handshakes unlike its own client's, and TLS 1.2 is what has kept working for third-party clients. Unverified from here. |

These four places are a list of the settings (`warp.api`, a name or a name and
an address: `api.example.test@192.0.2.1`); `novra warp register -api URL` names
one place in the place of all of them. The API is asked at one after another,
and at each in one form of the ClientHello after another: in pieces, whole, and
then in the forms that the ways through a CDN begin in on the network the device
is on (`decoy`, `split`, `disorder` and the rest, architecture §9.3), with the
names a decoy shows there and what is known of them, since the API is behind the
same CDN. The ClientHello is Go's own, of TLS 1.2; for a decoy it is padded to 600
bytes, as one of 230 has no room for what goes in its place.

- In pieces and whole to both names come first, and the other forms to the first
  name; then the same to the addresses, and to the second name.
- What got the API through last on this network goes ahead of all of them, and
  where that is not known the form that got a way through a CDN through there.
- The next is begun in the place of one that failed, or beside one that gets no
  further: beside the first after 2.5 s, as it always was, and beside each after
  it once that is not connected after 1.5 s, or nothing came for 1 s since it was
  (four times as long as connecting took, if that is longer).
- Where nothing is at a place, or another server than the API, no other form is
  tried there.
- Through a tunnel, where nobody reads the name, it goes whole alone.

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

The API is reached the way the endpoint is: straight, in the ways
[above](#registration), or through the tunnel a link puts WARP on. The
`device` option can name another address for it (`api`), which must be an
`https` one: it is the one place a link has HTTP requests made, and they
carry the device's token.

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
- **The newer form.** What goes may have another shape than WireGuard's own
  ([below](#wireguards-newer-form)).
- **What goes before the handshake** (over the network itself, not through a
  tunnel). Unless `noise` says otherwise the flow begins as a browser's call
  does, with two STUN binding requests of 96 bytes: once ahead of the first
  message on each path to the endpoint, not before each handshake, and again
  ahead of the next message after 15 s in which none went. That is how UDP
  flows were let through in Iran in December 2026 that were stopped after 13 to
  19 packets without; it was seen with MASQUE over HTTP/3, not with WireGuard.
  `noise` may name something else: datagrams of random bytes before each
  handshake initiation (`count`, `size`, `delay_ms`), and a first one that looks
  like something (`first`): a DNS question for a common name (`"dns"`), a QUIC
  Initial (`"quic"`), or the call's beginning (`"stun"`), with which nothing else
  is sent, whatever `count` says. None begins with a byte from 1 to 4,
  WireGuard's message types, so the endpoint drops them.
  `"noise": {"count": 0}` sends nothing. Up to core v0.83.0 five datagrams of
  16 to 64 random bytes went before each handshake, as AmneziaWG's junk packets
  do.

In a profile:

```json
{ "exit": { "type": "warp-wg",
            "private_key": "<base64>", "peer_public_key": "<base64>",
            "endpoint": "162.159.192.5:2408",
            "addresses": ["172.16.0.2", "2606:4700:110:…"],
            "reserved": [1, 2, 3],
            "form": "tagged",
            "noise": { "first": "dns", "count": 5, "size": [16, 64], "delay_ms": [5, 20] } },
  "carrier": { "type": "direct" } }
```

`noise` may be left out (then the flow begins as a call does) or given in
part. `form` may be left out (then it is WireGuard's own); straight over the
network the engine tries both, whatever the link says, this one first.

### WireGuard's newer form

WireGuard is told by the first packet of a flow: a byte from 1 to 4 with three
fixed ones behind it, a first message of 148 bytes always and an answer of 92.
WARP's own client gives its messages another shape since its version 2026.9, and
the endpoints take both. What is known of it comes from captures others made of
that client (the notes of UAC-SNI-Spoofer 3.0.0 and of warp-ram-router); Novra's
is written from those facts, and held against a stand-in, not against WARP.

| Bytes | |
|---|---|
| 0 | the message's type and 0xC0: `C1` a handshake begun, `C2` its answer, `C3` a cookie, `C4` data. What begins with `CF` is passed over |
| 1 to 4 | a tag: zero in a connection's first handshake. The endpoint gives one with its answer, and all that follows bears it, later handshakes of the same tunnel with it |
| 5 to 7 | the second, the third and the first byte of the number of the sender's session. The fourth is not sent, and is taken for zero |
| from 8 on | as in WireGuard |

- **MAC1** is over the message as it was before, in WireGuard's own shape, with
  the fourth byte of the number zero. An endpoint drops another without a word.
- **MAC2** is 16 random bytes where there is no cookie, and the real one where
  there is.
- **Random bytes follow** each handshake message: 22 to 142 behind the first, in
  another number each time; behind the answer up to 1255 in all were seen.
- **The reserved bytes** of `client_id` have no place in it.
- No capture shows `C3`; it is taken to be like the others.

The WireGuard library numbers its sessions with all of 32 bits, and takes
messages of fixed sizes alone. So its messages are translated on the way
(`warp.Tagged`): a session goes under a number of 24 bits, MAC1 is made again over
that, on what comes too, and what follows a message is cut off. And as a cookie is
sealed with the MAC1 that was on the wire, it is opened here, and MAC2 made here: the
handshake goes again at once with it, where WireGuard would have waited for 5 s. A
handshake that is not answered has the next one go with a tag of zero, as the
endpoint may know the tag no more.

Which of the two goes is found out like the rest of how a flow begins
([below](#how-a-flow-begins)), and remembered for the network. Nothing that goes in
the newer form begins with a byte from 1 to 4.

## Going on from another port

A network may let the handshake with an endpoint through and stop the flow without a
word, after some packets or some seconds. To the network each of the device's ports
is a flow of its own, and the endpoint knows a tunnel by its keys, or its connection
ID, not by where it comes from. So both tunnels over UDP, `warp-wg` and `warp-masque`,
go on from another port of the device's, straight over the network
(`internal/exit/goeson.go`, `udpway.Hopper`, architecture §9.3); what is open inside
goes on. Each port begins as the first one did, with what was found to get through.

**That it was stopped** is found out inside the tunnel, and only while something
goes into it: an idle tunnel sends nothing for this, and the time a phone slept is
not counted.

1. Something went in that something is to come for, and nothing came for 0.75 s: a
   resolver is asked through the tunnel. What only says how much came counts in the midst
   of a download, when the last packet was about as large as they get: a download sends
   nothing else, and its server finds the tunnel nowhere but where that came from last.
2. Nothing for another 1.25 s: the tunnel goes on from another port, and asks there.
   Each of up to six is given 0.55 s, and then up to four more, four times as long
   each.
3. None of these is shorter than twice what the line takes to answer.
4. Nothing from any of them: the network is gone, or the endpoint does not follow.
   Over MASQUE another tunnel is opened beside after the sixth, and takes its place
   if it comes up first; over WireGuard the handshake itself goes again on each port,
   with a tag of zero. After the last nothing is tried until something goes into the
   tunnel again.

**Before it is stopped.** What the network let through is learned, apart for each of
the two tunnels and each network, and kept with it: from then on a port is left after
a third of the packets that the fewest went through with (what is under way to a port
that was left still comes to it, and counts there), or after half of the shortest time.
A port is left by what goes next. Where what came has used one up in the midst of a
download, and nothing goes for 0.2 s, a resolver is asked, which goes over the next: the
server sends again what was lost beyond what the port let through, each time twice as
late, and to the port it heard from last. Over MASQUE each port is used for at least
2 s, but one on which nothing comes any more: a CDN of Cloudflare's is known to give up
a connection that moves several times a second. One port goes ahead of the others now
and then, to find out whether the network lets more through by now; only what goes over
that one is at stake.

Two seconds on each port are too long where a port lets few packets through: of 16, as
in reports from Iran, eight a second would be all there is. So where the first port is
stopped after fewer than 64 packets, and sooner than that, while the tunnel over HTTP/3
is still being [filled](#that-a-way-carries), it is left silent, and the engine goes on to
the next beginning, and then to the next tunnel; WireGuard, whose ports are left as soon
as need be, carries there.

**Which port.** Each in its turn, none of which was used for thousands of others
(`sockmark.InTurn`). The system gives one out again as soon as its socket is closed, and a
network that counts what goes on a flow counts on from where the one before was: with some
ten ports a second that was one of them every twenty seconds, silent from its first packet.

**An endpoint that does not follow.** Nothing comes on a port gone on to before the one
before it was stopped, twice: for an hour none is left before it is stopped. Whether
WARP's own follow a MASQUE tunnel more than once is not known.

What a log says: `the tunnel went silent, and goes on from another port of the device's`
with how many ports were tried and how long it was silent, aloud five times for a tunnel;
`nothing comes out of the tunnel any more, from whatever port of the device's`; and, when a
tunnel ends, `a tunnel to WARP is over` with the form it was in, over how many ports it
went, how often it was silent and how long at the most.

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
differs between networks and over time. Others answer and carry nothing: a
network that judges a connection by its first packets lets a handshake
through, a dozen packets or a few, and stops it then without a word. So
nothing of where WARP is looked for is built into the code, and no endpoint
counts for having answered.

### The lists

`internal/warp/places/initial.json` holds what comes with Novra; the user can
set each of them in the settings (`warp`), in the place of what comes with
Novra, and no panel or server can. `warp.now` of the control API tells what
holds.

| List | What it is | What comes with Novra |
|---|---|---|
| `names` | server names a connection over HTTP/2 shows, in the order they are tried in | four that connections to Cloudflare were let through with in Iran in December 2026 |
| `http3.addresses`, `.ports` | where MASQUE over HTTP/3 is looked for | 162.159.198.1 and .2, 162.159.199.1 and .2, then 2606:4700:103::1, 2606:4700:103::2 and the rest of their /48; UDP 443, 500, 1701, 4500, 4443, 8443, 8095 |
| `http2.addresses`, `.ports` | the same over HTTP/2 | the same two IPv6 addresses, 162.159.199.0/24 (two of every three asked), 162.159.198.0/24, and the /48; TCP 443 |
| `wireguard.addresses`, `.ports` | the same for WireGuard | 162.159.192.0/24, .193 and .195, 188.114.96.0/22, and four IPv6 addresses; UDP 2408 and 53 other ports |
| `api` | where the registration API is asked | [above](#registration) |
| `resolvers` | who is asked inside the tunnel, each time the next | 9.9.9.9, 208.67.222.222, 94.140.14.14, 8.8.8.8 |
| `fill` | who fills a tunnel, by which it is told that it carries | `http://speed.cloudflare.com` |

An address in a list is one address, one with its own port, or a range, out
of which some are drawn at random. They are taken in turn, one of each and
then the next of each, each on the next port, so that the first few asked
are of every range and port. IPv6 addresses are asked only where the network
gives the device an IPv6 address of its own.

### That a way carries

A tunnel that comes up says little, and an answer inside it not much more. So
the exits to WARP, straight over the network, have their tunnel **filled** as
it comes up when the engine asks for it (`transport.Env.Prove`, as the ways to
a server are, architecture §9.3): six requests at once to the server of
`fill`, of 11 kB each, `GET /__down?bytes=N` as Cloudflare's speed test answers
it, and what comes out of the tunnel is counted, whatever it is, until it is
64 kB. Meanwhile resolvers are asked on, one after another, every 700 ms: on
a tunnel that carries, however slowly, something always comes, so that one out
of which nothing does for a while was stopped. Where the server is is asked of
the resolvers inside, and remembered: the next tunnel is filled at once. Where
the server answers but does not fill it, nothing is said against the way.

It is plain HTTP inside the tunnel, which is one round trip less than HTTPS:
nothing is asked that anyone could not know.

### How a flow begins

To a censor a flow is what its first packets show. Over MASQUE the endpoint is
known by its key, which is pinned, so it takes any server name, and what the
connection shows can be chosen:

- **HTTP/2:** each of `names` in turn, then the name WARP's own client asks for,
  then none; the ClientHello whole, and Chrome's; and last the client's own name
  in pieces, and in tiny ones.
- **HTTP/3:** a call's first packets ahead of QUIC, then nothing ahead, a DNS
  question and random bytes, random bytes; and then without a server name.
- **WireGuard:** in its newer form after a call's first packets, a QUIC Initial, a
  DNS question, random bytes, and nothing; and in its own form after a call's first
  packets, second of them all.

A link that says itself how its flow begins (`sni`, `no_sni`, `fragment`,
`noise`) has that tried first.

### What the engine does

A chain that reaches WARP straight over the network is built through one way
after another, a way being an endpoint and how the flow to it begins, until one
carries (`internal/engine/warp.go`):

1. **What is known goes first**, and nothing is asked before it: the up to eight
   ways that carried on this network before, the last first, and then the
   chain's own endpoint, if it is among the lists' places. The API names
   endpoints now and then that are in none of the known ranges and do not
   answer: such a one is asked last.
2. **Others are asked beside it** where it has not answered after 1.5 s, or once
   it answered and went silent: first one endpoint in each way a flow may begin,
   as it may be by that alone that the network stops it, then 48 or more
   endpoints in each. Endpoints are asked 30 ms apart, for their key over MASQUE,
   for which no device is needed, and with the device's handshake over WireGuard,
   for at most 30 s; a search goes on for 1.5 s after the first answer. What
   answered is tried in order: those known to have carried here, then by how the
   flow begins, then by who answered soonest.
3. **A way that is stopped** sends the engine on to the next name, or the next
   beginning, or the next endpoint: over HTTP/2 a name that was stopped once is
   not shown again this round; over UDP a beginning is given up after two, since
   the endpoint may have been why the first time. What was stopped is remembered
   for the network for six hours, and tried after the rest. A round builds at
   most 12 ways, 5 of which may be stopped.
4. **A connection that came to another machine:** about one connection over
   HTTP/2 in five comes to a machine of Cloudflare's that is no endpoint of
   WARP's, at an address that is one: it presents another key, or answers 400. Up
   to four are made in a row before the endpoint is given up.
5. **An endpoint that does not last:** one whose tunnel was lost within five
   minutes, twice in a row, rests for five minutes, and the connection is made
   again elsewhere.

Where nothing answers the chain is given up at once instead of waiting for a
handshake, so that the chains over WARP's other tunnels, which need the same
device, are tried sooner; those over MASQUE are searched for at the same time.
A search that came to nothing is not made again for ten minutes. For WireGuard
the device is brought back to its WireGuard key before the search, if the API
says it is on MASQUE, and put back where the search finds nothing. What was tried
before that, which nobody could answer, is tried again after it, so that the newer
form of WireGuard still goes first.

### `novra warp scan`

Finds endpoints that answer the device of a WARP link, and can write the best
of them into it. It asks a sample of the lists' places, or those of a file.

- **For WireGuard:** one handshake initiation per endpoint, built by hand (Noise
  IKpsk2, WireGuard's prologue, message layout and MAC1) in the form the link says,
  in WireGuard's own with its reserved bytes, after what the link sends ahead. An endpoint counts only if its response
  verifies, which takes the peer's private key and an endpoint that knows the
  device. No tunnel is set up. Probes start 30 ms apart: a WireGuard responder
  ignores handshakes from one peer within 20 ms of the last, and endpoints may
  share what they remember of a device. Timestamps are taken as a handshake is
  sent, and rounded down the way WireGuard rounds them, so a probe never looks
  newer than a tunnel started right after.
- **For MASQUE over HTTP/3** (`-masque`, or no option with a link that tries it
  first): the QUIC handshake a tunnel starts with, to the point where the
  endpoint presents its key. An endpoint counts if the key is one of the link's
  pins. The key the scan presents is one it makes for the purpose, so the device
  is neither needed nor touched, and the endpoint, which then has no reason to go
  on, has answered all the same. Endpoints of the tunnel over HTTP/2 are not
  looked for by the command; the engine looks for them.
- **What `-set` adds.** A handshake that is answered is not proof that data
  passes. Before an endpoint goes into the link, the scan opens a tunnel through
  it the way `novra connect` would, which moves the device to the tunnel's key if
  it is not on it, and asks a question through the tunnel. It tries the three
  fastest in turn and leaves the link as it was if none carries anything;
  `-check` does that for every endpoint that answered.

### What WARP answered (2026-12-24)

From a machine of GitHub's, without IPv6, with no device
(`TestLiveWARP`, run by hand by `.github/workflows/ech.yml`):

- **HTTP/2:** all of 90 endpoints drawn from the lists' two IPv4 ranges
  presented a key that is known, shown the first of the names and Chrome's
  ClientHello. One endpoint asked in every way a flow may begin took all of
  them: each of the four names, WARP's own, none, and in pieces.
- **Another machine:** 4 of 24 single connections to one endpoint came to a
  machine with another key.
- **HTTP/3:** each of the four IPv4 addresses answered on each of the seven
  ports, after a call's first packets, after other noise and with none, with a
  server name and without.
- **The API** answered at each of the four places, with 404 for a device there
  is none of.
- **`speed.cloudflare.com`** gave what was asked for over HTTP as over HTTPS.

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

**The endpoint.** UDP port 443 at the address the API gives, or another out
of [the lists](#the-lists). Cloudflare documents `162.159.197.0/24` and
`2606:4700:102::/48` for MASQUE, for Zero Trust, with fallback ports 500, 1701,
4500, 4443, 8443 and 8095; consumer devices are answered at four addresses,
162.159.198.1 and .2 and 162.159.199.1 and .2, on all of those ports.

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
  its key instead. Three keys are known to be served, by the SHA-256 of their
  SubjectPublicKeyInfo:
  `eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555`,
  `2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e` and
  `3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040`.
  Novra accepts those three and the key the API named at enrolment, which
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
every packet, and a network can stop it after its first ones. Straight over
the network, the engine has it [filled](#that-a-way-carries). Elsewhere, and
in `novra warp scan`, Novra asks resolvers inside it (those of `dns`, if the
link names any, else the list's), each time the next, a question every 700 ms
and wants one answer within 10 s; without one, connecting fails and says so.

### MASQUE over HTTP/2

WARP's clients fall back to TCP where QUIC does not get through, and the
`warp-masque-h2` exit does the same: the same tunnel to the same endpoints
with the same key, on a stream. It needs only a stream from the stage
below, so it also runs on links that carry no datagrams.

What follows is what the Go client mentioned above sends, whose author
reports that it works and that he could not get Cloudflare's own client to
use HTTP/2 to compare; the Rust client agrees with it except where noted.
The exit is tested against a stand-in made with an ordinary HTTP/2 server; it
first connected to Cloudflare from Iran, on 10 December 2026 (below).

**The endpoint.** TCP port 443. The link names the address the API gave for
MASQUE. The API does not say where HTTP/2 is served; the Go client goes to
`162.159.198.2` unless told otherwise, the Rust one to the API's address. Most
of `162.159.199.0/24` answers, and about a third of `162.159.198.0/24` did from
where another client's author looked; all of what was asked of both did from a
machine of GitHub's.

**TLS.** ALPN `h2`, the same certificate made from the device's key, the same
pinned endpoint keys. The ClientHello is Chrome's (utls), whatever the server
name, which is the one WARP's client sends unless the link or
[the engine](#how-a-flow-begins) says another; without one the extension is
left out. What only this end's key and the endpoint see, the certificate, is
as before. A device the endpoint does not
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

What others found in Iran in December 2026, with clients of their own, on a
data centre's line and on mobile networks: over HTTP/2 a tunnel that showed a
name that is let by connected in 3 to 8 s and carried 0.9 to 1.5 MB/s; one that
showed the name of Cloudflare's own site came up, and nothing came through it for
75 s; with the ClientHello in pieces no endpoint answered. A UDP flow of no known
kind was stopped after 13 to 19 packets, HTTP/3 among them, and went on where it
began with STUN; WireGuard answered the handshake each time and was silent some
ten seconds later. Core v0.84.0 is made for that: the names and the call's first
packets, no way taken for its handshake, and the lists, which can be changed when
that changes. It has not been tried from Iran yet.

## Not yet

- **The endpoints' IPv6 addresses** are asked, over MASQUE and WireGuard, where
  the network has IPv6; they have not been seen to answer from here.
- **`novra warp scan` for the endpoints of MASQUE over HTTP/2**: the engine looks
  for them, the command does not.
- **Making the handshakes harder to tell.** Over HTTP/2 the ClientHello is
  Chrome's; over HTTP/3, and to the API, it is Go's. ECH is there for a link that
  gives a configuration; WARP's endpoints are not known to take it.
- **WARP+ licences and Zero Trust** teams.
