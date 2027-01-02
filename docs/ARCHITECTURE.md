# Novra Architecture

Status: **draft v0.1**. This document is the source of truth for how Novra is
built. Code that disagrees with it is either a bug or a sign that this document
needs a change in the same pull request.

---

## 1. What Novra is

Novra gets people onto the open internet from heavily censored networks,
including near-total shutdowns where the only thing that still leaves the
country is DNS sent through domestic resolvers.

It is one engine that can stack a small set of well-defined layers in any valid
order, for example:

```
WARP (MASQUE over HTTP/2)
  over a Noise+KCP session
    over DNS queries
      spread across twelve domestic resolvers
```

and one server binary that terminates those layers on the other side.

### 1.1 Goals

- Work when only DNS works, and be fast when more than DNS works.
- One engine, one configuration schema, one control API, one state machine.
- Every protocol is an implementation of a shared interface, never a fork.
- Runs on Android, Windows, macOS, Linux and OpenWrt (including MIPS routers).
- The server is a single static binary with no runtime dependencies.
- Find a working path automatically; the user presses one button.

### 1.2 Non-goals for v1

- iOS (needs a Network Extension in Swift; revisit after v1).
- Tor (would add a second core language; possible later as an isolated module).
- Wire compatibility with Slipstream (it depends on multipath QUIC in a patched
  C library; see §7.3).
- Operating a commercial VPN service.

---

## 2. Engineering principles

These rules exist so the codebase reads as one thing written by one mind.

1. **One language per role.** Everything that touches the network is Go. Dart
   (Flutter) draws the UI and nothing else. Kotlin exists only as the Android
   `VpnService` shim.
2. **No subprocesses, no vendored forks, no submodules.** Third-party code
   enters only through `go.mod` with a pinned version and a permissive licence
   compatible with Novra's AGPL-3.0 (MIT, BSD, Apache-2.0, ISC, CC0); see §16.4.
3. **Composition over special cases.** Every layer consumes the capabilities of
   the layer below and offers capabilities upward (§4). A new protocol means one
   new implementation, registered by name.
4. **One way to do each thing.** One config schema, one error model, one logger
   (`log/slog`), one control API, one share-link format.
5. **Context everywhere.** Every blocking call takes a `context.Context`; every
   goroutine has exactly one owner that cancels it and waits for it.
6. **No global mutable state.** Dependencies are passed in explicitly.
7. **Clean room.** Reference projects are read for ideas only. Code is written
   from protocol specifications (§16), never translated from GPL/AGPL sources.
8. **Tests are part of the feature.** Codecs are fuzzed, layers are tested over
   an impaired in-memory network, and client and server run end to end in one
   test process.

---

## 3. System overview

```
 ┌──────────── Device ─────────────────────────────────────────────────────┐
 │                                                                          │
 │  Flutter UI      novra CLI                                               │
 │      │               │                                                   │
 │      └──── control API (JSON-RPC 2.0, local socket / in-process) ───┐    │
 │                                                                      │    │
 │  ┌──────────────────────────── novrad (engine) ────────────────────┴─┐  │
 │  │                                                                    │  │
 │  │  Ingress ──► Router ──► Outbound chain ───────────────────────┐    │  │
 │  │  (TUN, SOCKS5,           Exit                                 │    │  │
 │  │   HTTP CONNECT)           └─ Session                          │    │  │
 │  │                                └─ Wire                        │    │  │
 │  │                                     └─ Carrier ──► network ───┼────┼──┼──►
 │  │                                                               │    │  │
 │  │  Discovery (resolver scan, WARP edge scan, ladder)            │    │  │
 │  └───────────────────────────────────────────────────────────────┘    │  │
 └──────────────────────────────────────────────────────────────────────────┘

 ┌──────────── Server (outside the censored network) ─────────────────┐
 │ novra-server: authoritative DNS for the tunnel zone                 │
 │   Carrier ─► Wire ─► Session ─► relay to the internet               │
 │                                 or pipe to a fixed upstream (§8.3)  │
 └─────────────────────────────────────────────────────────────────────┘
```

Binaries:

| Binary         | Role                                                            |
|----------------|-----------------------------------------------------------------|
| `novrad`       | The engine. Runs as a service (desktop) or inside `VpnService`. |
| `novra`        | CLI client of the control API; can also run the engine inline.  |
| `novra-server` | Server side: DNS zone, sessions, relay or pipe.                 |

---

## 4. The layer model

Every outbound connection is a **chain** of stages. Each stage is built on the
stage below it.

| Stage       | Question it answers                         | Implemented        | Planned                                    |
|-------------|---------------------------------------------|--------------------|--------------------------------------------|
| **Carrier** | How do bytes physically leave the device?   | `dns` (UDP, TCP, TLS, HTTPS), `direct` |                        |
| **Wire**    | How are datagrams encoded on that carrier?  | `dns` (`native`, stealth names, TXT, AAAA or A answers, or each resolver in its own) | |
| **Session** | Reliability, encryption, multiplexing       | `noise-kcp` (over a link), `tls` (over a stream) | `reality`, `cdn`, `quic` ways (§8.5) |
| **Exit**    | Who finally talks to the internet?          | `relay`, `socks5`, `warp-wg`, `warp-masque` (HTTP/3), `warp-masque-h2` (HTTP/2) |  |

Not every chain needs every stage. Valid shapes:

```
Exit ─ Carrier                         WARP MASQUE straight over the network
Exit ─ Session ─ Wire ─ Carrier        anything over a DNS tunnel
Exit ─ Session ─ Carrier               a Novra server over TLS
Exit ─ Exit ─ ...                      nested exits (e.g. WARP over a relay)
```

### 4.1 Capabilities

A stage advertises what it offers to the stage above it. Validation of a chain
is a pure function over capabilities, done before any socket is opened.

| Capability    | Meaning                                       | Interface      |
|---------------|-----------------------------------------------|----------------|
| `CapStream`   | reliable streams to **any** destination       | `StreamDialer` |
| `CapDatagram` | datagrams to **any** destination              | `PacketDialer` |
| `CapLink`     | a datagram path to the stage's **one** peer   | `Linker`       |
| `CapTunnel`   | reliable streams to the stage's **one** peer  | `Tunneler`     |

The DNS carrier offers a link to a resolver pool; the DNS wire turns it into a
link to the tunnel server; `noise-kcp` turns that link into a tunnel; and an
exit (`relay`, `socks5`) turns the tunnel into streams to any destination.
MASQUE over HTTP/3 needs `CapDatagram` below it, and MASQUE over HTTP/2 will
need `CapStream` — so WARP over DNS is `warp-masque ─ relay ─ noise-kcp ─ dns ─ dns`.

### 4.2 Interfaces

The interfaces live in `internal/transport` and are intentionally tiny:

```go
type Stage interface {
    Name() string
    Capabilities() Capability
    Close() error
}

type StreamDialer interface {
    DialStream(ctx context.Context, dst Address) (net.Conn, error)
}
type PacketDialer interface {
    DialPacket(ctx context.Context, dst Address) (net.PacketConn, error)
}
type Linker interface {
    OpenLink(ctx context.Context) (net.PacketConn, error)
}
type Tunneler interface {
    OpenStream(ctx context.Context) (net.Conn, error)
}
```

Two optional interfaces refine them: `PacketSizer` (a link reports its MTU to
the session above) and `Warmer` (a stage connects ahead of first use, so that
building a chain also proves it works).

Each implementation package exports a `Spec`: kind, name, required and
provided capabilities, and a factory that receives the stage below it and its
JSON options. A registry maps the names used in profiles to those specs, so
nothing contains a `switch` over protocol names. `internal/chain` looks the
stages up, validates the chain, builds it bottom-up and warms it.

---

## 5. Ingress and routing

### 5.1 Ingress

- **TUN** (implemented; the device is opened by Novra on Linux so far). A
  user-space TCP/IP stack (gVisor `netstack`) stands behind the device and
  answers for every destination (`internal/ingress`): a connection an
  application opens is completed there and joined to a stream the engine
  dials, a flow of datagrams to a socket the engine opens, and the router
  decides for each like for anything else. Where no rule asks for names, the
  destination is reached before the application's connection is completed,
  so that a refusal reaches the application as one; where a rule does, the
  connection is completed first and the name read from what the application
  sends (§5.3). Echo requests are not answered. The device belongs to the
  connection, like the proxy's listener: it is there while the engine
  connects and reconnects, and until a chain is up nothing leaves it for the
  network under the tunnel.

  The device comes from `/dev/net/tun` on Linux (implemented,
  `internal/tundev`; needs root), and will come from `VpnService` on
  Android, Wintun on Windows and `utun` on macOS. On Linux the system is
  made to send its traffic into the device by routing rules, in this order:
  the engine's own packets, which carry a mark, go by the main table and by
  nothing else; every other DNS query goes into the device, also one for a
  resolver on the local network; what the main table reaches without its
  default route, the local network above all, is reached as before; the rest
  goes into the device. Strict reverse-path filtering, which would drop the
  answers to the engine's own packets, is made loose while the device is up.
  Close puts everything back, and a run that was killed is cleaned up after
  by the next. `novra settings set tun.enabled true`.

  *On macOS* two routes, each half of all addresses, lead into the device: they
  are narrower than the system's default route, which stays. The engine's own
  sockets are bound to the interface that one goes out of. A bound socket goes by
  the routes scoped to its interface, and for this one the system keeps none, so
  the device adds a default route of its own there. It goes when the interface goes
  down, as Wi-Fi does while a laptop sleeps or changes networks, and nothing
  brings it back. So it is looked for each time the way out is, every 2 s at the
  most as sockets are opened, and added again, to the router of the network the
  machine is on. Up to core v0.107.0 the device remembered that it had added it:
  after such a change nothing of the engine's got out any more, until the user
  connected anew. That the system's `route` failed is told by what it says, as it
  ends as if it had not.

  The device's other address is made the resolver of every network service there,
  and what was set on each is put back. A service that comes while the device is
  up, as that of an adapter plugged in for the first time, is given it within 5 s
  of the system asking another; until core v0.107.0 its names were asked around the
  tunnel.

  *On Windows* the two routes lead into the device as well, and the engine's
  sockets are sent out of the interface of the system's default route
  (`IP_UNICAST_IF`), which needs no route of its own and works again as soon as
  that interface does. For names, that the device's other address is the resolver
  of an adapter that is first in line is not enough: Windows asks the resolvers of
  all its networks at once and takes the first answer. A rule of its DNS client
  (its name resolution policy, the table that `Get-DnsClientNrptRule` shows) names
  the device's resolver as the only one to ask, for every name. It goes when the
  device closes; one that a killed run left is taken away as the engine starts, and
  the registry forgets it with the next start of the system (it is volatile).
  To block port 53 on the other adapters instead costs 12 s for every name that
  does not exist, as they are still waited for (measured on Windows Server 2025).
  Up to core v0.107.0 the device's resolver was taken off its adapter as soon as it
  was set, so on Windows every name was asked of the network's own resolvers, in
  the clear.

  *Packets to and from the device* (implemented). The device's MTU is 1500,
  and it is to stay that: it is what applications see. The engine carries a
  datagram of any size whole, inside its connection to the server, so with an
  MTU of 8500 an application that looks for the largest datagram that gets
  through (RFC 8899) finds 8472 bytes, and the server has to send each of them
  on in six fragments. With 1500 it finds 1472, and nobody has to cut
  anything. Between the client and the server it makes no difference: what
  goes there is packets of the way's own, none of them a fragment.

  TCP alone goes to applications in packets over the MTU, up to eleven
  segments in one, where the device takes them (`netstack.LargeOutlet`): the
  kernel behind it puts their data together in any case, and a packet costs it
  and the engine about the same whatever is in it. Android's descriptor takes
  them, and is given up to 16000 bytes: with what the kernel puts around it
  that is one piece of memory of 16 KB, as the packets of VPN apps with an MTU
  of 8500 or 9000 need too, while the pieces of 64 and 128 KB for larger ones
  are not always there, and the write fails (ENOBUFS). The first large packet
  goes alone, and all of them once it was acknowledged. One that the device
  refuses goes out cut into segments, as all of them do to a device that takes
  none, and for a minute no other is tried; and after three that were lost, or
  once the kernel said of one that it was too big to be handed on (a phone that
  lets other devices through its tunnel), there are no more.

  What the stack sends is written to the device on the goroutine that sends it,
  with no queue between them. Of what applications send, all the packets that
  are waiting are taken at once, and the data of one connection, packet after
  packet, goes to the stack as one.

  A connection holds up to 256 KB each way, which is enough for gigabits a
  second within a machine and keeps an upload from looking finished long before
  it is; and neither a connection nor a flow of datagrams has a buffer of its own
  while nothing comes on it.

  *A port is free once its connection is over* (core v0.110.0). Where the far side
  ended a connection first, the stack kept its two addresses and ports for a minute
  after (TIME-WAIT), as a server does that may yet hear of it from across a network.
  An application that came from the same port to the same site again within that
  minute, as a system does that counts its ports up, was not answered at all: one
  page in three or four hundred waited for up to a minute, or for good. There is no
  network between an application and the device, so nothing is kept now. Of 4,000
  connections to one site, one after another, 37 had no answer within 3 s before, and
  none since, 422 of them from a port used within the last minute.

  *Flows of datagrams* (`internal/ingress`). As many are carried at once as leaves a
  quarter of the streams a server lets a session have for connections (768 of 1,024,
  core v0.110.0), and one more ends the one that was quiet for longest: until then it
  was 2,048, more than there are streams, and one over that was not answered, so that
  a browser that opened page after page found names unanswered for as long as those
  before it were quiet (a minute). One that asks for a name has room of its own, and
  is over a second after its last answer. Of 240 pages in two minutes, each in a
  browser started for it, 9 to 15 were slow or did not come, and now none or one; and
  where an application sent to 1,290 destinations within two seconds, as one for torrents
  does, no page came after it, and now all do.
- **SOCKS5** with `CONNECT` and `UDP ASSOCIATE` (implemented), and
  **HTTP CONNECT** (planned), for per-app use and for sharing over the LAN.
  With `UDP ASSOCIATE` every destination a client sends to gets a flow of its
  own through the tunnel, up to 64 at a time and closed after a minute of
  silence; answers come only from where datagrams were sent. Fragments are
  not supported.
- **LAN sharing** binds the proxy to a chosen address. It is off by default
  and requires a username and password (RFC 1929):
  `novra connect -listen 0.0.0.0:1080 -auth USER:PASSWORD`.

### 5.2 DNS inside the tunnel

With a tunnel device, every DNS query an application sends, whomever it is
sent to, over UDP or TCP, is answered by the engine's own resolver
(`internal/tundns`, implemented). A name is asked **through the active
chain**, at the resolvers of `tun.dns` — DNS over HTTPS at `1.1.1.1` and
`8.8.8.8` unless set otherwise; `tls://`, `tcp://` and `udp://` resolvers
work too, the last over the way's datagrams, and over TCP where it carries
none —
and the answer is remembered for as long as it allows, between five seconds
and five minutes. While the way in use rides on DNS, the two `tun.dns` comes
with are asked at their addresses over plain DNS on TCP instead: a TLS
handshake costs such a way some twenty queries (a hello with a post-quantum
key share is about 1.5 KB), and the first name after connecting waited for
it. A name then goes in the clear only from the server to the resolver.
Resolvers the user set are asked as set. No name is asked of the local network while connected.

The exception is the routing rules: a name they send directly is asked
where a direct connection would have asked, at the network's own resolvers,
so that a service inside the country gives the answer it gives there and is
found even while the tunnel is down; and a name they refuse does not exist.
A name is judged as a connection to it on port 443 would be. What goes directly has
its IPv6 addresses only while the device's network has IPv6 (§5.3, *A network
without IPv6*).

The network's own resolvers are asked over UDP, and again every second until
one answers. Asked once, a name whose packet was lost had no answer for the
10 s a query may take, since the query an application sends again waits for the
first. Where none of them has answered in 4 s, however many there are, or none
of them can, the name is asked through the tunnel as well, beside them, and the
first answer is taken; the log says so (`the network's own resolvers do not
answer`, once every 10 s). That there is no such name is taken from the
network's own alone: one that is only inside is not known through the tunnel. A
name for the tunnel never goes the other way.

They are the resolvers of the network the device is on as the name is asked
for: the system is asked which they are, once a second at the most. A phone
goes from Wi-Fi to its mobile network while the tunnel stays up, a laptop from
one Wi-Fi to another, and a router's program may start before its line is up.
Read once, as the tunnel device was opened, they stayed those of the network
before, which do not answer on another. The log says it when they change (`the
network's own resolvers are others now`). On macOS the system names the
device's own resolver alone while the device is up. There they are those someone
has set by hand on the network service the machine's traffic goes by, or else
those the network gave that service, which the system keeps apart (`scutil`).

The engine's own lookups — an endpoint or an API it needs in order to
connect — go to the network's resolvers too, the same way, never into the
device they are for.

A name not resolved, and a destination not reached, again and again, is
said in the log once at first and then once every 10 s with how many more
times it was so (`internal/logsum`; core v0.72.0): one line a name, one a
destination (its name and port where the application named one), not one
a query or a connection.

While no chain is up there is one line every 10 s for all of it, of the device and of the
proxies (core v0.108.0): how many names, how many destinations, and how often each port was
asked for. So it is with what else says the same again and again: a beginning written for a
network that was not answered towards several of a CDN's addresses has one line, with how
many; an error that was the same towards each of them is said once, with how many times; and
in a round of connecting after one in which nobody answered (§9.3, *A silent network*) the
lines of a try are left out unless somebody answers it, the round having one for all that
nobody did. The line that says that a chain is up names the mobile network's operator.

### 5.3 Router

The router (`internal/router`, implemented) sits between the ingress and the
chain and decides what happens to each destination an application asks for:
`tunnel` (through the chain), `direct` (from this device's own network) or
`block` (refused; a SOCKS5 client is told "not allowed by ruleset"). Novra is
for every country where the internet is censored, so nothing in it is about
one country: every country has its list, by its code, and rules are written
as Xray writes them, so that the routing people already have can be brought
over.

It decides by the `routing` section of the settings (§12):

```json
"routing": {
  "rules": [
    { "domain": ["geosite:category-ads-all"], "action": "block" },
    { "protocol": ["bittorrent"], "action": "direct" },
    { "domain": ["domain:work.example"], "outbound": "office" },
    { "ip": ["geoip:cn"], "network": "udp", "port": ["443"], "action": "direct" },
    { "list": ["work"], "port": ["22", "8000-8100"], "action": "direct" }
  ],
  "direct": ["cn", "private"],
  "lists": { "work": "/path/to/work.txt" },
  "default": "tunnel",
  "domain_strategy": "ip_if_non_match",
  "geo": { "site_url": "https://…/geosite.dat", "ip_url": "https://…/geoip.dat", "every_h": 24 }
}
```

- **Rules** are looked at in order and the first that fits decides. A rule
  fits a destination that is one of those it names — by `domain`,
  `domain_suffix` (the name and every name under it), `ip` or `list`; any
  destination if it names none — on one of its `port`s, over its `network`
  (`tcp` or `udp`), speaking one of its `protocol`s. What a rule does not
  say, it does not ask.
- **Names**, in `domain`, as Xray writes them: `full:a.example.com` (that
  name alone), `domain:example.com` (it and every name under it),
  `keyword:google` (every name holding it), `regexp:^cdn[0-9]+\.` (Go's
  regular expressions, which are Xray's), `dotless:nas` (every name holding it
  that has no dot), `geosite:TAG` with
  `@ATTR` or `@!ATTR` to keep the entries that have an attribute or not
  (`geosite:google@cn`), and `ext:FILE:TAG` for a list of one's own in
  Xray's format. A name with no prefix fits as it is, as `full:` does: Xray
  takes it for `keyword:`, and an imported routing is written out with the
  prefixes, so the difference never shows.
- **Addresses**, in `ip`: addresses and prefixes, `geoip:CC`, `geoip:private` and
  `ext:FILE:TAG`; with `!` before it (`!geoip:CC`, or `geoip:!CC`), every address
  that is not in it. Of several with `!` an address is in none; one that is in any
  other entry fits whatever they say.
- **Protocols**, in `protocol`: `tls`, `http` and `bittorrent` from the
  first bytes of a stream, `quic` and `bittorrent` (DHT, uTP, a tracker)
  from the first datagram of a flow. They are known where those bytes are
  read, behind the tunnel device; a client of the proxy says nothing of
  them, and a rule that asks for a protocol does not fit what it sends.
- **`outbound`** sends what a rule fits through the chain of another
  profile, by its ID, instead of the connected one's: an office through
  its own server, the rest through WARP. The rule's action is `tunnel`, or
  none. Every profile the rules name has to be there when connecting
  (`engine.Others` gathers them from the store). Its chain is built the
  first time something is sent through it, the way the connected profile's
  is — its chains raced, the one that connected last on this network
  first, resolvers and endpoints searched for, what connected remembered
  for that profile — and a connection waits for it at most 45 s. Once up it
  is checked like the connected one, and dropped when it stops carrying
  traffic, to be built again by the next connection through it; one that
  could not be built is not tried again for 30 s, and what the rules send
  through it meanwhile is refused at once. The status lists these chains
  (`others`: `idle`, `connecting`, `connected` or `failed`, with the chain
  and the error). The connected profile is never disturbed by them: when
  it is lost, the engine connects it again as before. A profile's chains
  and another's are not built at the same time, as no two races are
  (§9.3).
- **`direct`** names lists whose destinations are reached directly. It is the
  short way to write the rule most people want, and is looked at after the
  rules.
- **`default`** is what happens to what no rule fits: `tunnel` unless said
  otherwise. With `"default": "direct"` only what the rules name goes through
  the tunnel.
- **Lists.** Novra comes with one for every country, by its ISO 3166 code
  (`ir`, `cn`, `ru`, `tr`, `ae`, …; `iran` is still read as `ir`): the
  addresses registered there (`geoip:CC`), the names under its top-level
  domains, its internationalised ones included (`.ir` and `.ایران`, `.cn`
  and `.中国`, `.ru` and `.рф`), and, for the countries v2fly keeps one for,
  the names of its sites under other domains (`cn` for China,
  `category-ir` for Iran, `category-ru` for Russia: `baidu.com`,
  `digikala.com`, `vk.com`). Banks and public services refuse visitors from
  abroad, and reaching them directly is also faster. `private` holds what is
  not on the internet at all: this device, the local network (RFC 1918,
  6598, 3927, 4193, 4291), and the names `localhost`, `.local` and
  `.home.arpa`. A list of the user's own is a file: one name, address or
  prefix on a line, `#` for comments.
- **geosite and geoip** are read from Xray's files, `geosite.dat` and
  `geoip.dat` (`internal/geo`, read without a protobuf library). Novra
  comes with both, about 1.5 MB together (§16.1): v2fly's
  `domain-list-community`, 1,561 tags, and the addresses of 238 countries.
  `novra geo update` (`geo.update`) downloads newer ones — or others, such
  as those made for Iran or Russia, from `geo.site_url` and `geo.ip_url` —
  through the tunnel while it is up, and they take the place of those that
  come with Novra from the next connection on; with `geo.every_h` the engine
  downloads them that often, while connected. Each is read whole before it
  is put in place, and one that does not read is refused. Files for `ext:`
  are names in the same directory (`geo/` in the store), never paths: an
  engine that runs as root reads them for whoever wrote the rule.

With no rules everything goes through the tunnel, which is how a fresh
installation behaves: the domestic bypass is a choice, `novra settings set
routing.direct cn,private`. `novra route <host>` (`routing.check`) says what
the rules make of a destination without connecting anything.

**Xray routing is imported** (`router.FromXray`, `routing.import`, `novra
route import`): a whole Xray configuration, or its routing section. Each
outbound tag becomes an action: one the user maps to a profile sends what
its rules fit through that profile's chain; a `freedom` outbound, or a tag
named `direct`, is `direct`; `blackhole`, or `block`, is `block`; any other
is the tunnel. What no rule fits goes where Xray would send it, the first
outbound. Rules that ask what an app of Novra's cannot tell — `inboundTag`,
`source`, `user`, `attrs`, `process` — are left out, as are those after a rule
that fits everything; and a balancer is the tunnel. Each such difference is said
as a warning. A rule that asks for a name and an address together does so here
too (`domain_and_ip`; without it a rule for both fits either).

**A name is compared with names and an address with addresses**, unless
`domain_strategy` says otherwise. By default (`as_is`) nothing is looked up
to decide: a rule about addresses does not fit a destination given by name.
Looking the name up from here would tell the local network every name that
is asked for, and where names are answered falsely would decide by a false
answer. With `ip_if_non_match` a name no rule fits by name is looked up and
the rules asked about its addresses; with `ip_on_demand` it is looked up as
soon as a rule about addresses is reached. Either way it is looked up
**through the tunnel**, at the resolvers of `tun.dns`, never on the local
network, and what is found is kept for as long as its records allow,
between thirty seconds and five minutes. So a client that sends names
(`socks5h`) is routed by the names in the rules and lists, and one that
sends addresses by the addresses. An ingress that only ever sees addresses
(the tunnel device) reads the name from what the application sends first —
the server name of a TLS ClientHello or the `Host` of an HTTP request
(`router.Name`, implemented) — and a rule fits if it fits the address or
that name. With Encrypted ClientHello the name found is the one sent in the
clear, not the real one.

Over UDP the name is read from what begins a QUIC connection (core v0.95.0),
as the server reads it (**Names over QUIC**, among what the server does), so
that a site which browsers open over HTTP/3 goes where its name says. Before
that such a flow went by its address, port and protocol: with `default`
`direct`, a site meant for the tunnel left outside of it. Where no rule is for
a name nothing is read or held, and what begins no QUIC waits for nothing.

- A flow of QUIC that the rules refuse, or send to another profile that does
  not connect, stays refused for 30 seconds, and its application is told with
  every datagram, the first one too, by ICMP's port unreachable: browsers go
  on to TCP at once, and no later datagram gets through for want of the name
  (`ingress.Refused`).
- A connection that goes on in another flow, from another port or after a
  pause, gives no name there. It goes the way that connections of this device
  to the same address and port take, or took within the last five minutes
  (`router.Ways`, kept from one session to the next). Where some went one way
  and some another it is thrown away for as long, without a word, and the
  browser stays on the port it had; where none is known the address decides.

**False addresses** (`internal/engine/falseaddr.go`). Networks that hide
sites answer for their names with an address on the local network, and
applications keep it from before the tunnel was up; the rules would reach it
directly. A connection to such an address with a name the internet knows
elsewhere, as looked up through the tunnel, goes through the tunnel by its
name. From core v0.78.0 what was found is kept by network, for a day, and so
stands while a new connection answers no name yet. An address false for two
sites that share no address on the internet (two names of a server in the
house do) is false for every name on that network: nothing is looked up for
it any more, and datagrams to it are refused at once with ICMP's port
unreachable, so that what tries QUIC goes on to TCP, but for the ports of
what is asked of the local network itself (DHCP, SSDP, mDNS, NAT-PMP). Such
addresses are kept between runs, the names never.

Some VPNs answer for every name with an address they make up, in the blocks set
aside for measuring networks (198.18.0.0/15 and 2001:2::/48, where nothing on the
internet is), and applications keep those after that VPN is gone. From core
v0.85.0 a connection to one goes to the site by the name the application asks it
for, as the rules say of that name (it is looked for there whatever the rules
need); one that says none is refused at once, and so are datagrams, so that the
name is asked again. A rule of the user's that sends such addresses directly
stands, and the tunnel's device keeps its own (198.18.110.0/30).

**A network without IPv6** (`internal/engine/six.go`, core v0.109.0). The
tunnel's device takes IPv6 whatever the network under it has, since the server may
reach what that network does not. What the rules send directly goes out on that
network, though, and over IPv6 from one that has none it reaches nothing. With a
rule about names a connection is taken first and its destination reached once the
name was read, so that an application which tries IPv6 first had its connection
taken and then closed, and no reason to try IPv4: of sites that go directly and
have an IPv6 address no page came in Chrome, in Edge or by curl on Windows, in
Chrome on Linux, or in the WebView of an Android phone. So, while the network has
no IPv6:

- Such a name is answered to have no IPv6 address, whether it goes directly by
  its name, by one of those addresses or by default. What it was found to have is
  remembered as it is, and given again as soon as the device is on a network with
  IPv6. A name that goes through the tunnel has its own, and so has one on the
  local network.
- An application may have such an address all the same: from the network the
  device was on before, which the system remembers it from, or from a resolver of
  its own. The site is reached by the name it is asked for then, at its IPv4
  addresses one after another, each as the rules say of it.

The system is asked once a second at the most whether the network has IPv6: whether
a datagram socket beside the tunnel would go out from an address the internet knows.
Nothing is sent, so a network whose IPv6 is there and leads nowhere is not told from
one where it works.

**A server without IPv6** (`internal/engine/six.go`, core v0.110.0). What goes through
the tunnel is reached from the server, and not every server has IPv6, or one that
leads anywhere. The names an application asks for through the tunnel have their IPv6
addresses all the same, and with a rule about names its connection to one is taken
before anybody tried to reach it: then it was closed, and nothing told the
application to try IPv4. So:

- Where an IPv6 address is not reached through the tunnel, or not within 2 s, the site's
  IPv4 addresses are tried beside it, found by the name that was read, and whichever is
  there first is taken.
- The first time that is so, the engine looks through the tunnel whether the server
  reaches either of two public resolvers over IPv6. Where it reaches neither, but one of
  them over IPv4, names that go through the tunnel are answered to have no IPv6 address, as
  those that go directly are on a network without it; and an address an application kept is
  not tried any more, only the site's IPv4 ones. So it stays for ten minutes, or until there
  is a new session: then it is found out anew.

A page took 0.5 s from the first one on through a server without IPv6, where none came
before, in Chrome and Edge on Windows, in Chrome on Linux and by curl; through one whose
IPv6 leads nowhere 2.5 s for the first ones, and 0.5 from then on. Another exit than
Novra's own server (a SOCKS5 proxy, WARP) is looked at by itself.

What is reached directly does not wait for the tunnel: it works while the
engine is connecting or reconnecting. A name reached directly is looked up by
the system's resolver, as any direct connection is. Putting `private` in
`direct` on a proxy other devices can use lets them reach this device's own
services and its local network through it.

On Android the router will also match on the app (planned).

---

## 6. Carriers

### 6.1 `direct`

Plain UDP and TCP sockets (implemented): streams, and datagram sockets
connected to one destination. Loop prevention, needed once a TUN interface
exists:

- Linux: every socket the engine opens towards the network carries a mark
  while a device is up (`internal/sockmark`), and the routing rules send
  marked packets by the main table only (§5.1).

- Android: the app excludes itself from its own VPN
  (`addDisallowedApplication`), so the engine's sockets bypass the tunnel
  without per-socket `protect()` calls.
- Windows/macOS: bind to the physical interface (implemented, §5.1).

### 6.2 `dns`

A pool of recursive resolvers presented to the layer above as **one** virtual
`net.PacketConn`. The layer above never knows how many resolvers exist, or how
each one is reached.

A resolver is written as an address with an optional scheme:

| Resolver                                                                 | Transport                               |
|--------------------------------------------------------------------------|-----------------------------------------|
| `192.0.2.1`, `192.0.2.1:5353`, `udp://192.0.2.1`                         | DNS over UDP, port 53                   |
| `tcp://192.0.2.1`                                                        | DNS over TCP (RFC 7766), port 53        |
| `tls://192.0.2.1`, `tls://dns.example#192.0.2.1`                         | DNS over TLS (RFC 7858), port 853       |
| `https://192.0.2.1/dns-query`, `https://dns.example/dns-query#192.0.2.1` | DNS over HTTPS (RFC 8484), port 443     |

A resolver given by name carries its IP address after `#`, and the address is
all Novra connects to. **Novra never asks the system to look up a resolver's
name**: the answer could be forged, the question tells an observer what is
being set up, and a static binary on Android has nobody to ask. The name is
only what the certificate is checked against and what HTTP is told.

Over TLS and HTTPS, whoever sits between the device and the resolver no longer
sees the query names, only that encrypted DNS is in use. TCP helps where UDP
is throttled or dropped.

Implemented:

- **UDP: a fresh socket per query**, connected to the resolver, so the kernel
  drops datagrams from anyone else, and strict matching of the response to the
  query (ID and question); anything else on the socket is treated as forged and
  dropped.
- **TCP and TLS: a few persistent connections per resolver** (up to four), each
  with many queries under way and answers accepted in any order. Queries get
  message IDs of their own on the connection, so repeated IDs from above cannot
  be confused, and answers must still match the question. Connections idle
  for 30 s are closed, and so is one on which nothing at all has arrived
  since a query went over it two round trips and a second ago (2.5 to 4 s):
  after a change of network, or when a middlebox forgets it, a connection
  dies without anyone saying so. Every query on a connection that is lost is
  sent again at once on another, without waiting for the session above to
  send it again; when that one is lost too, or cannot be made, the pool sends
  it at once to a resolver of another service (core v0.70.0).
- **HTTPS: one POST per query over HTTP/2**, with the message ID zeroed as
  RFC 8484 asks, no `User-Agent`, and no proxy taken from the environment. A
  connection that went quiet for 10 s is checked with a ping.
- **Certificates** are verified against the resolver's name, or its IP address
  when it has no name, with the system's root certificates. For a resolver of
  one's own (implemented, `carrier.TLSOptions`): `"ca"` adds authorities in
  PEM to the system's, and `"pins"` (SHA-256 of a SubjectPublicKeyInfo, in
  hex) passes a resolver that presents a pinned key whatever signed it.
- **The ClientHello in pieces** (implemented, `internal/tlsfrag`): to `tls://`
  and `https://` resolvers it goes in TLS records of 8 to 64 bytes, the first
  ending inside the resolver's name, written 5 to 20 ms apart, unless
  `"fragment": false`; a censor that filters TLS by the name it reads from a
  connection's first bytes (`cloudflare-dns.com`, `dns.google`) does not find
  it. Scans and searches reach resolvers the same way.
- **Encrypted ClientHello** (implemented): `"ech": {"<name>": "<base64
  ECHConfigList>"}` makes the handshake with a resolver asked by that name
  with ECH: in the clear is the configuration's public name, the name and
  the rest of the ClientHello are inside. The configuration is what the
  name's DNS HTTPS record gives (`dig TYPE65 <name>`, its `ech=`); Novra does
  not look it up, which would ask the network's resolvers for the name.
- **A browser's TLS handshake.** A censor that cannot read a TLS connection can
  still tell clients apart by the ClientHello, and Go's own is rare enough to
  be singled out. Connections to `tls://` and `https://` resolvers imitate
  Chrome's handshake, or with `"fingerprint"` set, `firefox`, `safari`, or
  `go` for Go's own. Over HTTPS the browser's ALPN list is kept and HTTP/2 is
  required; over TLS only the ALPN list is changed, to `dot`, so that
  resolvers which insist on it keep working. What is inside the connection,
  such as HTTP/2 settings, is not imitated: only the resolver sees it.
- **Services** (core v0.70.0). A service is the operator behind resolvers,
  not an address: Google is 8.8.8.8, 8.8.4.4, their IPv6 twins and
  `dns.google` in every form; Cloudflare 1.1.1.1, 1.0.0.1 and
  `cloudflare-dns.com`; Quad9 9.9.9.9, 149.112.112.112 and `dns.quad9.net`;
  the network's own resolvers (the modem's, the operator's, any at a private
  address) are one, `local`; any other is one of its own, by its address
  (`carrier.ServiceOf`). A service limits a sender over all its addresses,
  and bans a sender for all of them, so the budget, bans and searches go by
  service; and the services are the carrier's, shared by every link it
  opens (a way made again beside the one in use is the same sender).
- **Health scoring.** Each resolver keeps a smoothed RTT and a smoothed loss
  rate; its score is `rtt × (1 + 4 × loss)`. The RTT is taken only from
  answers that carried the tunnel's packets: one that comes back at once
  with nothing in it (a resolver asked in a type too small for the packets
  the server sends this client) is not a fast resolver. Each query goes to the better of
  two randomly chosen usable resolvers ("power of two choices"), which favours
  good resolvers without putting all load on one; of one service's resolvers,
  the same way (a lossy UDP loses to the same service's TCP: tested). A
  score counts for as much more as its service was asked over about the last
  second, once over for half its budget (core v0.110.0): of two services one of
  which is a little quicker, that one had nearly every query until it dropped
  what was over its limit and that was known, seconds later, and then the
  other. Scores
  are comparable across transports: only the time to an answer counts. A
  query fanned out goes to as many services, not to one twice. A service
  silent for longer than 10 s is asked only when no other can be, or to
  explore: its round trip from before it fell silent would have it chosen
  over a resolver not yet asked (core v0.72.1).
- **Exploring.** One query in 32 goes to a resolver chosen without regard to
  its score, so that a resolver not tried yet, or one that looked bad a while
  ago, can prove better than the ones in use.
- **Budget per service.** Each service may be sent 50 queries a second at
  first, with bursts of two seconds' worth after a pause (enough for a
  handshake to go in one go); the budget grows by a fifth every 30 s in which
  it held queries back, and only then, up to 200 a second. On the DNS way the
  queries are the bandwidth: a ban is seen and backed away from (below), not
  kept off by a budget that is always low. A query no service has budget for
  waits for one, up to a second, and is made only then (core v0.110.0,
  `transport.LateWriter`, §7.2): what goes in it is what is wanted most at that
  moment, and where there is nothing to say any more none goes, and none of the
  budget is spent. `"rate_limit": N` fixes each service's budget at N instead.
- **Budget of all services together** (core v0.72.0). On many networks what
  limits the DNS way is the line, not one resolver: it lets so many of the
  device's queries a second through, to all services together, drops the
  rest, and blocks them all for minutes when asked too much for long. So
  the carrier also has one budget for all its services, shared by its
  links: 50 queries a second at first, with bursts of four seconds' worth
  (as two services' buckets were).
  While it holds queries back, after a measure of 10 s, it is tried a
  step higher (×1.25) for 4 s (core v0.74.0; 5 s in v0.73.0, 10 to 15 s
  before, which a line that blocks all when it had to drop queries in
  half the seconds of twenty blocked for), and set back, while that
  step's answers come (two round trips, 1 to 5 s), to the level of the
  last whole measure. If the share of the step's queries answered fell by
  no more than chance (three standard errors and a hundredth: a step a
  little over a line's limit that loses nothing else drops a few in every
  second, which a line that blocks on that blocks for) from that of the
  last whole measure, the step is kept and the next tried at once; if
  not, the line drops what is over its limit, and the budget goes back to
  0.9 of the answers a second over the share answered at that measure
  (under the line's limit), and no step is tried for 30 s. Held to the
  last step kept instead, as in v0.73.0, a step a little over the limit
  and kept by chance had the next one judged against a share already
  lowered, and the way back put over the limit: on a line that also lost
  2 % of queries at random, such a line blocked in 46 runs of 300 of a
  simulation, at 5 % in 295; now in none, at 10 % too. Two steps over the
  limit in a row take 8 seconds of twenty. A measure in which the
  queries did not fill the step says nothing, nor does one whose answers
  brought less than one of the tunnel's packets a second: an empty answer
  is no sign that the way works (core v0.75.0). Random loss takes as much of
  a higher step as of a lower, so it never takes the budget down from a
  step it kept; only a stall of the line does (below), one that began
  while the queries went at 0.8 of the budget or more over the last 10 s
  (a line asked well under it says nothing of the rate by stalling): it
  halves the budget, at most once in 10 s, to no less than 10 a second. A stall that
  lasts 45 s (the client gives its session's way up then; 25 s, both, until core
  v0.110.0) is the DNS way
  dying: the rate the queries were sent at just before it, if at least
  half the budget and at least 10 a second, is remembered for the network
  with the bans (key `*`), for 72 hours, and the budget starts at 0.7 of it
  there next time (logged: "starts under the rate the DNS way died at").
  Twins are sent only out of what is left over of it, as of a service's.
  *A step lower* (core v0.110.0). On a mobile line in Iran in January 2027 54
  queries were answered of 60 a second, and 70 of 115: each step lost a little
  more than the one before, none so much that it was told from chance, and the
  budget stood at 153, where two queries in five were lost. So where more than 15 %
  are lost over a whole measure, of 15 queries a second or more, a step lower (÷1.25) is tried for
  6 s. If a larger share is answered there, by more than chance, and at least
  0.8 as many answers come, it is kept, and the next lower tried at once. If not,
  the line loses them whatever it is asked, and the budget is as it was; the
  next such try is 30 s later, and twice as long after each in vain, up to five
  minutes. On such a line it goes to 40 to 70 now, where 4 to 17 % are lost; and
  where a third is lost whatever it is asked, it stays what it was.
  Tested in simulated time: under a line that passes 60 a second it
  settles between 0.6 and 1.2 of that and is never a fifth over it for
  20 s; under 30% loss with no limit it never falls from a step it kept.
  A fixed `rate_limit` turns it off.
- **Resolvers inside the country** (core v0.72.0). The network's own
  resolvers, as the system gives them, and those of the list of resolvers
  inside Iran (`internal/resolverlists`) are asked only while fewer than
  two services outside answer (not on a leave, a resolver not set aside,
  silent no longer than 10 s). Then they have the budget any service has
  (core v0.72.1): it grows while the answers grow, bans are seen and the
  rate of a ban kept, since where every service outside is cut they are
  the DNS way. A service with a resolver the system gives at a private
  or link-local address, the home's modem, starts at 5 queries a second
  and grows from there: filled, the modem fails the DNS of every device in
  the home. A resolver at a private address that the system does not give,
  such as a server on the same network, is in the `local` service but not
  inside the country.
- **Bans.** A service that answered before (core v0.88.0: one that never did on
  the network is closed there, not banned; its resolvers are set aside, and the
  others' budgets grow), has answered nothing for 10 s, with at least 5
  queries in a row unanswered (one asked little is not judged), while another
  service answers now (answered within 3 s, or one of its round trips, and
  not on a leave) and the line is not stalled, is taken to have banned the
  device. (Until v0.72.0 another having answered at any time in the silence
  was enough; with round trips of 3 s the line is seen to stall only after
  9 s, so a service whose silence began a little before the line's was
  banned in 49 of 100 runs of the bench.) It is left
  alone 5 minutes, then asked one query; unanswered, 10 minutes, then 30, and
  30 after that; its leaves start again from 5 after an hour unbanned. Its
  share is not handed to the others: while one service is banned, no budget
  grows. Its record type is not touched. The rate it was banned at (no more
  than its budget when its silence began) is remembered for the network
  (§9.1, `"bans"` on the carrier: `{"google": "12.0@1766190000"}`) unless
  it is under 10 a second, or the line was seen to stall from the ban's
  silence on (then it holds for that connection only), and its
  budget is held under half of it from then on, for 72 hours, with bursts of
  half a second's worth (two seconds' would let a second see the whole rate
  it banned at again). With the budget starting high, a first ban may be
  noted far above the service's limit, and half of it still be too much: a
  second ban is then noted lower (tested). Each ban is logged in one line:
  the service, the rate it was asked at, its budget then, and how many other
  services answered meanwhile.
- **A stalled line is not the resolvers.** When, of the services asked in the
  last 10 s and not banned, at least two and more than half have been asked
  without answering for 3 s (or three of their round trips), the line is
  stalled: a query that came to nothing while it was is counted against
  nothing (neither setting aside, nor ban, nor a try of a roomier type). When
  resolvers of most services, at least two, were set aside within 30 s (as
  when sending fails at once on a network that changed), they are all taken
  back once one answers.
- **Setting aside and probing.** A resolver that answered none of at least
  four queries in a row sent over 5 s (or two of its round trips) — no
  answer in `timeout_ms` (default 5000) — is set aside for 10 s, doubling up
  to 2 min each time a probe fails (not for queries that were already under
  way); four refused connections, failed handshakes or censor's answers in a
  row are enough on their own. (Until v0.72.0, four unanswered in a row:
  on a line that loses 30% either way that came every few seconds.) When
  the time is up it gets one probe query. If every resolver is set aside, the one whose time ends first
  is probed, so the tunnel never stalls on its own.
- **Fan-out.** With `fanout: N` every query goes to N resolvers at once.
  Duplicates are harmless because the session drops them; the fastest answer wins.
- **Twin queries** (core v0.71.0; `"twins"`: `auto`, the default, `off`,
  `always`). On a line that loses queries, each query also goes to a
  resolver of another service, out of what is left over of that service's
  budget (above half its bucket, and never while a query waits for
  budget): one asked in the same record type first, the best scored, then
  any other. They are on for a connection's first 30 queries where there
  are two services, when they cost a few dozen queries and connecting gains
  most from them; then on when at least 5% of the queries whose fate is
  known over the last 10 s were lost (of 30 at least), and off when fewer
  than 2.5% over 30 s were: soon on, late off. (At 5% loss each way, twins
  always on against off: echo p90 −39%, p50 −20%, 32 KiB −10%, way back
  after 30 s of silence −9%, for twice the queries; connecting the same,
  3% slower by the medians and 1% faster by the means, and its first 30
  queries go twice whatever the thresholds. On a line that loses nothing
  a connection sends about a tenth more queries in the bench, for those
  30. Measured 2026-12-20; v0.71.0 had 10% and 5%.) Each query of a
  pair counts for itself, so that twins, which hide loss from the session,
  do not hide it from the count. While they are on, the wire marks its
  queries (§7.2). The server answers a copy of a query that comes while it
  waits with the same answer (a resolver asking again is answered so too),
  and keeps the answers of marked queries for 15 s for the copy that comes
  late, within `twin_memory_mb` (§13); a twin asked in a smaller type gets
  what of the answer fits, and when nothing does, waits for data that fits
  it, as a query of its own. The client takes each packet once: it tells
  the answers to a query and its twin by the query's name, and a packet
  sent again alike, in the answer to another query, is taken again.
- At most 256 queries are in flight; beyond that, queries are dropped like
  packets on a full link and the session sends again what was in them.
- **What it says in the log** (core v0.72.0). Every 30 s, one line of the
  DNS way: queries sent, answers, how many of those had nothing in them (core
  v0.110.0), queries lost, the rate sent over the last
  10 s, the budget of all services, and whether twins are on. Resolvers set
  aside and answering again are said as one line every 5 s, with how many
  of each and up to six of their names, not one line each. When the KCP
  connection of a DNS way closes, the client says so in one line with its
  conv and how long it lived, so that packets a server later sees for that
  conv can be matched to a connection the client let go.
- **Cut-short answers.** An answer over UDP with the TC bit (the resolver
  took less than the answer needs) is asked again of the same resolver over
  TCP (RFC 7766).
- **Record types** (wire `"record": "auto"`). Each resolver is asked in the
  roomiest of TXT, AAAA and A that it lets through. Silence alone never
  lowers its type: after three queries in a row unanswered in its type
  (twelve for a type it has already carried, since a lossy network loses a
  few in a row by chance), it is asked two queries of no session at once,
  which the wire makes (polls under a client ID of no session; out of its
  service's budget where that has room, and one such look at a resolver
  at most every 5 s whether it has or not): one in A,
  the least roomy, one in its own type. Only if the first is answered and
  the second is not is its type what is not let through, and it is asked
  in the next; if both are answered the losses were chance, and if neither
  is, the resolver, or the line, is silent: its type stays. Being of no
  session, they touch no packet of the tunnel, nor the size the server
  makes the session's packets by. One answer without the tunnel's records
  (a censor's answer) in a type it has never carried moves it at once.
  The roomier type is tried again once it has given 20 answers in its own,
  not necessarily in a row, with three queries of no session in that type;
  one answer is enough to go back, and when none comes, twice as many
  answers are waited for before the next try, up to 80. A resolver that
  was carrying its type and is then silent in it for 2 s (or three of its
  round trips) over at least four queries is looked into at once, asked
  twice in A and three times in its own (up to eight on a line that loses
  many, so that one look in a hundred is lost whole), its own waited for a second more
  (or as long again) once A is answered; with it up to five others asked
  in the same type and as long unheard in it, whether asked or not, since
  where the network stopped a type for one it did for them; and for a
  minute after, one each half second of those in it not heard in it since
  (core v0.75.0:
  until then twelve queries had to come to nothing first, and the second
  resolver of two was found out 9 s after the first). A link opened later
  starts each resolver in the type those before it learned. Before the
  server
  has answered, the client asks in the least roomy type of the usable
  resolvers, and starts again under a new client ID if that changes, so
  that the server sizes its packets for every resolver. `"records"` on the
  carrier says where each resolver starts (`{"8.8.8.8:53": "aaaa"}`); the
  engine remembers it per network (§9.1).
- **Added and left out while running.** Resolvers are added to the links open
  (and those opened later) as they run, and left out of them, from the
  settings (`dns_tunnel`) and from searches the engine makes while resolvers
  of fewer than three services answer for a chain (§9.1).
- **The tunnel's server itself** (core v0.88.0, `carrier/itself.go`). The server
  answers on port 53 like any other; where a network lets a query go to it, no
  resolver is needed between, with its limits and its bans, or closed. The link's
  DNS way says where that is, and the carrier (`"itself"`: the address, the names,
  what is known of it on this network) asks it beside the resolvers, in the same
  session.
  - *In the link* it stands among the record types of resolvers, as one that is
    none of the way's: `"records": {"203.0.113.5": "txt"}`, or with names of the
    owner's `{"https://203.0.113.5/a.example,b.example": "txt"}`. Every core from
    v0.35 on reads that and leaves it, where an option of its own would lose them
    the way. It is no part of the way's identity (`Chain.Digest`).
  - *Names.* The queries go under names of other sites', by default those of
    `hellos/initial.json` (`dns`), not under the tunnel's zone: nobody between sees
    the zone, and an operator that takes port 53 to a resolver of its own is found
    out, since that answers without the tunnel. A query is the same query under any
    of them: its labels before the zone, which carry a nonce, are what the server
    knows it by. Once the server itself answered, the queries are marked as ones that
    may come twice, for which it keeps its answers (twins, above). Before that they
    are not: where port 53 is closed the server would have two copies of each segment
    wait for nothing, and the first 8 s of a download brought 30 KB/s instead of 43.
  - *While it is not known* (from the first query on) each query goes to the
    resolvers as ever, and to the server too, over UDP under two names; over TCP as
    well once a second has gone by without an answer, or at once where UDP is
    refused or another answers. Nothing waits for it, and no more than 16 are out.
    An answer without the tunnel is waited past, as a forged one may come before
    the genuine. After 4 s it is given up.
  - *Once it answers* the queries go there, and to a resolver one every 2 s, then
    every 10 s, so that these stay known. How many are out at once is found from
    what the line brings (`carrier/window.go`), not from a budget. It doubles from
    16 each round trip while more is answered each time and the answers do not come
    to wait. Then it stays for some round trips, and is a quarter wider on trial: if
    more comes, that is kept and more tried at once; if not, it is as it was, and
    the next trial is later, after 4 round trips to 32. Where queries are lost, one
    with fewer goes before each: if as much comes, the rest were lost for being too
    many, as on a line that drops what is over so many a second. So neither chance
    loss nor a phone's uneven line holds it back: a window of what came within the
    least round trip, as was tried first, found 33 answers a second on a simulated
    line of 80 ms, 40 ms later on average, that carries 500, and this one 430.
    Where all the answers of two round trips wait 100 ms or more, or more is lost
    than is usual there, it goes back to what came.
  - *What is lost* there is asked again: the server has the answer still, if it was
    that which was lost. A query is lost if the answer to a later one over the same
    socket came a quarter of a round trip before (over another socket, whose way may
    be another, a whole one), told only by answers to queries asked once: an answer
    to one asked twice may be to the first, and taken for the second would have all
    those asked in between asked again, and their answers the next ones, and so on
    (seen in the laboratory: 436 of 725 queries in a quarter of a second). Where the
    answer to one asked again comes sooner than any can, it was only late, and from
    then on it is waited longer. With all those out lost no answer tells it: once it
    was quiet for longer than an answer takes, one more is asked, window or not.
  - UDP sockets are used for 64 queries each, three at a time: one for each query
    would fill a home router's table within a minute, and what an operator allows one
    subscriber; so each is kept for 2 s at least, however much is asked. One over which
    four in a row were lost is left at once, for networks that stop a port after so many
    packets.
  - *When it falls silent* (nothing for two round trips and 0.3 s, though newer
    queries went out) what it left unanswered goes to the resolvers at once, to
    which the server gives the answers it had; the queries go both ways, and to it
    over new sockets and TCP. After 3 s it is left, and asked again after 3 s, 5,
    10, 30, and so on up to half an hour.
- **Cover traffic** (optional). `"cover": {"every_ms": 5000, "names": [...]}`
  sends ordinary lookups (`A`, `AAAA` or `HTTPS`) of common names at random
  intervals to the resolvers in use, so that tunnel queries are not all they,
  and anyone watching, see from the device. Without `names`, a built-in list
  of connectivity checks and large services is used; a profile for one
  country does better with names popular there. Cover lookups are shaped like
  tunnel queries, count against the rate limit, and their answers are thrown
  away without touching the score. This thins the tunnel's share of the
  traffic; it does not hide a tunnel from someone counting unique names under
  one zone.

Planned:

- A private certificate authority or a pinned key for self-hosted TLS and
  HTTPS fronts.

Spreading load here, below the session, replaces multipath QUIC.

---

## 7. DNS wire protocol

All profiles share the same skeleton:

- **Upstream** (client → server): data is encoded into the QNAME under the
  tunnel zone, e.g. `<data>.t.example.com`: a mark, one of `0`, `1`, `8` and `9`
  drawn at random, then five bits a character, as base32 has them, in the
  alphabet `0123456789abcdefghjkmnpqrstvwxyz`, lowercase, without padding.
- **Downstream** (server → client): data is carried in the answer section of
  the response to that query.
- Every response must answer a query, so the client sends **polls** (queries
  with no payload) to give the server chances to send. The poll rate adapts:
  fast right after traffic, backing off exponentially when idle.
- EDNS(0) is always sent with a UDP payload size of 1232 bytes by default.
- The upstream MTU is computed from the zone length and the QNAME limits; a
  profile that leaves less than 50 bytes per query is rejected.

### 7.1 Profiles

The wire profile is `native`, Novra's own (below). Until 2026-12-10 there was
also `compat`, byte-compatible with dnstt; it was removed with every other
part of dnstt compatibility (§8.5), and a link that names it is turned down
with a word to ask the server for a new one.

**Stealth names.** The server joins the labels of a name before decoding, so
how data is laid out in a name is the client's choice alone. With
`"stealth": true` on the wire stage, the client uses that freedom to look
less like a tunnel:

| Names         | Bytes per query | Longest name under `t.example.com` | Labels                    | Upstream packet |
|---------------|-----------------|------------------------------------|---------------------------|-----------------|
| full          | 146             | 252                                | 63 characters             | 137             |
| stealth       | 64              | 128                                | 10 to 30, new for each    | 55              |

Fixed 63-character labels and names of the full length are what rules against
DNS tunnels look for first. The price is upstream capacity: downloads are
hardly affected, uploads are several times slower. The server needs no setting
and no update. More resolvers accept the shorter names, and the scanner probes
with the longest name of the shape in use (§9.1).

**The letters of names** (core v0.97.0). Names were RFC 4648 base32 before, a-z and 2-7
alone, and a filter in Iran stops DNS over UDP by that: forty queries over one socket had
11 to 31 answers from four resolvers abroad, and then none came over that socket any more;
the same queries with `0`, `1`, `8` and `9` among their letters had all of them, 100 of 100
too. Labels of random lengths did not help, so stealth names were not enough. Queries to
a resolver over UDP go from a socket each, which this rule does not reach; those to the
server itself do not (§6.2). The alphabet has all ten digits, and the mark before the
data has one of those four in every name, the shortest too: a query with nothing in it is
13 characters. It takes a byte from what a query carries at most. The server skips it, and
knows the copies of one query by their names, so it is drawn once, as the name is made, and
stays in every copy (`Rename`). A name without it, such as an older client's, is no
tunnel's name to the server, and the other way about: client and server are updated
together. `TestNamesAreNotBase32` has the filter's rule as a laboratory of others' found it:
a name is taken for base32 where it has a label of 16 characters or more, and all such
labels are a-z and 2-7 alone. In the full shape none is; in the stealth shape, where the
label with the mark may be shorter, 3 in 1,000 are, and a socket is stopped by more than
16 of its last 32.

Measured with that filter in a laboratory, over a line of 12 Mbit/s down and 3 up, 140 ms
there and back and 0.2 % lost, in KB a second, the middle of 5 to 6 runs of each by turns:

| | v0.95.0 | with the filter | v0.97.0 | with the filter |
|---|---|---|---|---|
| the server itself alone, over UDP; each socket counted: down | 724 | 712, once 510 | 707 | 692 |
| up | 104 | 1.2 | 103 | 106 |
| two resolvers alone, over UDP; all queries counted together: down | 50 | not connected in 90 s | 51 | 52 |
| up | 6.9 | | 6.9 | 6.8 |
| all open: down | 698 | | 700 | |
| up | 104 | | 104 | |

A connection is made in a second with both.

### 7.2 `native` framing

Upstream payload before it is written into a name:

```
 0        1                                   5                 7
 +--------+--------+--------+--------+--------+--------+--------+---- ... ----+
 | hdr    | client id (4)                     | nonce (2)       | frames      |
 +--------+--------+--------+--------+--------+--------+--------+---- ... ----+

 hdr:    3 bits version (=2), 4 bits zero, 1 bit twin
 frames: repeated { uvarint length, bytes }; none at all is a poll
```

Downstream payload: repeated `{ uvarint length, bytes }`.

- The client ID is random per session and only routes packets on the server;
  it is not an identity. Four bytes: with a thousand clients on a server, a
  new one takes the ID of another about once in four million connections.
- The nonce makes every QNAME unique so recursive resolvers never answer from
  cache, and a server tells a query sent again from another one: it is a
  count through a keyed permutation, so no two of 65536 queries in a row
  share it.
- The twin bit marks a query that may come twice, through the resolvers of
  two services (§6.2); the server keeps its answer for the copy that comes
  late.
- A query of another version, such as an older client's (version 1, with a
  client ID of two bytes), is a name that is no tunnel's: NXDOMAIN in TXT,
  no data in A and AAAA, nothing delivered. Client and server are updated
  together.
- A query carries as many waiting packets as fit, not just one.
- **A packet is made as its query, or its answer, goes** (core v0.110.0). The link
  has what goes from the session itself (`transport.Source`, `Drawer` and
  `DrawerFor`): the client once the resolvers' budgets let the next query go, the
  server once there is something for the client whose query it has. Nothing waits
  between the two, so no acknowledgement is old when it goes, what was lost goes
  ahead of what is new, and whose turn it is among the streams (§8.5) is decided
  as late as can be. Until then KCP wrote its packets into a queue at either end,
  which the wire read to tell copies, acknowledgements and order apart
  (v0.73.0 to v0.109.0): with 2.5 KB a second, up to 47 KB waited at a phone in the
  blackout of January 2027, and 80 KB at the server, half a minute of each.
- An answer is filled with whatever is to go now and has room in it. What goes
  in a query, or an answer, that goes anyway, a poll or one held for its second,
  may be what need not go yet: acknowledgements, and what may have been lost (§8.1).
- Labels are 63 characters, or irregular with stealth names (§7.1).
- With a zone like `t.example.com` a query carries 146 bytes, so the upstream
  packet size is 137. A response carries up to 932 bytes of downstream
  packets.

**Record types.** The client chooses the type of record its answers come in by
the type of its queries (`"record"` on the wire stage), and the server answers
in kind without any setting:

| Record | Packets per response | Why                                                         |
|--------|----------------------|-------------------------------------------------------------|
| `txt`  | 932 bytes            | The most room. Default.                                     |
| `aaaa` | 458 bytes            | Gets through resolvers that block or throttle TXT, which is also what rules against tunnels look at first; every device asks for AAAA all the time. |
| `a`    | 173 bytes            | Gets through where only addresses do: the type every device asks for most. A fifth of TXT. |
| `auto` | as each resolver lets through | Each resolver asked in the roomiest of the three it carries (§6.2). The app's default. |

An AAAA record carries data as an address: a lead byte (`26`) that keeps it in
global unicast space, where no resolver filters it out as private; the
position of the record among its siblings, because resolvers reorder record
sets and drop duplicates; and 14 bytes of data. The data of all records in
order is a two-byte length, the payload, and zero padding. A set with a record
missing, doubled or foreign is refused. Because clients of both kinds share a
server, the largest downstream packet is decided per client.

An A record carries data the same way in four bytes: a lead byte of 11 plus
its position (so 11 to 99, all public unicast), and three bytes of data. A
set of up to 89 records holds a two-byte length and the payload. A packet
that is to go again, and does not fit the answer the server is building, waits
for one with room for it, and what does fit goes past it, so that clients whose
resolvers ask in different types are served by each as far as it can be, and a
client none of whose resolvers carries the larger type any more still gets its
acknowledgements. What is new is made to fit (core v0.110.0).

`NULL` and `CNAME` are not planned for now: `NULL` is rarer in real traffic
than TXT, and `CNAME` answers make resolvers chase the target.

### 7.3 Answering like an ordinary server

The server only ever answers like an authoritative server would:

| Query                                         | Answer                      |
|-----------------------------------------------|-----------------------------|
| outside the zone                              | `REFUSED`                   |
| a tunnel query under a name the server is asked itself under (§6.2) | as one in the zone |
| inside the zone, type other than TXT, AAAA and A, or apex | `NOERROR`, no data |
| TXT that does not decode as tunnel traffic    | `NXDOMAIN`                  |
| AAAA or A that does not decode as tunnel traffic | `NOERROR`, no data       |
| tunnel query over UDP, requester takes < 1232 bytes | truncated (`TC`), no data |
| tunnel query                                  | `NOERROR` with TXT, AAAA or A records, as asked |

Answering "no data" rather than `NXDOMAIN` for other types matters: resolvers
that minimise query names (RFC 9156) first ask for the shorter names, and an
`NXDOMAIN` there would stop them from ever sending the tunnel query. For
the same reason an AAAA name that does not decode has no data instead of not
existing: address types are what minimising resolvers ask with.

The server answers on UDP and on TCP (RFC 7766). On TCP, many queries may be
under way on one connection and each is answered when it is ready, in any
order; connections are closed after 30 s without a query. A tunnel query over
UDP from a requester that cannot take a full answer — no EDNS(0), or a small
payload size — is answered truncated and otherwise ignored, so that the
requester repeats it over TCP, where the size it advertised does not matter.
(A server set up without TCP answers `FORMERR` instead.)

A tunnel query waits up to one second for downstream data, but a newer one of the
same client ends the wait, after 10 ms at the least, so answers keep flowing and
each client has one query waiting by which what comes for it goes at once. (Until
core v0.110.0 any client's query ended every other's wait, with nothing in the
answer: with many on a server hardly one was there when something came.) Each
response that carried data lets
the client send one more query at once, and one that came back at least
three fifths full two more (up to 64 owed), so the number of queries in
flight grows with the download rate. A response that comes back empty drops
the queries still owed: the server had nothing waiting, and paced by the
resolvers' budgets they would go back and forth empty for seconds. With
nothing to send, the client polls after half a second, then at least once a
second, so that what the server holds comes within one and a line back from
a silence is seen within one.

### 7.4 Why not Slipstream's format

Slipstream gets its speed from multipath QUIC inside a patched picoquic (C).
Neither quic-go nor any pure-Go stack offers that, so Novra does not promise
interoperability with Slipstream servers. Instead the DNS carrier spreads
packets across resolvers itself (§6.2), under the `noise-kcp` session.

---

## 8. Sessions and exits

### 8.1 `noise-kcp` session

- **Noise**: the client knows the server's static public key from the
  profile, so active probers cannot complete a handshake. With the user's
  key in the link (`user_key`), `Noise_IK_25519_ChaChaPoly_BLAKE2s` with the
  prologue `novra/2`, so the server knows the user (§8.5); without one, as
  in links made before users existed, `Noise_NK_25519_ChaChaPoly_BLAKE2s`
  with `novra/1`. What comes after the handshake is sealed with AES-256-GCM where
  both ends' processors do that themselves (core v0.105.0, "What a phone costs a
  server", §8.5).
- **KCP on the wire, for reliability, and its own way of sending** (core v0.110.0,
  `internal/arq`; the library kcp-go until then). Either end may be an older one.
  When something goes, and goes again, is decided for a link that takes a packet now and
  then (§7.2) and loses many:
  - *Each time that a segment goes has a number of its own*, in the field that KCP
    has the time in and that its acknowledgement brings back. So it is known which
    time it was that came, how long that took, and what went later and came before it.
  - *Lost* is a segment once two that went later came, and it takes longer than
    nearly all do (95 of 100 of the last 64, and 20 ms more: resolvers bring packets
    in another order all the time); or else once it has taken longer than any should, which is never more than 3 s. It
    goes again with the next packet, ahead of what is new. That time does not double: what is sent
    is bounded by the queries there are. (kcp-go doubled it, to 60 s: of what the
    line lost again and again, in a silence above all, everything else waited behind one packet.)
  - *A packet that goes anyway*, in a poll or an answer held for its second, with
    nothing new to say, has the oldest segment that is not known to have come.
  - *Acknowledgements* go with data once they waited 50 ms, or alone after 100. Between
    two ends of today one says what came in a map, a bit for each segment after the
    next that is wanted; an older end skips that, and has one for each from this.
  - *What was written and has not gone* is to be gone in a quarter of a second: 512
    bytes, or two packets, at the least, 64 KB at the most, and the session keeps as
    much waiting again (§8.5, *Streams take turns over DNS*). Where the link could
    have taken more it is more.
  - 1024 segments may be under way, or the 256 that an older end takes.

  In the laboratory (branch `lab`, `lab/blackout`; January 2027), a user who chats as
  Telegram does, with programs that open connections and two downloads, or a photo
  sent, beside: how many messages were answered in 5 s, how many connections, each
  over TLS, in 15 s, and the downloads' or the photo's KB a second; three runs of four
  minutes each:

  | only DNS, and | v0.109.0 | v0.110.0 |
  |---|---|---|
  | addresses (A) are all that is answered, 35 a second by each of two resolvers; downloads | 3 %, 0 %, 3.5 | 100 %, 100 %, 4.0 |
  | A alone, 65 a second over the line; downloads | 3 %, 0 %, 6.2 | 100 %, 100 %, 6.2 |
  | A alone, half lost of what is over 43 a second; downloads | 6 %, 0 %, 5.6 | 100 %, 100 %, 5.9 |
  | the same with TXT; downloads | 14 %, 3 %, 22.5 | 100 %, 100 %, 45.9 |
  | the same with A; a photo | 3 %, 0 %, 4.0 | 94 %, 100 %, 5.3 |
  | 20 to 100 a second, another number every 6 s; downloads | 17 %, 6 %, 18.3 | 100 %, 100 %, 34.3 |
  | 30 % lost each way; downloads | 6 %, 0 %, 11.6 | 100 %, 100 %, 34.8 |
  | nobody answers for 16, 30 and 15 s, 10 % lost; a photo | 8 %, 0 %, 1.9 | 78 %, 82 %, 2.6 |
  | 25 a second by each of two resolvers; a photo | 3 %, 0 %, 2.3 | 100 %, 98 %, 2.7 |
  | nothing for 10 s after more than 20 a second; a photo | 0 %, 0 %, 0.6 | 58 %, 72 %, 0.8 |
  | nothing in the way; a photo | 57 %, 52 %, 15.9 | 97 %, 100 %, 18.4 |
  | nothing in the way; downloads | 97 %, 97 %, 94.7 | 100 %, 100 %, 158 |

  A phone of before with a server of v0.110.0 has 100 % and 100 % on the second of
  these, 75 and 76 on the third, 67 and 74 where the line moves, 8 and 29 on the first, and
  sends files no better than it did, as they wait in the phone. Asked itself (§6.2), at 140 ms and 12 Mbit/s, the server
  brings 1,120 KB a second for 750, and at 250 ms with 2 % lost 750 for 360.

- **Forward error correction: measured, and not built** (2026-12-11).
  KCP's Reed-Solomon FEC (10 data and 3 parity packets, and 5 and 2), on a
  stand-in link of 300 packets a second each way, 150 to 350 ms, against
  none: with AAAA-sized packets, 14 % slower without loss, 10 % faster at
  5 % loss and 36 % at 15 %; with A-sized packets, 17 to 22 % slower up to
  5 % loss and 10 % faster at 15 %. Each parity packet costs a query, which
  is what a resolver limits, and the gain is only at heavy loss with large
  packets; both ends would have to agree on it. Not worth it for now.
- **smux** multiplexes many streams over one session.
- The same Noise and smux, without KCP, run inside TLS in the `tls` session
  (§8.5); everything above them, the exits below included, is the same.
- The session offers raw streams to the server (`CapTunnel`). What a stream
  means is up to the exit above it:
  - **`relay`** starts each stream with a request (version, command, address)
    and waits for a one-byte reply code; the codes are SOCKS5's, so a local
    SOCKS5 client sees the server's real error.
    - Command 3 makes the stream a TCP connection to the address, carried in
      frames (two-byte length, then that many bytes) both ways. A frame of
      length zero says that its sender has finished sending, as TCP's FIN
      does: the other side is told (the server half-closes its connection
      to the destination, the client its connection to the application),
      may go on sending, and is still heard. The stream is closed once both
      sides have finished. A stream that ends before the side at its far
      end has finished was broken off: the connection behind it failed, or
      the tunnel did. That is passed on as a failure, a TCP reset where the
      connection is TCP, so that a download cut short is not taken for a
      whole one. This is what the client asks for (since v0.18.0). A
      destination now sees the end of a request as it would without the
      tunnel: one that answers nothing to a request whose sender ended its
      side at once (example.com's servers, seen from a build machine with no
      tunnel at all) answers nothing through it either, where before the
      tunnel kept the end from it.
    - Command 1 makes the stream a TCP connection carried as it is. A server
      older than command 3 answers command 3 with "command not supported";
      the client then asks that server with command 1 from then on, and
      says so once in its log.
    - Command 2 makes the stream carry datagrams to and from the address,
      each with a two-byte length in front: the server opens a UDP socket
      connected to that one destination, under the same policy as TCP, and
      closes it after two minutes of silence. So the exit offers datagrams
      (`CapDatagram`) as well as streams.
  - **`socks5`** speaks SOCKS5 over the stream, for servers that pipe every
    stream to a SOCKS5 proxy.
  - Command 4 asks for the user's own account (§8.5) instead of a
    connection; it names a placeholder address (`0.0.0.0:1`), and the reply
    is followed by the account as JSON with a two-byte length in front.
  - Command 5 tells the server how the client's ways did when it connected
    (§8.5): the request, with the placeholder address, is followed by the
    report as JSON with a two-byte length in front, and the reply says it
    was taken. A server older than it answers "command not supported", and
    the client tells it nothing more.
  - Command 6 asks how the server's ways did for the clients that told it,
    by network (§8.5, hints): the reply is followed by the hints as JSON
    with a two-byte length in front.
  - Command 8 asks for the user's ways as they are now (§8.5, the ways
    given again): the request is followed by a tag of those the client has,
    its length in one byte in front, and the reply by the user's link, its
    length in two, 0 where the tag is that of the ways they are now.
- A raw stream cannot say "nothing more from here" and stay open for the
  answer: smux ends a stream in both directions at once. Where a connection
  is carried raw (command 1, or the `socks5` exit) and the application has
  finished sending and waits for its answer, the client leaves the stream as
  it is and waits for the answer, for as long as it keeps coming and through
  two minutes of silence. The destination is not told that the application
  finished; when the destination finishes, the server ends the stream,
  which is how the client learns that the answer is complete. Exits with a
  network stack of their own (the WARP exits) carry the end of sending as
  TCP does.

### 8.2 `quic` session: measured, and set aside

A session of QUIC (quic-go) over the DNS link was planned, for streams that
do not hold each other up after a loss, an end of sending per stream, and
datagrams. It was measured before it was built (2026-12-09), and is not
built:

- QUIC sends packets of at least 1200 bytes; quic-go refuses anything less.
  A DNS query carries 138 bytes upstream (55 with stealth names) and an
  answer 932 (458 in AAAA records). So every packet has to be cut into 9 to
  23 pieces upstream and 2 or 3 downstream, and the loss of one piece is the
  loss of the packet.
- quic-go's congestion control takes every loss for congestion, while losses
  on a DNS path are mostly not. (It could not be changed then; since core
  v0.102.0 it can, §8.5.)

Measured on one machine, QUIC over the real DNS wire and carrier, its
packets cut into pieces that fit, against `noise-kcp` on the same path (30 ms
delay, 5 % loss, two runs):

| | `noise-kcp` | `quic` |
|---|---|---|
| download 256 KiB | 1.7–2.1 s | 4.4–5.8 s |
| 8 downloads of 32 KiB at once | 1.1–1.8 s | 5.6–6.8 s |
| upload 32 KiB, stealth names | 1.8 s | 19–85 s |

Without loss the two were close, `noise-kcp` a little ahead. The end of
sending was the one thing QUIC had that the relay did not; the relay now
carries it (command 3, §8.1).

### 8.3 Server modes: `relay` and `pipe`

- **relay**: the server reads the relay request and opens the TCP connection.
  By default only public addresses are allowed (no loopback, private,
  link-local or shared address space, so clients cannot reach the server's own
  network); any port is allowed unless `-allow-ports` lists some. With
  `allow_private` those are allowed as well, where no rule of the routing blocks them
  (§8.5, "What is not on the internet").
- **pipe**: every stream is forwarded, untouched, to one fixed upstream
  address. Point it at a SOCKS5 proxy for clients with the `socks5` exit, or at a
  Cloudflare MASQUE edge to make the server a dumb pipe that carries only TLS
  it cannot read, never exits traffic with its own IP, and cannot be abused as
  an open proxy. That is **WARP over DNS** with a WARP exit sitting directly on
  the tunnel; with a relay server it is `warp-masque ─ relay ─ noise-kcp ─ …`.

### 8.4 WARP exits

- **Registration** (implemented). `novra warp register` creates a device
  with the WARP API and prints a link that holds it, so it is registered once
  (registration is rate limited). With `-over LINK` the registration goes
  through the tunnel of another link and the new link puts WARP on top of it.
- **One device, every exit** (implemented). Cloudflare knows a device by one
  key at a time, its WireGuard key or its MASQUE key. The link has a chain
  for each exit, in the order `warp-wg`, `warp-masque`, `warp-masque-h2`
  (`warp-wg` last with `-masque`), and each exit carries the device's ID and
  token. An exit that finds the device on the other key asks the API to
  bring it over: `warp-wg` when no handshake comes, the MASQUE exits when
  the endpoint turns them down. A link keeps no state, so it learns where
  the device is by trying; `novra warp prefer` puts the chain that works on
  a network in front.
- **`warp-masque`.** WARP's variant of CONNECT-IP (RFC 9484) to the
  Cloudflare edge.
  - over HTTP/3 with HTTP Datagrams (RFC 9297) (implemented), when the chain
    below offers `CapDatagram`. QUIC is
    quic-go's. The HTTP/3 on top is Novra's own (`internal/masque`): one
    control stream, one request, its answer and the capsules after it. An
    HTTP/3 client cannot be used, because WARP's endpoints do not announce
    extended CONNECT and such a client then refuses to ask. The endpoint is
    known by its key, which is pinned; a lost tunnel is opened again; and
    a tunnel that came up is filled, or a question put to a resolver inside
    it, because an endpoint can accept a tunnel and carry nothing. The flow
    begins as a call does unless the `noise` option says otherwise.
  - over HTTP/2, as the exit `warp-masque-h2` (implemented), which needs only
    `CapStream` from the chain below: TLS on a stream, one plain CONNECT
    request, and the packets as DATAGRAM capsules (RFC 9297) in the bodies of
    the request and its answer. The HTTP/2 is a library's; the ClientHello is
    Chrome's (utls), whole, with whatever server name the `sni` option says. It
    is the same stage as the one over HTTP/3 with another way to open a tunnel:
    the same key, pins, device handling, reopening and check that the tunnel
    carries data. Packets never wait for the stream: they queue, and are
    dropped when the queue is full. At one address there are many machines, and
    about one connection in five comes to one that is no endpoint of WARP's:
    up to four are made in a row.
  - TLS options: the `sni` option (implemented). **ClientHello in pieces**
    (implemented, `internal/tlsfrag`, the `fragment` option of
    `warp-masque-h2`): the ClientHello is cut into TLS records of 8 to 64
    bytes, the first ending inside the server name, each written on its own 5
    to 20 ms apart, so that it leaves in several TCP segments; a server puts it
    together again (RFC 8446, 5.1). A censor that reads the server name from
    the first segment of a connection, or from one record, does not find it;
    one that lets by only names it knows stops it for that. So it is not done
    unless the option asks for it, and the engine tries it last (§9.2). The
    WARP API is reached with the ClientHello in pieces first, then whole, and
    then in each form that the ways through a CDN begin in on the network the
    device is on, with the names and what is known there, as a subscription's
    page is (core v0.108.0, `Engine.WARPClient`, `warp.Client.Forms`).
- **Ways to the endpoint** (implemented): `"no_sni": true` sends no server
  name (the endpoint is known by its key); over HTTP/3, `"noise"` says what
  goes ahead of QUIC's first packet, as for WireGuard; `"ech"` (an
  ECHConfigList in base64) makes the handshake with Encrypted ClientHello,
  which WARP's endpoints are not known to take. The engine goes through these
  on its own (§9.2).
- **Several connections** (experimental, implemented): `"connections": N`
  (up to 8) has the tunnel over HTTP/2 spread its packets over N TCP
  connections, each a tunnel of its own with the same key, the packets of a
  flow all in one (by its addresses, protocol and ports) so that they keep
  their order, and what comes back through any of them taken. One TCP
  connection holds every flow up when one of its segments is lost, and a
  path that slows each connection down slows the whole tunnel; several do
  not. The first is opened as the stage is set up, the others one at a
  time after it, each given three seconds: an endpoint that keeps one
  session for a key ends the one before as the next opens, and the tunnel
  then stays on one and says so. A connection that is lost is left out and
  its flows go into the others. Whether WARP's endpoints keep more than one
  session for a key has not been tried. The setting
  `experimental.masque_connections` gives it to every such chain that does
  not say for itself.
- **`warp-wg`** (implemented). WireGuard (wireguard-go) in user space. It
  needs only datagrams to the peer from the stage below: a UDP socket over
  the `direct` carrier, or a stream through the relay exit, which makes WARP
  reachable where only DNS gets out. WireGuard's messages go through a bind
  of Novra's own, which opens the path when the tunnel is set up, reopens it
  when it is lost, and keeps WARP's three reserved bytes.
  **The newer form** (implemented, core v0.108.0, `warp.Tagged`, the option
  `"form": "tagged"`): WARP's own client gives WireGuard's messages another shape
  since its version 2026.9, in which none begins with WireGuard's types and the first
  is of another size each time; the bind translates them. The engine tries both, this
  one first, WireGuard's own beside it where the endpoint did not answer after 0.6 s.
  **What goes ahead** (implemented, `warp.Noise`): over the network itself the
  flow begins as a call does ("A port that begins as a call does", §9.3),
  unless the `noise` option names something else: datagrams of random bytes
  before every handshake initiation, the first of them perhaps one that looks
  like a DNS question or a QUIC Initial, which is what AmneziaWG's junk packets
  and imitated first packet do for WARP. WireGuard's first message has a fixed
  size and first byte; datagrams in front of it change what a censor that
  judges a flow by its first datagrams sees, and the endpoint drops them, since
  none begins with a WireGuard message type. `{"count": 0}` sends none; through
  a tunnel none is sent. Whether a call's beginning helps WireGuard, as it does
  UDP flows of other kinds in Iran, has not been tried there.
- **Going on from another port** (implemented, core v0.108.0,
  `internal/exit/goeson.go`). Straight over the network `warp-wg` and `warp-masque`
  go over a `udpway.Hopper`, as the ways over QUIC do: where a tunnel goes silent
  though something went into it, or in the midst of a download, a resolver is asked
  through it, and where that is not answered either it goes on from another port of the
  device's, none of which was used for a while, and what is open inside goes on. After how much the network stops a port is learned for each of the
  two and each network, and each is left before it is from then on
  ([`docs/protocols/warp.md`](protocols/warp.md#going-on-from-another-port)). While a
  tunnel does that it is not taken for dead (`transport.Mover`).
- **Leaving an endpoint** (implemented). An exit whose tunnel is lost asks the
  engine whether the endpoint is to be left (`transport.WARPWays.Lost`): after
  two in a row that lived less than five minutes it is, and the exit says that
  it is in trouble, by which the connection is made again elsewhere.
- A user-space netstack (gVisor, set up in `internal/netstack`) inside
  either exit turns the tunnel's packets back into the streams and datagrams
  asked for; names are looked up inside the tunnel. Its TCP finds loss by
  duplicate acknowledgements and the retransmission timer, with RACK turned
  off: gVisor's RACK does badly on the loss a tunnel produces, to the point
  of uploads that hang for good (the reasons and numbers are with the option
  in the code).
- **Exits on exits.** A chain may name further exits below the top one with
  `"via"`, top down: `warp-wg` via `relay` is WireGuard through the relay,
  and `warp-masque` via `relay` is QUIC through it.

What is known about the WARP API and tunnel, how sure each part is, and what
has been run against Cloudflare, is in
[`docs/protocols/warp.md`](protocols/warp.md).

### 8.5 Novra's own protocol: users and many ways

Decided with the owner on 2026-12-10. A Novra client speaks to a Novra
server, and to nothing else: no compatibility with Xray, dnstt or any other
program is kept or sought. What it gives is one server with many ways in,
users with their own keys, and the traffic of each counted and held to what
it was given.

**Who is speaking.** Every user has a key of their own, an X25519 key pair.
The client proves it holds the private key inside the handshake, which is
Noise `Noise_IK_25519_ChaChaPoly_BLAKE2s` with the prologue `novra/2`: the
client knows the server's static key, as before, and sends its own static
key encrypted in the first message, so the server learns which user it is
before it answers.

- A key the server does not know gets no answer at all, as anything else
  that is not a handshake gets none: the server cannot be told apart by
  anyone without both a user's key and the server's.
- A known user who may not connect gets a reason in the server's reply (the
  first byte of its payload): `1` expired, `2` the traffic given is used up,
  `3` turned off; `0` is admitted. The client stops trying that server and
  says why; it does not keep knocking.
- The first message of the old handshake (`Noise_NK`, prologue `novra/1`,
  no user key) is 48 bytes long, the new one at least 96, so one server
  takes both. The old one is taken only where the server's configuration
  allows sessions without a user key (`keyless`), as it does on a server
  that was installed before users existed, so the links given out then keep
  working; their traffic is counted under the name `keyless`.
- A user's key is kept on the server too, as a password is kept by a panel:
  the server can give out a user's link again at any time. The link carries
  the user's private key and is the user's secret.

**One session over many ways.** Above the way in, everything is the same:
Noise, then smux, then the exits of §8.1 (`relay`, `socks5`), on every way.
What changes from one way to the next is only what carries the session's
bytes:

| Way | Carried by | Phase |
|-----|-----------|-------|
| `dns` | the DNS wire and carrier (§6.2, §7), with KCP for reliability (`noise-kcp`) | 1 |
| `tls` | a TCP connection to port 443 and TLS, as an HTTPS site is reached; no KCP, since TCP is reliable | 1 |
| `reality` | TLS whose handshake is a browser's for a real site's name; whoever is not a client gets the real site | 2, done |
| `cdn` | a WebSocket through a CDN such as Cloudflare, the server behind it | 2, done |
| `quic` | QUIC over UDP, moving between the server's ports, its packets scrambled if asked; in the forms the way names, what a call begins with (two STUN binding requests) or a DNS query sent first to each port (`first`, `udpway.FirstPackets`), for a filter that tells a flow by its first packets, and once a port was stopped the first of these in every form; or, in the form `own`, packets written for the network ("Packets written for a network", §9.3); the server lets them go as packets it cannot read | 2, done |

- **`tls`.** The server listens on TCP port 443 with a certificate: one it
  makes for itself and keeps (the default; the link pins its key, so the
  client checks it exactly and the name sent can be any), files given to
  it, or one from Let's Encrypt by the TLS-ALPN challenge on the same port,
  for the server's own domain name. It offers `http/1.1` by ALPN. Inside
  TLS, the first thing the client sends is the Noise handshake. Whatever
  the server reads first decides: a handshake from an admitted user starts a
  session, and anything else (a browser, a prober, an unknown key) goes,
  with the bytes already read, to a decoy: an ordinary web server the
  operator names, or the server's cover. So the port answers like a web
  site to whoever has no key. The cover (`server/cover.go`, `cover` in the
  file, `/api/cover`) is the same for every way that speaks HTTP (TLS, CDN,
  XHTTP) and has no decoy of its own: up to 20 sites the operator names,
  fetched over HTTPS with a browser's hello and shown as the server's own,
  one chosen by the name the server is reached by (each name keeps its
  site), by the name and the days (each name to the next site every few
  days, not all at the same moment), or by the visitor (an hour each, so
  that a page and what it loads come from one site). The site's addresses
  in its pages and redirects become the server's; what would tie the
  server's name to the site's rules or reports (HSTS, Alt-Svc, the content
  policy, NEL and Report-To), its cookies and its own CDN's headers are
  left out; the visitor's cookies and address are not passed on. Pages are
  kept six hours, and shown for a week more when the site does not answer;
  a site's redirects are followed once a day to where it leads. A site
  that did not answer when last asked is passed over for the next that
  does, so that a visitor sees a site rather than an error. With no
  sites, a plain page of the server's own: the same on every server, so
  sites are better. The client's handshake is a
  browser's (uTLS, Chrome by default), and its ClientHello can be cut into
  pieces as for MASQUE over HTTP/2 (`tlsfrag`).
- **`reality`** (`internal/reality`, `server/reality.go`). The client
  connects to the server's address, and sends a browser's ClientHello
  (uTLS) for the name of a real site the operator chose, the target (a site
  that plausibly lives where the server does). Its session ID, random in
  every browser's hello, holds instead a note sealed with AES-GCM: a
  version, the time, random bytes; the key is derived (HKDF-SHA256) from the
  X25519 secret of the client's key share and the server's static key (its
  Noise key, so the link carries nothing more), and the rest of the hello is
  the additional data. The server reads the hello, from however many
  records it came in, and opens the note. A hello that is not for one of the
  target's names, whose note does not open, whose time is more than ten
  minutes from the server's, or which was seen before (notes are kept for
  twice that window), is not a client's: the server connects to the target
  and hands it the connection, the bytes read first, and from then on
  carries the bytes both ways. A prober, a browser, a replayed hello, and
  anything that is no TLS at all meet the real site, its certificate and
  its pages. A client's hello is answered by the server itself, TLS 1.3,
  with a certificate made for the connection: for the name asked, with a
  serial number that is a MAC of the certificate's key under the note's
  key. The client checks that serial before it sends anything (a
  certificate is encrypted in TLS 1.3, so no one between sees it); a server
  that does not know the note — someone in between, or the real site —
  fails the check, and the client says so. Then Noise and the session, as on
  every way. What is not hidden: the server's address is not the target's,
  and its ServerHello is Go's, not the target's server's; the target should
  be chosen with that in mind.
- **`cdn`** (`server/cdn.go`). The server listens for HTTP (`:80` by
  default, where Cloudflare's "flexible" mode sends what its clients asked
  over HTTPS on 443; TLS with a certificate of its own if asked, for its
  "full" mode, on the port Cloudflare is told to use) and the CDN —
  Cloudflare, with the server's name proxied — is put in front of it. The client makes a TLS handshake with the CDN for that name
  (a browser's, ALPN `http/1.1`, the CDN's certificate checked as a browser
  checks it), at the CDN's address or another of its addresses that is not
  blocked, and opens a WebSocket on a path only links know; the session is
  carried in binary messages. Every other request gets the decoy, or the
  server's page. The CDN sees what the client sends only as encrypted
  Noise; the network sees a site of the CDN's.
  Where the CDN's own addresses for the name are blocked and others of
  its are not (clean IPs), the way's `clean` addresses go into links as
  the session's `servers`, and the user's own (the settings'
  `cdn.addresses`) are tried before them: the client tries the address
  that answered last, then the user's, then the link's, then the CDN's
  name, each given 1.2 s alone before the next is tried beside it (less
  when there are many: all are under way within 6 s), the name it asks
  for always the server's. Where at least half of them are cut as they show
  it, one that hears nothing was cut as well, the word of it being lost: once
  each had its turn it is waited for three seconds, or four times as long as
  those took, and not for the minute that making a way is given (core
  v0.107.0). `cdn.scan` looks for such
  addresses in the CDN's ranges (Cloudflare's by default, with a tenth of
  the tries in each of three ranges where more answer: by chance a /24 has
  its turn in one search of fifteen, core v0.109.0). It asks first
  whether the CDN answers at each of a few hundred, in as many /24s, and
  for that it does not show the server's name, which may be what is
  stopped, but one that filters let through: the decoys' names, in the
  order they have on the network, the next of them where none of the first
  32 addresses answers, and last the server's own, whole and then cut in
  two, for a CDN that has none of the others. Then the way itself is
  carried through the soonest, 128 KiB of it, in every form that the
  server has it in, until eight addresses carried it or 24 were tried. A
  form that was carried goes first at the next address; another takes the
  place of one that was cut or heard nothing; and where the CDN answers
  and does not have the server there (403) the next address has its turn.
  Where the network stops every connection to the CDN after its first
  packets, and none carries so much, the addresses at which the server
  answered are kept: short connections do with them. Among 400 addresses
  of which 120 are open it finds eight in 32 s where nothing is stopped,
  in 33 to 41 s where the name is, and in 41 s where every connection is
  soon; before core v0.109.0 it asked for the server's name alone, and
  found none in either. (At Cloudflare itself, from GitHub's machines in
  January 2027, the same 221 of 400 addresses answered for each of four
  names that decoys show and for a server's own, and 9 of them did not
  have the server; a search found eight in 18 s, and in 24 s where the
  name was cut.) An XHTTP way through a CDN takes
  `clean` addresses as well (core v0.76.0), over HTTP/2 and HTTP/3 (the
  address that answered last kept for each on its own).
- **The name encrypted, through a CDN** (ECH, core v0.76.0). The ways through
  a CDN, `cdn` and `xhttp` over HTTP/2 and HTTP/3, can ask for the server's
  name with Encrypted ClientHello: in the clear is the configuration's
  public name, `cloudflare-ech.com` for everything behind Cloudflare. (A
  name of another site in the clear and the server's in the request,
  fronting, Cloudflare refuses between zones, with 403.) The session takes
  `"ech": {"<name>": "<base64 ECHConfigList>"}`, not with `fragment` nor
  with Safari's hello, which has no place for it. A server that refuses the
  configuration gives its new one, under a
  certificate that must be for the public name, as a browser checks it:
  it is asked once more with that, which is kept for the name as long as
  the program runs and goes before the link's. (uTLS checks that
  certificate for the hidden name, which cannot fit; `carrier` checks it
  itself.) One that refuses and gives none fails the way
  (`ech_rejected` in reports): the name is never sent in the clear instead.
  The server looks for the configuration in the DNS HTTPS record of each
  name its ways ask a CDN for, over HTTPS at three resolvers, every hour,
  the last found kept while looks fail (`server/ech.go`); the ways' `ech`
  in the API says for each name `on`, `off` or `lookup_failed`. Where it
  is on, links have the form `ech` behind `whole` and those that hide the
  name otherwise, below, and `h3-ech` first of those over HTTP/3; where a
  network stops ECH, as Russia's do, the client puts it behind the others
  itself. It is a kind
  of way of its own (what is seen on the wire is another name), and its
  digest leaves the keys out, which Cloudflare changes. Tried with
  Cloudflare itself from GitHub's machines (`.github/workflows/ech.yml`,
  which has names and links from the repository's secrets and prints none):
  taken over HTTP/2 as Chrome, Firefox and Go and over HTTP/3, with an old
  configuration too, and the CDN way carried through it.
- **The name kept from being read** (`internal/decoy`, `hellos`, core v0.83.0).
  A filter that reads the name in the first message (the
  ClientHello) lets a connection through by it, resets it, shows a page of its
  own in its place, or carries its first few dozen packets and then nothing. The
  ways through a CDN over TCP, `cdn` and, since core v0.84.0, `xhttp`, have two
  forms for it, and since core v0.86.0 five, chains of their own in the link
  (`"hello": {"as": "decoy"}`, `"oob"`, `"split"`, `"disorder"`, `"records"`); and
  since core v0.87.0 so do those straight to a server under its own name, `tls` and
  `xhttp`.
  *Behind a decoy* the filter sees a whole ClientHello for another name, of a
  known site behind the same CDN, in the place of the beginning of the real
  one: its packet goes through fewer routers than there are to the CDN, and is
  lost on the way; the CDN says that something is missing, and the system
  sends that again, which is then the real message. It is done without root,
  on Linux and Android: the decoy's bytes stand in a page of the process's
  that is given to the socket's queue and not copied (`vmsplice`, `splice`);
  once they have left the machine with a small TTL, the page is written over
  with the beginning of the real message, the TTL is put back, and the rest goes.
  Since core v0.90.0 that is a round trip after the decoy, 30 ms at the least and
  500 ms at the most, as some filters see what comes right behind a packet ahead of
  it; it takes two round trips more in all. And what the decoy stands for has the
  real name in it: Chrome has its extensions in an order of chance, in half of them
  the name behind the decoy's end, where a filter that reads on finds it; so the
  order is drawn again until the name ends within the first 490 bytes of 517. It goes
  in three TLS records: one ends in the middle of the name's domain (`example` of
  `a.b.example.com`), so that no packet has that in one piece, and one where the
  decoy did, so that the packet behind it begins with a record's header.
  *How far the CDN is* is measured by connections that go through so many routers and
  no more, of which none is used, in two rounds: through 4, 8, 12, 16, 20 and 24 at
  once (where none is made, through those again, that were not told of, and 30); then
  through each number from the last that was not enough to the first that was, both once
  more and those between them twice, and the step below too where that one turns out to be
  enough. Each round is
  waited out, half a second or two round trips and 100 ms, 2.5 s at the most: before
  core v0.90.0 32 connections were begun at once and the first few made were enough,
  so that one lost, or late behind an upload, had the CDN farther than it is, and the
  decoys arrive. A round ends sooner only where the routers told of all that ended on
  the way. On a network one is measured so at a time, and the others are compared with
  it by three connections: two that go as far as a decoy would, and do not arrive, and
  one that goes a router farther than the CDN is, and does. It is kept six hours for
  each /24 or /48; but that a server is too near for a decoy stands for that run of the
  program alone. (From core v0.100.0 to v0.105.0 every server was found to be so, and no
  decoy went: the engine's dialer had come to have a `ControlContext`, Go does not ask one
  that has for its `Control`, and it was there that those connections were kept from going
  farther. `TestTheProgramConnectsWhereOnlyADecoyGetsThrough` has the program itself
  connect where nothing else gets through.)
  The decoy goes through two routers fewer, and through one fewer each time it was found
  to have arrived (nothing had to be sent again since it went, and the server answers, or has
  acknowledged all of it), the distance being measured anew. (Until core v0.108.0 what was sent
  again before it counted too: one that arrived after the connection's first packet had been
  lost was taken for one nobody answered, and the next went farther, not less far.) Through eight fewer, or one
  router, is the least; where it arrives then too, as behind a box that makes TCP
  anew, no decoy goes to that address for six hours, and it is left where others
  are tried; where none to another address was answered, none goes on the network. After
  two in a row that nothing answered, or that were answered with something else, the
  distance is measured anew and the next go through one router fewer than there are
  alone, as the filter may be near the CDN and have seen none; after two more none goes
  on the network for six hours. Nothing at all within a second of the rest of the message, or
  four round trips, not so much as that the CDN has it, is an answer that will not come;
  where that much came it is waited for 3 s. To a server nearer than four routers none
  goes. A distance that was set is taken as it is, and none of this learned of
  it.
  *A server that was answered lately* (core v0.109.0). Where a server of that /24 or /48 was
  answered behind a decoy within six hours, a line that stands still for some seconds is likelier
  than a filter that came to be. So those that were under way together and heard nothing are one
  there, and none is counted until the distance was measured anew; that the CDN has all of the
  message and says nothing is not taken for a decoy that arrived; and where so many came to
  nothing as above none goes to that address, and to it alone, for a minute, then for two, for
  four, and so on to six hours. Until then seven connections in one pause of a few seconds were
  enough, after any number of answers, for no decoy to go on the network for six hours (Irancell,
  January 2027: 28 MB in four minutes behind decoys, a pause, and then every connection stopped
  after 15 to 35 packets). Measured on a line that stands still for 10 s of every 40, where decoys
  alone get through: 30 % of the messages answered by v0.108.0 and 86 % by v0.109.0, over
  connections of 120 to 160 packets, and 10 and 73 % over such of 45 to 58; the first decoy after a
  pause went at once.
  *Inside the message* (core v0.108.0). A system that copies what a socket is given (Linux
  before 4.17, over a device that takes a packet from one place in memory alone, as the
  phones of some years ago) sends the decoy itself again, and the server answers that: with
  Android 11 every decoy of two testers' phones came to nothing so (December 2026). Where
  that is seen, on a system that old, the next ones go another way, the first of them within
  the same try: the other name's ClientHello, a whole record, is an extension of the real message,
  of a kind no server knows and each passes over, right behind the real name; what is ahead of
  it goes through one router and no farther, as in `disorder`. The filter sees the other name
  first, at the beginning of a packet; the system sends the rest again, whole and as it was.
  No distance is measured, and it takes one round trip more in place of two. Where nothing
  answers it goes through a router more the next time, to eight, as some lines let none through
  one; what was answered stands until nothing answers twice in a row. A filter that puts the
  stream together reads the real name there, which a decoy ahead of the message hides from it
  too: that is why those go first wherever they can. It is remembered for the network for
  thirty days. Cloudflare takes it, over the WebSocket and XHTTP, 5 MB down and 1 MB up
  behind it (`ech.yml`).
  *With an urgent byte* in the middle of the name's domain (`MSG_OOB`) the filter
  reads a name that is none, and the server's system takes the byte out again;
  this every system can. Where either cannot be done, the message goes as it
  is.
  *In two pieces*, one written right after the other, for a filter that does not
  put them together as the server does: what filters do, and which of these gets
  through, is not the same everywhere, and changes. `split` cuts the stream of
  TCP after its first bytes, two unless told otherwise, and leaves the record of
  TLS as it is: a filter that knows TLS by the first packet with something in it
  reads too little there. `disorder` cuts it in the middle of the name's domain and sends
  the first piece with a TTL of one, and the second as usual: the first is lost at
  the first router, the server says that it has what comes after, and the system
  sends the first again, so that a filter farther on sees the second ahead of it,
  and the name in neither. Where the name is behind the first packet, as in about
  half of Chrome's messages, Linux and Android lose that packet alone, and the rest
  of the first piece goes as usual: what is lost they send again a packet for each
  answer, and a second one would take another round trip. It takes about one and a
  half more, and no root; the socket goes outside the tunnel, or the piece would be
  lost inside it. Windows does not have it: it sends what was lost again with what
  follows, as much as a packet holds, and so the name whole. `records`
  sends the message in two records of TLS, five bytes of it in the first unless
  told otherwise, and never cut in the name: a filter that puts the stream together
  and reads the first record alone does not come to the name. (`pieces` and `sni`
  cut it into dozens of records.) `reality`, whose name is another site's and let
  through, has these three where its `forms` name them, and none of the others. A way
  that is known by its address alone, and so sends no name, has none that is about
  one: whole, `split`, `records` and `pieces` are left.
  *When.* A way's own name is shown for as long as nothing is wrong. That the
  network stops connections by their names is taken from one that showed its
  own: reset with its first message unanswered; answered with something that is no
  TLS, as a filter's own page (since core v0.86.0; behind a decoy that says the same
  of the name shown, and not that the decoy arrived); choked after its first
  packets; or no further, TCP once made, for 2 s or four times as long as TCP
  took. Then the forms are tried in their order: whole, behind a decoy, with an
  urgent byte, split, in disorder, in two records, ECH, in pieces, in tiny pieces.
  One that came to nothing over a WebSocket goes behind every other over XHTTP for
  that round of connecting, and the other way about: what stops the one mostly
  stops the other, and each would be a try more to wait for. Where one behind a
  decoy or with an urgent byte came up all the same and went silent after its first
  packets, it is not for their names that ways are stopped: the three in two pieces
  are then for the end of the round, once all the others were begun. (The ways over DNS
  have a race of their own beside it: §9.3, *DNS beside the others*.) It is kept for seven
  days, unless seen again. A name whose connection was reset, or carried only its
  first packets, gives way to the next, within the same try where it can (four
  names at the most), and says nothing against the way while others are left;
  what got through is shown first the next time, by all the ways on that
  network. One that got through in the last six hours does not give way for failing once, but
  twice in a row (core v0.108.0): a decoy that is lost ahead of the filter shows nothing, and the
  connection is stopped for what comes behind it. Nor is a name blamed for a connection that
  carried more than 1 MB before it was stopped. (A connection of a tester's stood for 29 minutes
  behind a name and carried 109 MB; when it was over the three others were shown first, and none
  was answered.) While connecting, a decoy has a head start on the other ways through
  the CDN, 3 s, and once it is up until it is told whether it carries, so that none
  that may be stopped stands beside it; the turn is meanwhile that of the ways that
  are not through the CDN. An order the
  user gave a profile's ways stands, unless they set the forms' too.
  *Straight to a server* all that holds too, but by itself: what is stopped on the
  way to the CDN says nothing of the way to the server, nor the other way about, and
  so it is with the distance a decoy goes, which there is always the one measured to
  the server, and with whether decoys go at all. The names are known to both
  together. And there not the name alone may be what is stopped, but the server's own
  address, which is no other site's. So where one that shows its name is cut, by a
  reset or a page, the others follow in their order; but where it goes silent, as it
  begins or after its first packets, all the others of that server's (but one whole
  over the other kind of session) are for the end of the round, once the ways of other
  kinds were begun. (Tried at once, five more forms that all went silent had the CDN's
  way, the next in the link, wait 23 s in place of 10; so it is 4.) A client that does
  not know when these forms are to be tried is not to take them for ways like any
  other: they say `waits`, which cores before v0.87.0 refuse, and go on at once with
  the forms they know.
  *With what.* Names, addresses, TTL, where `split` cuts, the size of the first of
  the `records` and the forms are not in the code: each comes from the user (the
  settings' `cdn`), else from what the way's server gives
  for the network the device is on, by a mobile network's code, a provider's
  number or a country's code, the nearest first, or for all (`"cdn"` in the
  server's file, `/api/cdn`, which NovraPanel sets for all its servers), else
  from `hellos/initial.json`. The addresses and the TTL are the CDN's; the rest holds
  straight to a server too. The server's goes in the links with the first way
  in one of the five forms, through a CDN if there is one, `decoy` or `oob` if there
  is one, which older apps know, and a `cdn` way's if there is one, and to apps that are
  connected with the server's ways; it is not part of a chain's digest, so what is remembered of a way, and
  whether the user turned it off, stays when a list changes. `cdn.now` says
  what holds, and where each comes from. Reports have a row of their own for
  each form (`cdn·decoy`, `xhttp·split`, `tls·oob`), and one that went as it is counts as
  `whole`; that behind a decoy says which names were shown and how each fared,
  so that it is seen which name works on which network. They stand in the
  client's log too.
  *IPv6.* Where the device has IPv6 of its own, the CDN's IPv6 address is tried
  ahead of its others, whatever form the way is in: a filter may look at IPv4
  alone.
  Tried with Cloudflare itself from GitHub's machines (`ech.yml`): both forms
  are taken, the decoy lost after 11 of 13 routers, 1 MiB carried behind each.
  Measured with the real programs over a line of 12 routers with a filter at the
  fourth that reads names out of TCP's bytes (branch `lab`), over the way through
  a CDN alone, four runs each: messages answered within 3 s, how long a page
  takes, and how soon the first connection was made. No decoy arrived in any.

  | the filter | v0.82.0 | v0.83.0 |
  |---|---|---|
  | carries 40 packets of what shows the server's name | 0 %, no page, 17 s | 100 %, 1.2 s, 4.8 s |
  | the same, 6 or 12 packets | not connected in 90 s | 100 %, 1.3 s, 4.7 s |
  | the same, 40, and lets the second name of the list through alone | 0 %, no page, 62 s | 100 %, 1.2 s, 9.4 s |
  | the same, 40, on a line of 250 ms that loses 3 % | 0 %, no page, 83 s | 100 %, 3.5 s, 6.6 s |
  | resets what shows the server's name | not connected in 90 s | 100 %, 1.2 s, 2.0 s |
  | the same, the CDN two routers away, too near for a decoy | not connected in 90 s | 100 %, 1.2 s, 2.0 s |
  | 40 packets, with a QUIC way beside | 100 %, 1.4 s, 7.5 s | 100 %, 1.4 s, 4.4 s |
  | none | 100 %, 1.3 s, 1.4 s | 100 %, 1.3 s, 1.4 s |
  | none, on a line of 250 ms that loses 3 % | 100 %, 3.4 s, 3.0 s | 100 %, 3.5 s, 3.0 s |

  Where a name was let through before, the next connection is made in 1.6 s and
  shows that name alone. Where nothing is stopped the server's own name is all
  that is seen (66 first connections of each version on the line that loses, 26
  on the other).

  The same over XHTTP through a CDN alone, over HTTP/2 and, in the last two rows,
  over HTTP/3 (v0.83.0 twice each, v0.84.0 four times, eight each where nothing
  is stopped):

  | the filter | v0.83.0 | v0.84.0 |
  |---|---|---|
  | carries 40 packets of what shows the server's name | 0 %, no page, 47 s | 100 %, 1.6 s, 5.0 s |
  | the same, 6 or 12 packets | not connected in 90 s | 100 %, 1.7 s, 4.9 s |
  | the same, 40, and lets the second name of the list through alone | 0 %, no page, 81 s | 100 %, 1.7 s, 9.5 s |
  | resets what shows the server's name | not connected in 90 s | 100 %, 1.7 s, 2.1 s |
  | the same, the CDN two routers away | not connected in 90 s | 100 %, 1.7 s, 2.2 s |
  | none | 100 %, 1.7 s, 1.5 s | 100 %, 1.7 s, 1.5 s |
  | carries 16 packets of a flow over UDP that does not begin as a call | not connected in 90 s | 100 %, 1.8 s, 1.2 s |
  | none, over HTTP/3 | 100 %, 1.8 s, 1.2 s | 100 %, 1.8 s, 1.2 s |

  With Cloudflare itself, from GitHub's machines, a server's XHTTP way carried
  5 MB down and 1 MB up behind a decoy, with an urgent byte, and over HTTP/3 with
  STUN ahead of it.

  Straight to a server that is 12 routers away, a round trip of 140 ms (branch `lab`,
  `straight.sh`, `allforms.sh`, `choked.sh`): seconds to the first connection, the
  server's name being stopped by a reset or by a page of the filter's own, which
  came to the same. First each form of a `tls` way alone, two to four runs each:

  | the filter | whole | `decoy` | `oob` | `split` | `disorder` | `records` | `pieces` | `sni` |
  |---|---|---|---|---|---|---|---|---|
  | none | 1.2 | 1.7 | 1.2 | 1.2 | 1.4 | 1.2 | 1.5 | 1.4 |
  | knows TLS by the first packet, and then reads all | – | 1.6 | 1.2 | 1.2 | 1.4 | – | – | – |
  | looks for the name in each packet by itself | – | – | 1.2 | – | 1.4 | – | 1.5 | 1.3 |
  | reads the first record alone, and stops one that is cut | – | 1.6 | 1.2 | – | – | 1.2 | – | – |
  | reads all of the stream | – | 1.6 | 1.2 | – | – | – | – | – |

  An `xhttp` way straight to the server is 0.1 to 0.2 s later in each. Then a `tls`
  way with the forms it has by itself, and all the ways of a server, that one the
  first in the link; a line is where it was not connected in 40 s:

  | the network | `tls` alone, v0.86.0 | v0.87.0 | all ways, v0.86.0 | v0.87.0 |
  |---|---|---|---|---|
  | nothing is stopped | 1.2 | 1.2 | 1.2 | 1.2 |
  | knows TLS by the first packet | – | 1.9 | 3.1 | 1.9 |
  | looks for the name in each packet | 1.6 | 2.9 | 1.7 | 2.8 |
  | reads the first record alone | – | 1.9 | 2.6 | 1.9 |
  | reads all of the stream | – | 1.9 | 2.9 | 1.9 |
  | the server goes silent once TCP is made | | | 10.1 | 4.1 |
  | the same, after 42 to 90 packets | | | 7.5 | 4.2 |
  | every connection over TCP does, after 40 to 56 | | | 8.9 | 9.8 |
  | the server is not reached at all | | | 10.1 | 10.1 |

  (In the third row each of a decoy's four names is cut before `oob` has its turn, as
  through a CDN.) Apps on cores v0.82 to v0.86 with such a server's link connect as
  they do with the server of their time.
- **`quic`** (`internal/udpway`, `server/quic.go`). QUIC (quic-go) on UDP,
  `:443` by default (beside TCP 443, which TLS or reality may hold), with
  ALPN `h3` and the server's own certificate, pinned in the link as for
  `tls`; the session runs in the connection's first stream. The server can
  listen on a range of ports as well (`ports`, at most 1000), read as one:
  the client sends to one port at a time and moves on every 30 seconds, in an
  order drawn for the connection, each port once and then, from another
  socket, again in another order, so a port blocked or slowed is soon left,
  and the server answers from the port each packet came to. Where the network
  stops a port, those after it begin as a call does, and where it stops these
  too each is left before ("A port left before it is stopped" and "A port that
  begins as a call does", §9.3). Where the
  QUIC way is to look like nothing, `obfs` gives a password: every packet is
  a random nonce and the packet, over which ChaCha20's stream under a key from it is
  XORed: all of one of the handshake's, and since core v0.105.0 the first 64 bytes of any
  other, in which its header is, for the rest is random as QUIC seals it. So no QUIC
  header or name is seen. How much each end sends, and how fast,
  is Novra's own to decide ("The way over QUIC sends by BBR", below); a steady
  rate that the user names, as some tools have, is not done.
- **One link, every way.** A user's link is one profile with a chain for
  each way the server has, in the server's order (`tls` first, `dns`
  after, as they were added; the operator puts them in another order with
  `PUT /api/inbounds/order`, which NovraPanel does by dragging), each with
  the server's key and the user's. The engine races the
  chains and remembers which one connects on which network (§9.3); the user
  can put them in another order or turn one off. A session moves from one
  way to another without a break (phase 3, below); phase 4 carries one
  session over several ways at once.
- **dnstt compatibility is gone**: the `dnstt` prologue, the `compat` DNS
  wire and `novra-server -protocol` are removed. Links that name `"protocol":
  "novra"` or `"profile": "native"` are still read.

**Traffic and time.** The server counts, for every user, the bytes of their
sessions in both directions (what goes through Noise, so smux's few bytes of
framing are counted too, on every way alike). A user has a quota in bytes (0
for none), a date their access ends (none for never), and can be turned off.

- The count is checked as it grows: when a user's quota is used up, their
  sessions are ended and new ones are refused with reason `2`. The end date
  is checked at each handshake and every minute.
- Counts are kept in a state file of the server's, written every minute and
  when it stops, apart from the configuration, which people write.
- Inside the tunnel, the `relay` exit has one more command, `4`, which
  answers with the user's own account: name, bytes used, quota, end date.
  The engine asks for it once connected and every few minutes after, and
  puts it in its status, so the app shows what is left.
- **Reports.** Once connected, the engine tells the server, with command
  `5`, how that server's ways did: each way it tried (its kind, its TLS
  form, its port), which connected and in how many milliseconds, and why
  the others did not, in a word (`timeout`, `refused`, `reset`, `tls`,
  `dns`, `no_traffic`, `account`, `ech_rejected`, `given_up`, `other`),
  never the error's text; from 0.78, what became of each that connected
  (`fate`): `healthy`, 64 KiB or more having come over the one connection,
  told a minute after it was made or when it was let go; `choked`, nothing
  more having come on it while another connection answered, or cut soon; or
  neither, where that is not known; with how long it lived (`lived_ms`, a
  choked one until something last came on it), and the `packets` and `kb`
  that went and came on that connection, `[up, down]`, as the system counts
  them (Linux, Android, macOS and iOS, for TCP; the engine itself, for
  QUIC); from 0.82, of a QUIC way, how often it went on over another of the
  server's ports (`moves`), how many of those the network had stopped
  (`stops`) and after how many packets each (`stops_at`), and from 0.83
  whether it helped that ports begin with STUN then (`stun`: `helped`, `no`);
  from 0.84, of a way behind a decoy, the `names` that were shown, in the order
  they were tried, and how each fared: `through`, the connection having carried
  64 KiB, `stopped`, cut as it began or after its first packets, `silent`, no
  answer having come, or neither, where that is not known;
  from 0.66, the steps each got through and when, in milliseconds from its
  start (`phases`: `name` looked up, TCP `connect`ed, the first byte of an
  `answer` to the hello over TLS (from 0.78), the `handshake` of
  TLS, QUIC, SSH, DTLS or Noise done, the way `up`; `internal/phase`, the
  stages marking what they do in the context the engine connects with), so
  that where the time goes, and where a way that fails stops, can be seen
  by network; with
  the engine's version, the system, and the mobile network by its codes
  (`432-11`) when the device is on one. The setting `no_report` turns it
  off; the app has a switch for it, on at first. From 0.78 a way the user
  called off, having waited three seconds or more, is told too
  (`given_up`, with how far it got), and what is tried while connected, a
  way made ready or checked beside the one in use: at most every five
  minutes. A try its server cannot be told of yet, there being no
  connection to it, is kept, between runs too, until there is one on the
  same network: for twelve hours, or for one hour on a network without a
  name (`internal/engine/told.go`). The server keeps the
  last 5,000, three at once and then one every four minutes from one
  session, in `reports.json` beside its
  state file, each with the time, the user and the country the client came
  from, told by the geoip list; the address it came from is not kept. The
  management API serves them (`GET /api/reports?after=SEQ`, each report
  numbered; `since=` also), and NovraPanel gathers them from its servers to
  show which ways work where. A report also names the provider of the
  network the client came from (its AS number and name), from IPtoASN's
  list (public domain, PDDL), which the server downloads beside its state
  file two minutes after it starts and again weekly (`isp_list` in the file:
  another address, or `off`); the address is looked up and dropped.
- **Hints.** The server works out from the last 14 days of reports how each
  of its ways did on each network (a mobile network by its codes, a
  provider by `AS<number>`, a country), for networks 3 reports or more came
  from, and tells a client that asks (command 6), with the country and
  provider it sees the client in. The engine asks once connected and keeps
  the answer by server and user (`config.Chain.Peer`), and where the
  network it is on is. The next time, a server's chains are tried in the
  order their ways did on the network: the chain remembered for that
  network still first, then the ways that worked there for others (the
  share that connected, drawn to one half while there are few; ways with
  fewer than 3 tries count as unknown), then the unknown ones in the
  link's order, then those that failed there. The network is named by its
  mobile codes on a mobile network, else by the provider and country a
  server last saw it in, else by the country the server last saw the
  device in.
- **The ways given again.** Once connected, after every move and every
  6 hours, the engine asks the server, through the tunnel that is up
  (command 8), whether the ways its profile has to it are those the server
  has now, and takes up what it answers (`internal/engine/given.go`): a
  link added by hand does not grow old, and one from a page is fresh where
  the page cannot be reached. Only the ways to that server, as that user
  (`Chain.Peer`), are changed. Of the user's choices, one turned off stays
  off (as does one given in its place at another address, and a new form
  of a kind turned off altogether), an order they made stays, new ways
  beside their like or last, and resolvers searches put into a way stay in
  it (`config.Profile.Renewed`; subscriptions are taken up the same way).
  A way the server no longer gives stays, marked `old` and tried after the
  others but those over DNS, until the connection is on one that it gives:
  until then none of those is known to connect. The connection goes on
  with the ways as they are now, nothing open lost; the app is told
  (`profile`, control-api.md). A profile whose page the user set never to
  be fetched again is left as it is.
- **A user on several servers.** A panel that keeps a customer on several
  servers tells each server, in one request for all its users
  (`PUT /api/shared`), what each used on the others, their whole quota and
  their devices connected to the others (by `Online.Device`), kept in
  memory for 3 minutes unless said again. The account a client asks for
  then says what they used on every server of the whole quota; their
  devices count on every server together, a device of theirs from another
  server is let in, and devices past the number are cut, the newest of
  those connected here first. The panel names among the devices elsewhere
  only those that count (the earliest connected), so that the one cut is
  the newest everywhere.
- **A device turned away.** A user's `blocked` names devices of theirs by
  the server's short name for them (`Online.Device`: the first 4 bytes of
  the SHA-256 of the device's key, in hex). Their sessions end at once,
  and they are refused with reason 5, which the app shows as
  `device_blocked`. When each user was last online (`last_online`) is kept
  in the state file.
- **Guessers on an SSH way** (`server/guessers.go`, core v0.89.0). Programs that
  guess SSH passwords come by every such port: at one of our servers 1,274
  connections in five hours from 99 addresses, more than half of all its log, and
  no measurable load. Three wrong names, passwords or keys from an address within an
  hour close the way to it for an hour (`block_after`, `block_for`, -1 for never):
  a new connection from there is closed as it is accepted, before the banner,
  and nothing is written. What is open is not cut, and nothing limits how many
  connections there are. A connection that breaks off before a password is no
  guess: that is what a filter does to clients. An IPv6 address stands for its
  /64; 65,536 addresses are kept at most, in memory alone. The way is never closed
  to an address a client was connected from within the last day, by any way (behind
  one address of an operator's there are clients and guessers alike), nor to a
  private one or the machine's own, as a relay may stand before the way. The log
  (debug) has a line for each address closed out and one an hour with the numbers,
  not one a guess; `GET /api/inbounds` says how many connections were turned away
  in the last day and to how many addresses the way is closed (`blocking`). Of
  those five hours it would have turned away 82 % of the connections; Fail2ban's
  usual settings 61 %, and OpenSSH's own (`PerSourcePenalties`) none.
- **Hosts.** A way may be reached at more addresses than its own: each of
  its `hosts` gives another address, a CDN's name for a CDN way (any name
  the CDN serves the server's under; the server reads only the path), or
  clean addresses, and the link has one more chain for each that is on.
- **Reality targets.** `POST /api/reality/scan` sees which sites could stand
  behind a reality way (TLS 1.3, X25519, a certificate browsers take, h2,
  how fast) among the ones given, well-known ones, or those near the
  server's own address. A way's target is checked every 10 minutes
  (`GET /api/reality`); with `watch` on and `spares` given, after three
  failures in a row the way moves to the first spare that fits, keeping
  the names it had, so that the links clients have go on.
- **History.** The machine's figures (CPU, and beside it `steal`, what the
  machine's host gave of its processors to others, memory, load, the network in
  bytes and packets, the disks' reads and writes, who is online) are kept
  every 2 seconds for half an hour, every minute for 2 days, and every 10
  minutes for 7 days; the last two are written to `history.json.gz` beside
  the state every 5 minutes, and read back when the server starts.
- **The routing is Xray's** (`server/routing.go`, core v0.96.0). Rules send
  what they fit to an outbound (`direct`, `block`, or a proxy over SOCKS5 or HTTP
  CONNECT) or to a balancer, which chooses one; the first that fits decides, and
  `default` takes the rest. What a rule asks, beside a client's (§5.3):
  - `user`, by names or `regexp:EXPR`; `source_ip`, where the device comes from,
    written as `ip` is; `inbound_tag`, the ways that carry its session as the
    connection is opened, `ssh` or `ssh:22`. Of a way over DNS the address is not
    known, and a rule for addresses does not fit then.
  - `attrs`, what the head of an HTTP/1 request says, by its headers, `:method` and
    `:path`: text that is in it, or an expression that matches. Where a rule asks, a
    connection to one of its ports is decided once that head is there, as one by
    protocol is once its first bytes are: a server that speaks first is waited for
    300 ms.
  - All it asks has to be so, but a rule for names and for addresses fits either,
    unless `domain_and_ip` says both, as in Xray. `!` before an address is any that is
    not in it, and several such are all asked for.
  - `rule_tag` is its name, which the log has once in ten minutes with how often it
    fitted; `webhook` is told of each connection it fits (`server/webhook.go`): a POST
    of JSON with the keys of Xray's, to an address or a Unix socket, once for a user in
    `deduplication` seconds, 16 at once at most and nothing kept back for later. A rule
    that blocks BitTorrent tells it whose that was.

  **Xray's own form is read too** (`server/xrayform.go`): `outboundTag`,
  `balancerTag`, `sourceIP`, `domainStrategy`, `probeUrl` and the rest, or a whole
  configuration with its routing and observatory. A name with no prefix is a part of
  names there, and names and addresses in one rule are asked for both: the rule is
  written out so (`keyword:`, `domain_and_ip`). What a server of Novra's cannot tell
  (`process`, `sourcePort`, `vlessRoute`, …) is an error that says it, not left out.
- **Balancers and observatories** (`server/balancer.go`, `server/observatory.go`).
  A balancer names outbounds by how their tags begin (`selector`; `direct` may be one)
  and takes one for each connection: `random`, `round_robin`, `least_ping`, the one
  that answered soonest, or `least_load`, the steadiest, by the deviation of the time
  answers take, with Xray's settings (`expected`, `max_rtt`, `tolerance`, `baselines`,
  `costs`). Where none will do its `fallback_tag` takes the connection, or else
  `default`. An `observatory` asks for a page through each outbound in turn
  (`probe_interval` after each, or all at once with `enable_concurrency`); a
  `burst_observatory` at random times, and goes by its last `sampling` probes together.
  `GET /api/routing/observatory` has what they see and what balancers take now.

  Where this is more than Xray's: all outbounds are tried at once when the server
  starts, and until one was, a balancer that goes by them takes any and not the
  default; one that is dead is left out by `random` and `round_robin` with no fallback
  set as well; and a proxy that does not answer a connection is left alone for 30 s, as
  one of several in an outbound always was, that connection going on through another
  proxy (after 4 s where the first says nothing at all). For UDP, HTTP proxies are left
  out, and for ten minutes a SOCKS5 proxy that refused to carry it; where none that will
  do carries it the flow is refused, and the application goes on over TCP through one of
  them: sent past them, a site would see one address over HTTP/3 and another without. A
  flow of QUIC that goes on from another port goes to the outbound that was chosen for
  it. A change of the file, as a user added, does not begin anew what is seen of
  outbounds, nor what webhooks were told.
- **The route tester.** `POST /api/routing/test` says where a destination
  goes by the server's routing, or by one not saved yet, for a user, an address
  and a way in where they are given: the outbound, the balancer that chose it, the
  rule that sent it there (or `default`), and the addresses looked up. A public
  tracker's name is BitTorrent to a rule that blocks that.
- **Names over QUIC** (`router.ReadFirstDatagrams`, `internal/quicinitial`, core
  v0.94.0). A client behind a tunnel device asks for addresses, so where a rule is for
  a name the server reads it from what the application sends first: from TLS and HTTP
  over TCP, and from the first packets of QUIC. Before that all that browsers open
  over HTTP/3 went by its address, around the rules for its name. Those packets are
  protected with keys made of the connection ID that is in them (RFC 9001, 5.2; RFC
  9369 for version 2), which hides nothing from anyone on the way. A browser's
  ClientHello, with a post-quantum key share, fills two datagrams, its pieces mixed
  and the name cut on purpose; they are put together by their offsets. The name is
  waited for no longer than 300 ms after the first datagram and in no more than 8;
  then, and at once where the first cannot be read, the address decides, as it always
  did. What was held goes on in its order. What begins no QUIC connection (calls,
  games, DNS) waits for nothing, and where no rule is for a name or a protocol nothing
  is read. With Encrypted ClientHello the name is the one in the clear, as over TCP.
  - A flow that is refused, because its name is blocked, or its proxy does not answer
    or carries no UDP, is not ended at once: for 30 s what comes is thrown away. Were
    it ended, the browser's next datagram would begin another, perhaps without the
    whole name, and that would go by its address. The browser goes on to TCP by itself.
  - A connection can go on in another flow: from another port, where a browser finds
    the line worse, or after a pause in which its flow was given up. That one begins
    with a packet (its first byte 0x40 to 0x7f) that gives no name. It goes to the
    outbound that the connections of the same device to the same address and port go
    to, or went to within the last five minutes (`router.Ways`: 1,024 of a device,
    65,536 of all). If some went one way and some another it is refused, and the
    browser stays on the port it had; if none is known, the address decides.
- **Torrents** (`internal/torrents`, `server/torrents.go`, core v0.92.0). The
  routing of every server begins with a rule that blocks BitTorrent,
  `{"protocol": ["bittorrent"], "outbound": "block"}`: a provider that is told of what
  a user shared turns the machine off. It is a rule as any other. It can be moved,
  be for some addresses or ports alone, send BitTorrent through a proxy, or be taken
  away, and the first rule that fits decides. A server that comes from an older
  version is given it as it starts, before its other rules, once (`torrents_rule` in
  its state file): not if it has a rule about BitTorrent, and not if its operator had
  allowed torrents by the key that core v0.92 and v0.93 had for it in place of a rule
  (`"torrents": "allow"` in the routing; `block` is still read, as the rule).

  Where a rule sends what an application speaks somewhere, a connection is held until
  its first bytes are read. For one that blocks BitTorrent nothing is held, and the
  first bytes alone would not do: BitTorrent is spoken over UDP too, most of its
  connections are encrypted from the first byte, and what a client asks and whom it
  finds is what gives it away. So each stream's first bytes, and the first four
  datagrams of each flow, are looked at as they go by, and what is BitTorrent's is
  asked of the rules as such:
  - what ends a stream or a flow: a peer's handshake, a request to a tracker over
    HTTP (`info_hash`) or UDP, a message of the DHT, the first packet of uTP, and
    the name of a public tracker (v2fly's `category-public-tracker`, from the
    server's own `geosite.dat` where that has it), asked for by name or in TLS;
  - an address and port that one of these went to is not reached again by that
    device for 30 minutes, over TCP or UDP (4,096 of a device at most, 65,536 of
    all): a client that is refused in the clear tries the same peer encrypted, over
    TCP, and over uTP, and this is what stops it there. Trackers over HTTP are not kept so, as a
    site may stand at their address too.
  What is refused is told in the log once in ten minutes a user, with how often and
  no address. It does not stop a client that is told to encrypt always and has its
  peers from a tracker nobody lists, or by hand: nothing of what it sends says what
  it is, and to refuse what only looks random would refuse other people's proxies.
  Tried with libtorrent, Transmission and aria2 and a file of 48 MB, which is there
  in 2 to 15 seconds otherwise: with every way of finding peers but that one,
  nothing of it arrives.
- **What is not on the internet** (`server/ready.go`, core v0.97.0). Next to that
  rule is one that blocks the list `private`, `{"list": ["private"], "outbound":
  "block"}`: the server's own machine, the networks around it, and the names
  `localhost`, `local` and `home.arpa`. The relay itself reaches none of those
  addresses in any case (§8.3). The rule says so where the operator looks, and holds
  for the names too, which a proxy would be asked for, and one on the same machine
  could reach. It is a rule as any other. A server that comes from an older version is
  given it as it starts, once (`local_rule` in its state file), after the one about
  BitTorrent: not if it has a rule about all of the list or of `geoip:private`, and not
  while its exit has `allow_private`. A rule that sends some of it somewhere, as
  `office.local` to the proxy there, stays before it. No application is waited for on
  account of it: a name of that list is not looked for in what is sent to an address on
  the internet.
- **Fragments of UDP** (`internal/udpfrag`, core v0.92.0). A datagram larger than
  the line takes (1,472 bytes over IPv4 on most) is sent in fragments by the system.
  Some providers take fragments of UDP for an attack, or drop them. With
  `"udp_fragmentation": "never"` (`GET`, `PUT /api/udp-fragmentation`; `allow` if not
  given) none leaves the server: every UDP socket it has, those of the ways in, of
  what its users send on, directly or through a proxy, and of its TURN relay, has
  the system refuse what does not fit (`IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER` set
  to `PROBE` on Linux), and mark the rest so that no router cuts it up. It takes hold
  at once, of the sockets that are open too; one that cannot be set so is not used.
  Novra's own ways never send as much, on a line that takes packets of 1,330 bytes or
  more, and on a smaller one QUIC goes over to packets of 1,228 bytes when its first
  are refused: only large datagrams of applications are lost.
- **A server with several addresses** (`internal/udpsrc`, core v0.96.0). Its ways listen
  on all of them. Over TCP the system answers from the one a client came to; over UDP it
  sends from the one it picks for the way out, as a rule the first of the line, unless it is told.
  Before, whoever came to another address over QUIC, WebRTC, TURN or DNS got the answers
  from one they had not asked, and their system or their NAT dropped them: the way did not
  connect. (Over HTTP/3 it did: QUIC's library sees to it where it has the socket itself, not
  one of Novra's before it.) Now the system says with each packet which address it came to
  (`IP_PKTINFO`, `IPV6_RECVPKTINFO`), and is told to send the answer from there. What has to be
  known of a client for that (the address, and the socket, where a way has a range of ports) is
  kept for ten minutes after it was last heard of, of 131,072 at most, and nothing is ever
  looked through: anyone can send packets from any address. An address that is gone from
  the machine is not sent from. On Linux, where servers run; elsewhere it is as the
  system has it. Four addresses of one server, over QUIC, WebRTC, TURN and DNS: before, one of
  four was answered from, now all; the processor's part of a download is 1 to 3 in a hundred more.
- **Lists from addresses.** `PUT /api/geo` names where the routing's
  `geosite.dat` and `geoip.dat` come from, and more lists that rules name as
  `ext:FILE:TAG` (Iran's, for one, from Chocolate4U/Iran-v2ray-rules). They
  are downloaded at once and every `every_h` hours (a day if not said),
  each checked as the routing reads it before it takes the place of the old
  one, and the routing reads them without the server starting again.
- **LightWarp.** The LightWarp on the same machine (iprodev/LightWarp, a
  pool of WARP tunnels served as SOCKS5 on `127.0.0.1:40000`) is an
  outbound like any other for the routing, for sites that refuse the
  server's own address. `GET /api/lightwarp` reads its status over its API
  (`127.0.0.1:9090`), its tunnels can be checked, rotated and given new
  accounts from there, and `renew_h` gives them new accounts one by one,
  spread over that many hours. `POST /api/lightwarp/install` asks the root
  helper to install it with a number of tunnels, or remove it.

**The server's configuration** is one JSON file,
`/etc/novra-server/config.json`, readable by its owner alone:

```json
{
  "key_file": "server.key",
  "keyless": false,
  "exit": { "mode": "relay", "allow_ports": [] },
  "inbounds": [
    { "type": "tls", "listen": ":443", "address": "203.0.113.7:443",
      "name": "example.com", "certificate": "self", "decoy": "" },
    { "type": "reality", "listen": ":8443", "address": "203.0.113.7:8443",
      "target": "www.example.org:443", "server_names": ["www.example.org"] },
    { "type": "cdn", "listen": ":80", "host": "cdn.example.com",
      "path": "/3f9c41d2a7b05e86", "address": "cdn.example.com:443" },
    { "type": "quic", "listen": ":443", "address": "203.0.113.7:443",
      "name": "example.com", "ports": "20000-20100", "obfs": "" },
    { "type": "dns", "listen": ":53", "zone": "t.example.com",
      "resolvers": ["8.8.8.8", "1.1.1.1"] }
  ],
  "users": [
    { "name": "hemn", "key": "<64 hex digits>", "quota": "50GB",
      "expires": "2027-01-31", "disabled": false }
  ],
  "api": { "listen": "127.0.0.1:8090", "token": "<random>", "tls": false },
  "state": "/var/lib/novra-server/state.json"
}
```

- An inbound is a way in: its type, where it listens, and what a link needs
  to reach it (`address` and `name` for `tls` and `quic`, `address`,
  `target` and `server_names` for `reality`, `host`, `path`, `address`
  and its `clean` addresses for `cdn`, `zone` and `resolvers` for `dns`).
  A `dns` inbound keeps the answers to queries marked as twins (§6.2) for
  the copy that comes late, within `twin_memory_mb` in all (64 by default)
  and `twin_memory_client_mb` for one client (4), the oldest going first.
- `"exit": {"plain_names": true}` passes plain DNS to 1.1.1.1, 1.0.0.1,
  8.8.8.8 and 8.8.4.4 on as it comes; by default the relay asks it there
  over HTTPS itself, on a connection it keeps (plain if that fails), so
  that names a client on a way over DNS asks plain through the tunnel
  (§5.2) are encrypted again from the server on.
- **The management API** listens on the machine's loopback unless told
  otherwise, and asks for the token as a bearer token: users listed with
  what they have used, one added (its key made, its link returned), changed
  (quota, end date, days added, turned off or on, count reset) or removed,
  a user's link, the server's totals, and a reload. Changes are written back
  to the file in one step, one change at a time (two at once each took the
  file as it was, and one was lost); users' public keys are worked out once
  and kept, so that with 10,000 users a change takes about 50 ms, not a
  second. `POST /api/users/batch` (`{add, change, delete}`, at most 20,000)
  makes many changes on the file together and writes it once, each change
  checked on its own and its result said (`{results: [{op, name, ok, error,
  user}]}`); a batch with nothing it can make writes nothing. A batch and
  `PUT /api/shared` may be 32 MB; other requests 64 kB. With `"tls": true` it is served over HTTPS,
  with a certificate the server makes for itself (`api.crt`, `api.key`
  beside the file), which a client checks by the SHA-256 of its public key
  (its pin, logged at start); the status also says the server's version and
  since when it runs. That is how NovraPanel, in a repository of its own,
  reaches the servers it manages: `novra-server panel` turns it on and
  prints what the panel asks for, in one line, or `install.sh -join` hands
  that line to the panel itself. The file notes the panel that manages its
  users (`panel`, `PUT /api/panel`). A server is brought up to date from
  the panel by asking (`POST /api/update`): the server, which runs as its
  own user, writes `update-request` beside its file; a root service the
  installer sets up (a systemd path unit, and `updater` beside the file to
  say so) runs the installer for that version and writes
  `update-result.json`, which `GET /api/update` gives back.
- A server is taken whole, to be put back on this machine or on another
  (`server/backup.go`, core v0.111.0). `GET /api/backup` gives its
  configuration with its users, its key, certificates and host keys (those of a
  way that are elsewhere on the machine too, and a list of the routing's that
  someone put there by hand), what each user has used and when they were last
  connected, which rules its routing was given (`state.json`'s), and how many
  tunnels LightWarp has where the server had it installed. What is the machine's
  own is not in it: the API's address, token and certificate, how LightWarp is
  reached, where the state is kept, the log, the history, the reports.
  `POST /api/restore` takes the same, up to 32 MB, whole or not at all: each
  key and certificate is read, and the routing with the lists it will have
  (those with an address are downloaded), before anything is written. Then all
  of it is written into `restore.new` beside the file, which one rename makes
  `restore`; the server starts again by itself, and puts what waits there in
  place, by renames, before it reads anything. However it ends meanwhile it is
  after the next start all as it was or all as the backup has it. What users
  have used is taken into the book then, each user's larger count, so that what
  the server wrote as it ended is not lost and nobody's is less. With `to`, the
  address of another machine, the addresses of the one before are this one's in
  the ways, their hosts, relays and peers, and a way that listened on an address
  this machine does not have listens on its own; names stay. A certificate that
  an authority signed for the address before gives way to the server's own, and
  one that another program kept up elsewhere is copied beside the file. The
  answer says each of these (`moved`).
- The public package `check` tries each way of a link from where it runs
  (built alone, timed, then a stream out through it) and says in a word why
  one did not connect (timeout, refused, reset, closed, tls, name, user,
  out): a panel tries a server's ways from outside it.
- `novra-server init` writes a first configuration (keys, certificate, a
  first user); `novra-server user add|list|show|set|del` changes users and
  has a running server reload; `novra-server user show NAME -qr` prints the
  link and its QR code in the terminal. `install.sh` does the first two and
  prints the first user's link and QR code; on a server installed before,
  it turns the old settings into a configuration with `keyless` on, so the
  old links keep working, and adds a first user.
- The old way of running, with flags (`run -zone … -key …`), stays and
  serves DNS alone, keyless, as before.

**Phases.** 1: the handshake with users, the configuration file, users with
quota and end date, the management API, the `tls` way, links with every way
(`tls` and `dns`), the account in the status, dnstt compatibility removed,
the installer. 2: `reality`, `cdn` and `quic`. 3: moving between ways without
a break. 4: one session over several ways at once; the panel's repository.

**Moving between ways, and several at once (phases 3 and 4).** A session
outlives the connection that carries it, and can be carried by several at
once. A user's client offers `noise.Ways` in its handshake (one byte of
flags in the first message's payload, which servers before it ignore, and since
core v0.105.0 a second, the payload's last); a
server that keeps sessions (`session.Sessions`, one for every way it has)
answers with the features it takes after the refusal byte, which clients
before it ignore. Links without a user key (NK) cannot ask. (`noise.Resume`
was phase 3's first version, with one way at a time, in core v0.32.0; it is
no longer offered or taken, so those ends speak plain sessions with these.)
Where both agree, smux runs over a durable connection instead of a way's
Noise channel:

- Over each way's Noise channel the two ends speak in frames: type, a
  two-byte length, the payload. The client's first frame on a way is a hello
  (version 2; a new session, or the 16-byte name of one this way is to carry
  too; standby or split; the bytes of it the client has received in order);
  the server answers with a welcome (new, joined, or gone) and the same of
  its own. The hello is sent inside Noise, after the handshake, so a
  replayed first message takes nothing over; the server keeps sessions by
  the user's key and the name, so only that user's client can add a way to
  one. A client told gone starts a new session on the same connection.
- Data frames carry their place in the session, so any way can carry any
  bytes: the far end puts them in order and drops what it had. Acks say how
  much was read (the sender frees it) and how much came in order (the sender
  forgets it was under way); and, where both ends have `noise.Times` (core v0.104.0),
  when that came, by the clock of the end that says so, in 4 bytes more. Each end keeps
  what it wrote until it is read, up to 16 MiB, and each way has at most 4 MiB under
  way; no more than about a second of its line, on the client from core v0.85.0 on and
  on the server from v0.104.0 (§9.3, "Downloads that leave room").
- Each end pings each way (a token, answered with a pong that carries an
  ack): at once when it is added, after 10 s without a word, and when what
  it carries has not arrived after twice its round trip (at least 300 ms).
  A way whose ping goes unanswered for four round trips, at least 1.5 s,
  while another answers, is passed over: what it had under way goes on the
  others, and it carries again when it answers, beside others only once it
  has answered for a while (§9.3). The client gives a way up
  after 25 s without a word, one over DNS after 45 (core v0.110.0: there are
  lines on which now and then no resolver answers for ten seconds to thirty, and
  another way would go over the same ones, and have all to say again that was under
  way on this), the server after 70 s; the client sooner, once
  a ping has gone unanswered and nothing at all has been heard on the way
  for 8 s (or eight round trips, if longer), as where the network it was on
  is gone and nothing says so, while another way has answered for a second
  (six where the only others that answer are over DNS, core v0.75.0: a line
  that stalled lets their fresh queries through at once, and what TCP sent
  only once the system sends it again). So is a way judged that takes no
  more, as one over DNS does when its window is full, while the write to it waits
  (`watchWrite`, core v0.75.0): its writer, which looks at it otherwise,
  is in that write, and until then such a way kept what it had under way
  until it was given up. A way that is slow and carries goes on, since
  what it carries is heard. smux's own keep-alive is off for these sessions.
- **Standby** (the default): a session's bytes go on its best way, the first
  one, or the quickest of those that answer when it is passed over or lost;
  the others are kept up by pings and take over at once. **Split**: they go
  on every way that answers, each taking the next bytes as it can send them.
- A session without a way waits: the client for 2 minutes, the server for
  3, then it ends. A user has at most 16 sessions on a server; past that the
  one used least lately ends.
- On the client, the chains of one engine connection that reach the same
  server for the same user (`config.Chain.Peer`) share one session, held in
  the engine's keeper (`transport.Keeper`, one per connection); each chain's
  session stage adds its own way to it, and makes its way again at once when
  it is lost (the network changed, a middlebox reset the connection). When
  that fails, the stage tells the engine (`transport.Troubler`), which
  probes now instead of at its next look; and if the session has no way at
  all, a new stream waits for one, for as long as the session has been
  without a way less than 8 s, and then fails (`errNoWay`), while the open
  ones wait on: what is opened while a way is made again, as when the phone
  moves from Wi-Fi to mobile data, is not seen to fail. The
  chains raced in a round add their ways too, and those not chosen take
  theirs back. A lost path makes the engine give the chain up; the session
  of a chain it had chosen (`transport.Inheritor`) does not end with the
  last chain that carries it, but waits, and the chain chosen next carries
  it on.
- While connected, the engine keeps, beside the chain it chose, as many more
  of the profile's chains to the same server as `settings.ways.most` asks
  (2 by default; 1 with `ways.mode` `one`): in standby the profile's other
  ways first, then the chosen one's again; split, the chosen one's again
  first, since a second connection of the best way is what gets around a
  censor who slows each connection. A chain kept whose way is down for 10 s
  is let go, and not tried for 30 s. When the chosen chain's own way is down
  for 3 s (`transport.Standing`) while a chain kept carries the session,
  that chain takes its place. The status lists the chains kept as `extra`.
- **DNS is the last resort.** A way over DNS (`config.Chain.OverDNS`: the
  DNS carrier, or `noise-kcp`) answers pings soon, its queries being small,
  and carries little. So it carries a session's bytes only while no other
  way answers, however much sooner it answers: a way not over DNS that joins
  takes them at once, on the client and the server alike
  (`ServerConfig.OverDNS`), and one passed over takes them back as soon as
  it answers again. Beside DNS alone, a way whose ping waits behind what it
  carries is not passed over while what it carries still arrives. Split
  leaves DNS out while another way answers. Connecting, the chains over DNS
  are raced once every other came to nothing, wherever they stand in the profile, or
  beside them after ten seconds; connected, one is made as soon as the ways in use are in
  trouble, and carries the session until another does (§9.3, *DNS beside the others*); kept
  beside, they come after every other; and when the chain chosen is over DNS, a chain kept
  beside it whose way is up takes its place at once. A session has one way
  over DNS: a newer one takes over what the older had under way, at once,
  on both ends (core v0.75.0).
- **Streams take turns over DNS** (core v0.75.0). A session's bytes go in
  the order they were written, and each stream may have a mebibyte under
  way before its far end reads it. Over DNS, at some tens of kilobytes a
  second, a download put that mebibyte ahead of whatever came after it: a
  new connection beside it opened after 22 s (20 queries a second and
  resolver, TXT), 46 s (with 10 % lost each way), 93 s (40, in A) or not
  within seven minutes (20, in A, 10 % lost), and nothing sent on it went
  before that. Now, while a way over DNS carries the session, what the
  streams have to say waits in them, and each writes a little in its turn
  (`internal/session/room.go`). The same connections opened in 3, 4, 9 and 19 s;
  what the way carries in all is the same. What the session had taken in before it
  came to DNS from another way still goes first.

  Since core v0.110.0, for lines that carry a few kilobytes a second:
  - *How much waits* goes by what the way carries: about a quarter of a second of it in
    the session, as in the connection below (§8.1), and a turn is half of that, 512
    bytes to 4 KiB. It was 16 KiB, and a turn 4, of 80 in all at the server and 47 at a
    phone, tens of seconds on such a line, and a messenger
    begins anew after twelve in which nothing came, and asks for everything again.
  - *Whose turn it is* goes by who has least to say, what waits behind it in the socket
    counted (`transport.Backed`: `SIOCINQ`, or the phone's own stack): what is small is over soon.
    Of an application's datagrams nobody knows what is to come: what they said in the last
    seconds is taken for it. Of those with 48 KiB or more to say one goes on, for 256 KiB
    or until it is done, and then the next: of two
    that go by turns both are done when the last would be.
  - *What an application had left to say* when it closed its connection is dropped after a
    second, by the client alone, over DNS alone, and only to ports 443, 80 and 5222
    (`transport.EndsWhole`): what speaks there is done with a connection that it closes.
- **A way over DNS its answers have outgrown** (core v0.75.0). The server
  sizes the packets of a KCP connection once, by the record type of its
  first queries. Where the network then stops that type, and the resolvers
  go on in a less roomy one, no answer has room for those packets. Until
  v0.75.0 the connection stood still for good, its queries answered with
  nothing. Now, once no resolver in use has carried a type as roomy for
  0.75 s (`transport.Outgrower`), the client makes another DNS connection
  at once, under an ID and in a type of its own, joins the same session
  with it, and lets the old one go; nothing open through the tunnel is
  lost. In the test (two resolvers, TXT dropped in a download), something
  comes again within 5 to 7 s; before, nothing did.
- The server keeps a session's pass from the connection that began it: what
  each way carries is counted under it, its cut ends the session (and tells
  the client, which does not wait), and a connection that adds a way lets
  its own pass go, so the user has one session, not two.
- **Lanes** (core v0.45.0). What one connection carries arrives in order:
  a byte of one stream waits behind every byte sent before it on the
  connection, a download's among them, and behind any of them lost and
  sent again. Measured through a link of 20 Mbit/s and 100 ms that lost 1 %
  of packets at random, small requests beside a long download, both in one
  session over the TLS way, took 367 ms at the median and 468 at the 90th
  percentile, against 101 ms with nothing beside them; over the QUIC way,
  whose one stream carries the session, seconds. So where the server keeps
  sessions that can move, a way not over DNS carries several sessions,
  each over a connection of its own (`transport.Env.Lanes`,
  `settings.ways.lanes`, 1 to 4, 2 by default), and a new stream goes on
  the lane least busy: what it moved lately (smoothed over a second), what
  it has written and not yet had read, and its streams; since core v0.104.0 of
  those lanes that answer as soon as any (§9.3). With two lanes, the
  same requests beside the download took 103 and 122 ms; beside two
  downloads they need three. The first lane is opened first; the others
  beside it, holding nothing up, and again after 10 s when one could not
  be. Each lane is shared, as the first was, with the other stages' lane of
  the same place (its own name in the engine's keeper), and is made again,
  renewed and let go on its own; the engine judges a stage by its first
  lane. A stream stays on the lane it opened on. On the server a lane is a
  session like any other: the user's sessions are counted together, and
  their devices by name.
- **The server's ways over TCP ask for BBR** (core v0.45.0) for their
  connections where the system lets a program choose it: on Linux, with the
  module `tcp_bbr` loaded and `bbr` among
  `net.ipv4.tcp_allowed_congestion_control`, which NovraServer's installer
  sets, changing nothing else on the machine (`NOVRA_TCP_CONGESTION`
  names another, or `system`). Where packets are lost, CUBIC, Linux's own,
  takes each loss for a full path; through the same link, a download over
  the TLS way carried 0.8 to 1.9 Mbit/s with CUBIC and 16.8 to 17.2 with
  BBR at 1 % loss and 100 ms, and 0.5 against 11.1 at 2 % and 150 ms. The
  way over QUIC has a BBR of its own (below).
- **The way over QUIC sends by BBR** (core v0.102.0), at both ends: what the
  user downloads the server sends so, and what is uploaded the app. It is
  always on, and nothing of the system's is needed for it. The control is the
  core's (`internal/bbr`), after what is published of BBR: it measures what the
  line delivers in a second and how soon an answer comes at the soonest, and
  keeps about twice as much under way as the two together hold, and sends no
  faster than was delivered but for a try now and then. quic-go's own (NewReno),
  which it had until then, takes every lost packet for a sign that the line is
  full. quic-go does not let its control be changed from outside; so the core
  has a copy of it with that one door more (`internal/quicgo`, its `README.md`).
  Measured with the real programs over a line made for it, one connection, the
  medians of five runs of 40 to 60 s: what came through, KB/s, and how long an
  answer to a small word took beside it.

  | 100 ms there and back, 20 Mbit/s each way | down: NewReno | BBR | up: NewReno | BBR |
  |---|---|---|---|---|
  | nothing lost | 2,351, 0.33 s | 2,328, 0.34 s | 2,484, 0.32 s | 2,452, 0.28 s |
  | 1 % lost | 213, 3.82 s | 2,289, 0.33 s | 225, 0.59 s | 2,362, 0.32 s |
  | 2 % | 144, 5.63 s | 2,200, 0.34 s | 159, 0.71 s | 2,313, 0.34 s |
  | 3 % | 123, 6.91 s | 2,119, 0.36 s | 120, 0.65 s | 2,224, 0.34 s |
  | 3 %, 250 ms there and back | 48, none in time | 1,088, 0.57 s | 54, 0.89 s | 1,086, 0.61 s |
  | 12 Mbit/s down, 0.72 up, 0.2 % lost | 483, 1.69 s | 1,400, 0.56 s | 90, 0.71 s | 88, 0.60 s |
  | no queue in the line at all | 1,793, 0.43 s | 2,308, 0.33 s | 1,751, 0.31 s | 2,378, 0.28 s |
  | 2 Mbit/s, what is over it thrown away | 9, none in time | 227, 3.41 s | 18, 1.61 s | 245, 0.50 s |
  | 1 % lost, and the phone's address another every 20 s | 217, 3.79 s | 2,257, 0.34 s |  |  |
  | each port stopped after 40 to 56 packets (140 ms, 12 and 3 Mbit/s) | 149, 5.41 s | 225, 3.57 s | 278, 0.54 s | 361, 0.51 s |
  | the same, with 1 % lost | 124, 6.46 s | 216, 3.59 s | 150, 0.67 s | 361, 0.53 s |

  A line that stands still for 4 s every 30 s does as before, and so does one of the
  server's ports alone where each is stopped (108 down and 26 up; 119 and 26 by
  NewReno). Beside a download over plain TCP on the same line it takes 26 % of
  what comes, where NewReno took 10 %.
  - *What is under way* is quic-go's count, asked for each time: it takes
    packets off it that were neither acknowledged nor lost (a probe for the size
    of packets, keys that were dropped), and a control that counts itself drifts
    upwards until it takes the line for full for good.
  - *Where there is nothing to send*, as in a chat, or where the app holds an
    upload back, what was measured says nothing of the line, and the estimate
    does not go down for it.
  - *Where the app goes on over another of the server's ports* (§9.3) the path is
    the same, and all stays as it was. Where the phone's address changes too, by a NAT
    that gives a new socket another one, what was known says nothing of the new
    path: both ends begin anew, and a second or two later the line is full again.
  - *Where an operator slows a line by throwing away* what is over a rate, with
    no queue, a loss does tell something: one of more than 15 % of a round ends
    the beginning, and each try for more.
  - Packets are as large as before, 1,252 bytes (1,200 at the most since core v0.109.0: *Large
    packets that are lost*, §9.3), and are acknowledged as before.
  - The line in the log that says how a way over QUIC ended, at both ends, has
    the control, how many packets this end sent, how many in a hundred of them
    were lost, and how long an answer took (`control`, `packets sent`, `lost`,
    `round trip`): until then nobody knew how many the lines of Iran lose.
  - *What it costs.* A gigabyte takes as much of the processor as before, at both
    ends, and as much memory. Packets leave together, some time apart, whatever
    is acknowledged meanwhile: each time costs more than the packets do, and
    without that an upload took a tenth more of a phone's processor. It is as long as six
    packets take at the pace, one to four milliseconds (core v0.105.0; one, until then), so
    that on a slow line they leave one by one.
    Up to 64 may leave together (core v0.104.1). Until then it was 8, as many as
    wait in quic-go for the system to take them, and one phone got no more than
    some 57 Mbit/s over a line of a gigabit 20 ms away; now 280, as by NewReno.
- **HTTP/3 sends so too** (XHTTP over HTTP/3, core v0.102.0), at both ends: straight
  to a server what is downloaded and what is uploaded; through a CDN what is
  uploaded, up to the CDN, which sends what comes down by a control of its own.
  Medians of three to five runs, KB/s, by NewReno and by BBR:

  | | straight, down | straight, up | through a CDN, up |
  |---|---|---|---|
  | 1 % lost (100 ms, 20 Mbit/s) | 258, 2,295 | 218, 2,389 | 230, 1,748 |
  | 3 % | 126, 2,124 | 122, 2,206 | 124, 1,653 |
  | each connection stopped after 1.4 to 2.5 s (140 ms, 12 and 3 Mbit/s) | 716, 1,112 | 148, 211 | 143, 152 |
  | after 40 to 56 packets | 23, 33 | 23, 28 | 9, 15 |

  A page takes 9.2 s in place of 12 straight to a server that is stopped so, and
  16.9 in place of 19.1 through a CDN. WARP goes by quic-go's own, as before.
- **Data channels send so too** (`internal/rtc/sending.go`, core v0.110.0): over the
  WebRTC ways, straight or through a relay, a server sends by the same BBR, and so does
  the engine's own client; what a phone uploads its WebView sends, by its own control.
  pion's SCTP halved what it had under way for each lost packet, and began again from a
  single one where nothing was acknowledged for a second. Nor does it let its control be
  changed from outside. So what it sends is taken over between it and DTLS: SCTP is told at once
  that its DATA arrived, and when each packet leaves, which were lost and that they go again
  is settled there, by the far end's acknowledgements (SACK), as QUIC does it
  (RFC 9002): lost is what left three packets, or an eighth of a round trip, before one
  that arrived. On the wire it is SCTP as before, and a browser at the far end sees
  nothing new. Seconds for a megabyte that real Chrome takes, three runs each, straight
  from the server; through a relay it is the same:

  | 10 Mbit/s, 100 ms there and back | by pion's control | by BBR |
  |---|---|---|
  | nothing lost | 1.5 | 1.2 |
  | 2 % lost each way | 8.4 to 10.2 | 1.2 to 1.3 |
  | 5 % | 16.9 to 27.1 | 1.3 to 1.4 |
  | 10 % | 34 to 40 | 1.5 to 1.7 |
  | 40 KB/s, 230 ms, 2 % lost: half a megabyte | 18.9 to 19.2 | 15.9 |
  | 60 Mbit/s, 60 ms, 0.5 % lost: 20 MB | 64 to 65 | 3.4 |

  Through the app on an Android emulator, the channel opened by its WebView, a megabyte with
  5 % lost took 17 to 24 s, and takes 1.2 to 1.7 in Chrome 113 and 2.1 to 2.6 in Chrome 91,
  whose SCTP was another one.

  - *Little is taken on before it can leave*: what goes in some ten milliseconds, where
    it was a megabyte whatever the line. And a message, which the far end reads once all
    of it is there, is what goes in 20 ms, from one packet up to 16 KB. On the line of 40
    KB/s a word said beside a download is answered after 0.8 s in the middle, and 95 of
    100 within 1.6, where it was 1.3 and 2.2; that is so with a client from before too, as
    it is the end that sends that matters.
  - *A browser tells of twenty gaps at the most* in what came. What is after the last one
    it tells of is not taken for lost: it may be there.
  - *Nothing waits for a clock of seconds.* What is not acknowledged goes again after a round
    trip and a little, three times, before it is waited for longer. And of the two ends that
    make an association one is ready before the other: where the word of that was lost, the
    other let go of what came until it had asked again a second later, or three, or seven. Who
    sends DATA is ready, and SCTP is told so. Of a thousand connections that lose ten packets
    in a hundred each way the last to have its first 64 KB had them after 1.2 s; at fifteen,
    after 1.9.
  - The processor does no more than before for it, at either end.
- **What a phone costs a server** (core v0.105.0). Much of a server's work for a phone over the
  scrambled ways was to hide what was random already, and to hand the system one packet after
  another; and each connection held its buffers for as long as it was there, quiet or not.
  - *What is sealed is not hidden again.* After its first pieces scrambled TCP hides of each
    message the length alone (§9.3), and scrambled QUIC of each packet the first 64 bytes, but for
    the handshake's. The keys are made with another label than before, so an end from before gets
    no answer, as one that does not hold the secret, and goes on to its other ways.
  - *AES-256-GCM where both ends' processors do it* (`noise.AES`, `noise.FastAES`): each says so
    in the handshake, and what comes after it is sealed so, with the keys the handshake made; with
    ChaCha20-Poly1305 anywhere else, and with an end from before. It goes 1,180 MB a second in
    place of 540.
  - *Many packets at once* (`udpsrc.WriteSegments`, `udpway.Segments`). On Linux 5 and later what
    leaves together of a QUIC connection, scrambled or not, is given to the system as one, which
    cuts it into packets (`UDP_SEGMENT`). Where a card or a line does not take that they go one by
    one from then on, and always do with `QUIC_GO_DISABLE_GSO=true` in the server's environment.
  - *Buffers while they are of use.* What reads a way, what writes it, the channel and smux borrow
    theirs once something has come, or is to go, and give them back.

  Measured by turns on one machine of two processors, which twenty phones downloading together
  kept busy (100 ms, half of them losing 1 %), and with a hundred phones that had each fetched a
  page and were quiet for four minutes:

  | | v0.104.0 | v0.105.0 |
  |---|---|---|
  | scrambled TCP, of a processor for each GB | 6.7 to 8.2 s | 3.5 to 3.7 s |
  | scrambled QUIC | 12.9 to 14.7 s | 8.6 to 10.6 s |
  | memory for each quiet phone, scrambled TCP | 1,544 KB | 328 KB |
  | the same, scrambled QUIC | 1,467 KB | 602 KB |
  | one phone over QUIC, 1 Gbit/s and 20 ms | 54 to 59 Mbit/s | 284 to 288 Mbit/s |
- **Ways let go, and connections renewed** (core v0.45.0). Where the
  handshake also agreed on `noise.Leave` (a client offers it with
  `noise.Ways`; a server from v0.45.0 takes it), either end can let one of
  a session's ways go without losing or sending again anything it carried:
  it stops sending the session's bytes on it and says LEAVE there (type 8,
  with an ack); the far end stops too and answers LEAVE, after which
  nothing more of the session comes on the way; the end that asked sends
  its last ack there and closes it. What either sent on the way has then
  arrived, and is known to have; neither takes the way for lost. Without an
  answer in 10 s the way is closed all the same, and what it had under way
  goes on the others. A client renews its ways' connections so
  (`transport.Renewal`, `settings.ways.renew`, on unless `"off"`; sooner where the
  network was seen to stop them, "How much a network lets a connection carry"): each
  session stage, for its own way not over DNS, makes a new connection once
  the one it has is older than a time picked at random between 20 and 40
  minutes, or has carried between 512 MiB and 1.5 GiB, joins it to the
  session, and lets the old one go. A connection that carries one session
  for hours, and gigabytes of it, is one a censor may single out, and one
  that a censor who slows each connection slows the longer it lasts; a
  connection that lasts a while and is followed by another is what browsers
  make. The figures are a judgement, not a measurement. A new connection
  that cannot be made leaves the old one carrying, and is tried again a
  minute later, doubling to 15. With a server from before, nothing is
  renewed. What is to be sent again goes before anything else on a way,
  whatever the way already has under way (before v0.45.0 it waited for
  room, and a way that fell silent in split beside another whose window was
  full of later bytes left the session stuck: the far end could not say it
  had those until the gap came).

Phase 4's ways are in core v0.33.0. What is known of them: the durable
connection carrying megabytes both ways at once while its way is cut every
15 ms, split over three ways (each carrying its share), and in standby
taking over within half a second when its way falls silent; sessions coming
back over the same TCP way cut three times mid-transfer, shared by stages
of two TCP ways in standby (the second carrying everything once the first
falls silent), split over three, moved to another way when the first is
shut for good, a server that forgot the session, servers and links from
before; and the engine, end to end with the real server: in standby a
connection open through the tunnel carried on by the QUIC way kept beside
1.2 s after the TLS way is shut mid-transfer, the QUIC way then taking the
TLS way's place; one way at a time, the connection taken up over QUIC in
about 4 s; split, three TLS connections carrying one session. With the real
programs and a firewall dropping every packet to the TLS port without a
word, mid-download: the download lost under a second (it lost about 30 s in
phase 3), and the engine moved to the QUIC way 7 s after the drop. Not
known: any real network's breaks, a phone moving between Wi-Fi and mobile
data, and censors.

Phase 2 is in core v0.31.0 (2026-12-10). What is known of it: each way end
to end in the `server` package's tests with the real stages — reality
against a stand-in real site (clients in; browsers, other names, plain HTTP
and a client with another server's key get the site), the CDN through a
stand-in CDN (a TLS reverse proxy with a certificate an authority signed,
passing the WebSocket on over plain HTTP, as Cloudflare does), QUIC moving
between four ports every second while megabytes go through, and QUIC
scrambled (another password, or none, gets nothing); the note checked with
the real hellos of Chrome, Firefox and Safari, in one record and in pieces.
Not known: a real Cloudflare, a real target site, and any censor's view of
any of it.

Phase 1 is in core v0.29.0 (2026-12-10). What is known of it: the server
from its file, both ways, the decoy, quotas and their cut (at most one
write gets past it), the API, keyless clients and the state file, in the
`server` package's tests; the engine showing the account and stopping on a
refusal, end to end; the real `novra-server` and `novra` against each other,
over TLS; and the installer on real machines (Ubuntu 22.04 and 24.04, x86-64
and ARM), taking over a server set up before the file with its old links.
Not known: a VPS with a real domain, any network inside Iran, how censors
treat the TLS way's self-made certificate seen by an active prober, and
Let's Encrypt, never run.

---

## 9. Discovery and the connection ladder

### 9.1 Resolver scanner

`novra scan` (package `internal/scan`) grades each resolver with up to four
probes, stopping at the first that fails:

| Probe        | Passes when                                                                    |
|--------------|--------------------------------------------------------------------------------|
| reach        | an `A` query for a random name in the zone comes back `NOERROR`; only the tunnel server answers that way (§7.3), so the resolver reaches it |
| long names   | the same with the longest name the tunnel will send: 253 characters, or about half with stealth names |
| tunnel       | a real tunnel poll comes back with an answer in the record type the tunnel will use (TXT, AAAA or A; in `auto`, each in turn until one does, which is noted), so answers of its type and size get through |
| hijacking    | informational: whether a name under `.invalid` gets invented records           |

Every name is random, so caching cannot fake a pass. Input is a list of
resolvers in any form of §6.2, each probed over its own transport, and CIDR
ranges, which may have `tcp://` or `tls://` in front (up to 65 536 addresses
per scan), probed 64 at a time. With `-link` and `-top N`, the scan prints the link again with the N
fastest working resolvers.

**Finding resolvers** (implemented, `internal/discover`). Where none of a
chain's own resolvers reaches its server, from where the device is, the
engine looks for others before it gives the chain up:

- Each attempt at a chain over DNS starts from the resolvers found for it
  on this network before, then the user's own (`dns_tunnel.resolvers`) and
  its own — or the user's alone, with `dns_tunnel.mode` `replace` — without
  those the user left out (`dns_tunnel.off`), in the record type
  `dns_tunnel.record` says (`auto` by default, each resolver starting in the
  type learned for it on this network). A quick look first (the reach probe
  alone, 3 s, all at once, done at the first answer) says whether any of
  them reaches the server. Where the chain says where its server is, that is
  asked itself at the same time (§6.2, core v0.88.0): its answer ends the look as
  well, and no other resolver is searched for. Over what it answered is
  remembered for the network (`"it "` before the chain's digest), or that it did
  not while a resolver did: then it is left alone there for 30 minutes, 2 hours,
  and then 12 each time, unless no resolver reaches the server either.
- If none does and `discovery.enabled` (the default), candidates are taken
  from the lists `discovery.lists` names, in that order, and graded with
  the scan's four probes, 32 at a time, 4 s each, a service at a time (the
  first address of each service, then the second: no service is asked much
  at once), until resolvers of four services carry the tunnel, then for 2 s
  more for up to eight services, at most two resolvers of each, the fastest
  first, or until 45 s have passed. A search counts services
  (`carrier.ServiceOf`, §6.2), not addresses: Google's UDP and TCP are one.
  The lists: `system`, the network's own resolvers (on Android, those the
  phone was given); `iran`, public resolvers inside Iran
  (`internal/resolverlists/lists/iran.txt`); `global`, those of the large
  operators over UDP, TCP, TLS and HTTPS (`lists/global.txt`). They come
  with the program and are never fetched.
- What is found goes first in the chain, and is remembered for the
  profile, the network and the chain (by its digest; at most 24, for
  six chains, with what else is known of each), so that the next attempt there starts from it and does
  not search. Nothing found is said once in the log; one chain is not
  searched for again on one network within ten minutes.
- While a chain over DNS is connected, the engine looks at its resolvers
  every 30 s: it remembers for the network the record type each that
  answered is asked in (those not in TXT, at most 24) and the rate each
  service banned the device at (72 hours, `"br "` before the chain's
  digest); and while resolvers of fewer than three services answer, it
  looks for more, at most every two minutes, until six services answer:
  among the user's own, the chain's and the lists', none of a service that
  answers for the chain or banned it, and none it asked for the chain in
  the last hour; what it finds is added to the chain as it runs. It looks for
  none while the chain's server answers itself.
  `engine.resolvers` (§11) lists them, how each fares, their services, the
  services banned, and which the user left out.
- `scan.start` makes the same search on demand, with the user's own
  resolvers and the chain's as candidates too, until it has twelve
  services, never asking a service the chain, connected, found banning it,
  and tells how it goes as it goes (§11); with `keep`, what it finds is
  written into the profile, before the chain's own. `novra scan -lists
  system,iran,global` searches the lists from the command line.

The lists ask about the tunnel's zone of resolvers that may log it. That is
no more than the chain's own resolvers see, and the zone is no secret from
a resolver that carries the tunnel; `discovery.enabled false` keeps the
engine to the resolvers the profile names. The Iranian list is of
operators' published addresses and has not been tried from inside Iran. It
is the only list of one country's resolvers so far: in a shutdown the
domestic resolvers are what still reaches the outside, and lists for China,
Russia and others are to come once there are addresses to trust; until then
the network's own (`system`) are where a search starts everywhere.

### 9.2 The ways to WARP

WARP's endpoints are many, at the same addresses for everyone. A network that
stops some of them, or that judges a connection by its first packets, may let a
handshake with one through and nothing after a dozen packets. So where WARP is
looked for is data (`internal/warp/places`: names, addresses, ports, the API's
places, resolvers, and who fills a tunnel, `initial.json`), each list of which
the user can set in the settings (`warp`), and no panel or server can; and an
endpoint counts by what comes through a tunnel to it, not by its handshake. The
lists, what is known of the endpoints and what was run against them is in
[`docs/protocols/warp.md`](protocols/warp.md#finding-endpoints-that-answer).

**In the engine** (implemented, `internal/engine/warp.go` and
`internal/discover/warp.go`). A chain that reaches WARP straight over the
network is built through one way after another, a way being an endpoint and how
the flow to it begins (`discover.Way`: over HTTP/2 the server name shown, over
HTTP/3 and WireGuard what goes ahead of the first packet, and over WireGuard in which
form its messages go), until one carries:

- *What is known goes first*, with nothing asked before it: the ways that
  carried on this network, up to eight for each of WARP's tunnels, the last
  first, and then the chain's own endpoint. Where that has not answered after
  1.5 s, or has and went silent, the others are asked beside it: endpoints 30 ms
  apart, over MASQUE for the key they present, for which no device is needed,
  over WireGuard with the device's handshake, for at most 30 s, and for 1.5 s
  after the first answer. On a network that lets the first way through nothing
  else is asked.
- *A way carries* once 64 kB came out of the tunnel, by the rules a server's
  ways are held to (§9.3): the exit has the tunnel filled by a speed test's
  server as it comes up (`exit/fill.go`), and goes on asking resolvers inside
  meanwhile, so that silence tells that it was stopped. One that was stopped is not taken all the same, as
  a server's way may be: the tunnel would be made again each time.
- *Where it was stopped* the next name is shown, or the flow begun another way,
  or another endpoint taken. A name is not shown again in the round after one
  stop, a beginning of a UDP flow after two. Both are remembered for the
  network for six hours, and tried after the others; a way that carried is
  remembered as the first. A round builds at most 12 ways, 5 of which may be
  stopped.
- *An endpoint that does not last*, whose tunnels were lost twice in a row
  within five minutes, rests for five.
- *Keys.* An endpoint that presents a key not known is taken only where no other
  answered: its exit asks the API, changing nothing, which key the endpoints
  present to the device, takes it if the API names it (only otherwise moving the
  device to MASQUE, whose answer names it too), and the engine keeps the key for
  the profile once the chain connected, so that the next connection needs no API.
- *The device.* A search over WireGuard brings the device back to its WireGuard
  key first, if the API says it is on MASQUE; where it finds nothing the device
  is put back on the key of the profile's chain over MASQUE, while the API is
  known to answer, so that MASQUE does not need it later.
- *The profile's other chains* over MASQUE are searched for at the same time as
  the first one's search, ahead of their turn; and a chain for which nothing was
  found for 3 s gives way to one for which something was. Where nothing answers
  the chain is given up at once, holding the device from no other. A search that
  came to nothing is not made again for ten minutes, unless the user asks to
  connect again. A profile the app makes tries MASQUE first: where WireGuard is
  filtered, the device is then already on the key that works.

`discovery.enabled` off, nothing is asked beside what is known. `profiles.ping`
times a chain to WARP over the way that is tried first on the network.

`novra warp scan` (packages `internal/warp` and `internal/masque`) asks a sample
of the lists' places, or those of a file, over WireGuard or MASQUE over HTTP/3,
and prints those that answer; with `-set` it writes the fastest into the link
once a tunnel through it answered a question, and with `-check` every endpoint
that answered gets such a trial.

**A faster way, while connected** (implemented, `Engine.Faster`,
`engine.faster`). For a chain of WARP over MASQUE straight over the
network that is connected, the way in use is measured, the best of three
handshakes to the endpoint's key, and so are others: the endpoint with its
flow begun otherwise, and the lists' other endpoints begun as the way in use,
which is known to get through. Each is asked once, 30 ms apart, and
every answer is waited for, since the way in use answers first; the three
fastest are asked again. A way that takes at most four fifths of the time,
and 20 ms less, is built (once no round of chains is under way, which then
waits for it); once it carries traffic it takes the place of the chain in
use, is watched as that was, and is remembered for the network. An
endpoint keeps one session for a key, so the chain in use stops as the
other is built; what was open through it is closed, as when the
connection is made again. If the other cannot be built, the connection is
looked at at once and made again the usual way. Only a chain of this kind
has ways that can be measured without its device: over WireGuard the
device's handshake is what answers.

**Speed** (implemented, `Engine.Speed`, `engine.speed`). Through the
tunnel itself, not the routing rules: five small requests on one
connection for the latency (the median, less what the server says it spent
in `Server-Timing`) and its jitter, then a download for up to 8 s and an
upload for up to 6 s, each over four HTTP/1.1 connections at once, against
Cloudflare's speed test (`speed.cloudflare.com`, `/__down` and `/__up`) or
a server that answers as it does. At most 60 MB down and 30 MB up, which a
fast connection reaches early; the rate is from the first byte to the last,
for the upload to the last answer, so that what was still on its way when
sending stopped counts once the server has it. What it moves is counted as
traffic of the tunnel. One runs at a time, and not with a search for a
faster way.

### 9.3 Ladder

A profile may contain several chains in preference order. The engine tries
them in that order, a little apart, and keeps the first one that passes
end-to-end validation (§10).

**Memory** (implemented). The chain that connected is remembered for the
network the device was on, and tried first the next time on that network;
on a network nothing is known of, the chain that connected last anywhere is
tried first. The others follow in the profile's order. A chain is
remembered by a digest of its configuration, so the memory does not outlive
a chain that was changed. Putting a profile's chains in another order is a
choice of order: which chain connected is forgotten, anywhere and on every
network, so that the new order is tried as it is (what searches found for
each chain stays); it is learnt again from the next connection. A
network is known by the address the device has on it (its /24, or /64 for
IPv6), which needs no permission to learn and is only a hint: networks can
share it, and a wrong guess costs one attempt. On a phone, a mobile network
is known by its operator instead (`mobile 432-11`, the country and network
codes the phone is registered with, which an app reads without asking for
any permission): a mobile network gives the phone another address, often in
another /24, at each connection, and what was found on it would otherwise
be lost each time.

**The way left off on** (core v0.108.0, `internal/engine/leftoff.go`). What is known of a
way on a network may say that it fails there: it did so a little ago, before it was
answered, and one that failed often goes after the others however well it did since. So the
way that had the session as the user disconnected is the first when they connect again on
the same network within ten minutes, whatever else is known of it, if it was up, had no
answer due for a second and had brought 64 KB or more. It is kept between runs, forgotten
once any way connects there, and never one over DNS, nor one that its server gives no more,
which goes last all the same. What the user chose goes before it: a way to be tried first,
or an order of their own.

**Racing** (implemented, `chain.Race`). The first chain is started on its
own. The next is started beside it when it has been tried for three seconds
without connecting, or at once when it fails, and so on down the list; the
first to connect is kept, and the attempts still going are called off and
what they built is closed. A chain that works usually connects within a
second or two, so where the first one does it is in most cases alone; a
chain that is blocked costs its head start, three seconds, instead of the
up to a minute it may take to give up. An attempt that was called off is
not a failure and is not logged as one. When every chain has failed, the
reasons are given in the order the chains were to be tried.

Some chains cannot be up at the same time: a stage may say that it holds
something for as long as it is up (`transport.Spec.Holds`), and two chains
that hold a name in common are never tried together. The WARP exits hold
their device, which is on one key at a time and is moved between them by
whichever exit needs it (§8.4), and their key, with which an endpoint keeps
one session. So the chains of one WARP link are tried one at a time as
before, and a chain of another kind is started beside them in the place of
the one that waits. A round starts only when every attempt of the round
before has ended, those that lost included.

Once a way over DNS has the session (*DNS beside the others*, below), the next of the others
is begun one second after the one before (core v0.108.0).

While the engine connects, its status names the chains being tried
(`trying`), which is what an app shows in place of the first chain.

**A silent network** (core v0.108.0, `internal/engine/nothing.go`). A network may
answer nothing for some seconds or minutes, over TCP, UDP or DNS, and then be as
before. A way that is made is given a minute, and those that hide their name one
after another, once nothing else is under way: a round took more than ten minutes
there, in which most ways had one turn, long over when the network was back. So:

- *A try that nobody answered* (no connection over TCP made, no packet come;
  `internal/phase`, `Answered`) is given up once nothing was done in it for ten
  seconds: no name found, no other connection begun. Fifteen, over WebRTC, which the
  device's own may make, that says little of how far it is. One that was answered has
  its minute, however slow the line is.
- *A way over DNS* is given up, the search for resolvers that it may begin with
  included, once no resolver, nor the server itself, said anything for twenty seconds:
  while one comes up, somebody always does. A search nobody answered is not counted among those that are made once in ten minutes at the
  most (§9.1); one that was answered, whatever was said, is.
- *What is hidden from a filter* (behind a decoy, in pieces) is not tried in a round in
  which no connection over TCP to the same place could be made at all: that is not for
  the name it shows.
- *A round in which nobody answered* says nothing of the ways: none counts as one that
  failed, and of several in a row the server is told of the first one's tries alone.

**Another network.** The system tells of each change of the network several times over,
and of much that is none (`Engine.Check`). The engine looks at what the device is on each
time (`internal/engine/netlook.go`): a mobile network's operator, and the addresses the
device would send from. Where that is another, a round of connecting in which no way
connected yet is left, and the first begins at once; one address coming to the other is no
such change. The log has a line for each, with the operator's codes and whether there are
IPv4 and IPv6, and of a network that is not a mobile one no name and no address.

**What is said of it.** After a round in which nobody answered the status has `silent`:
`all`; or `outside`, in Iran, where resolvers inside the country answer. For that all of
the list (`internal/resolverlists`) are asked at once for a name of the country's own, for
three seconds, beside the next round, and once in five minutes at the most while the
network is the same. The country is where the server saw the device on that network, else
what the mobile network's codes say, else where a server saw it last. Nobody is asked where
anything was answered in the round.

**What was lost soon** (implemented). A chain lost within five minutes of
connecting is tried after the others for the next thirty minutes of the
connection, wherever the memory or the profile puts it. Where a censor lets
a tunnel come up and stops it soon after, as WireGuard is stopped in Iran,
the chain would otherwise be tried first every time and be lost again
every time.

**The best way** (implemented). Connecting takes the first chain that
connects, so that the connection is up soon. Where the chain in use is
slow (it answers in more than 400 ms), looked at a minute after connecting
and every two minutes after, at most every thirty, the engine measures the
other chains of the profile that reach a Novra server, one at a time, two
seconds apart, one of each kind of way to each address, none that did not
hold on this network lately (below): how long each takes to be built
alone, from the first packet to the server's welcome, the chain in use
measured the same way before them. A chain that answers soon is not
measured against: a device that tries every way of a server, again and
again, is one a censor sees. The first that carries what it is filled with and
takes at most four fifths of the time of the one in use and 20 ms less (or, where
that one could not be built, answers so much sooner) is taken, and those after it are not
measured (core v0.104.0; the fastest of all until then): it joins the session and
takes it over at once, with nothing open through the tunnel lost, and is
remembered for the network, to be tried first the next time. A chain of another server is
taken the next time the connection is made. Before each one it is looked at again whether
the line has not stalled, no way had to be left and the session is on the way it
was on, still slow; where not, the measuring stops, and goes on some two minutes later,
or once it may, with those that were not measured within the half hour. Nothing is measured while a
speed test or a look for a faster way to WARP runs. The chains over DNS are
not measured against the others, since they are built soon and carry
little; while one is in use, the others are tried at once (core v0.99.0; after two minutes
until then), a second apart and three at a time at the most (core v0.108.0; one after
another until then), and again two minutes later, then four, then
every eight, and the first that answers takes the session
over, the rest let be: one of the same server joins it, one of another server (or one that
cannot join it) takes the place of the chain in use, what is open through
the tunnel lost as when connecting again.

**Ways that hold** (implemented, core v0.49.0). A network may let a way to
a server be made and stop carrying it a second later, every time: the
tunnel comes up and carries nothing. Each way says when it was made, and
when it was lost, how long it lived; a way lost within twenty seconds was
lost young. A young way is pinged every two seconds of silence and given
up after three of them with a ping unanswered (eight, later in its life),
and a lane whose ways are lost young in a row makes the next after a pause,
1 s, doubling to 30 s. The engine notes, per network, the ways lost young by
the address they reached (a host's name is learned to be its address) and
by chain; losses within three seconds are one incident. Two incidents
within two minutes rest the address on that network for ten minutes,
twice as long each time after, to two hours: ways to other addresses are
taken first, and while connected the session moves to one at once, with
nothing open through the tunnel lost: a way to another address whose ways
hold (a CDN's), then one of each other kind of way to the address that
rests, then a way over DNS. The way moved to is remembered for the network.
Connecting, the ways that did not hold are raced only once all the others
failed. The ways kept beside the chosen one go to another address first,
and none that did not hold. Where nothing else is left, the status says the
ways do not hold (`steadiness`); where the session was moved, it says so.
Each server's connections are paced besides: twelve at once, then one more
every three seconds. (Since core v0.69.0 the rests are by kind of way, and
the pace is the engine's cap: see below.)

**What an idle way costs** (core v0.86.0). A way's writer sleeps until what it
has to do next: an ack, a ping, a look at a way that owes an answer. From core
v0.32.0 to v0.85.0 it woke some 900 times a second for most of a way's life: a
ping goes once nothing was heard for its time, nor asked, and the writer woke
for the sooner of the two; and it did while a ping was not answered. A phone
with nothing to say took 4 to 5 % of one of the server's processors, and as much
of its own. Over a line of 140 ms any kind of way but DNS takes 0.16 to 0.27 %
of one at the server now. When pings go, and when a silent way is given up,
after 25 s at the client and 70 s at the server, is as it was. What the loop
found in passing is planned (`nextWake`) or told by what brings it about
(`kick`): that a word is due on a way on which some of the session's bytes came,
that a late way is looked at as another answers, that there is more room on a
way, and whether its connection carries.

**A device that sleeps** (implemented, core v0.107.0; package `awake`). A phone that
nobody uses sleeps, and the clock its programs measure time by stands still meanwhile,
their timers with it, on Android and Linux as on Apple's systems. To the client no time
has passed. To the server it has: it ends a QUIC connection on which it hears nothing for
45 s, and gives up any way after 70. Up to core v0.106.0 a client that woke asked over
its connections, heard nothing, and took the network to have stopped them. Others were
made after 2.5 to 4 s, those before were told as choked, and with a few of them the client
learned what was not so of a network that had done nothing: that it stops what shows its
name, or each connection after a while, and that a kind of way does not hold there. Now
the clock on the wall is looked at, which goes on: where it went on for 5 s longer than
the program's own, the device slept.

- *What is silent for that says nothing of the network.* A connection whose making was
  begun before the device slept, on which nothing came since it woke, is let go and counted
  for nothing, neither as choked nor as one that did not hold; and nothing is learned from
  it, of what a network lets through, of a server's ports, of names, or of a way that was
  being proven. What is read within 3 s of waking is no word since: it may have come before
  the device slept, and be read only now.
- *One that is no more is not waited for.* Where the device slept for longer than the
  server keeps a QUIC connection without a word (45 s, and for ways over TCP as well,
  whose far end sends again only after as long again as it was not answered; 70 s over
  DNS), another is made in its place as soon as something is to go: with nothing asked
  first, no other port of the server's tried, and each of two connections side by side by
  itself. Not before something is to go: a phone in a pocket wakes for a moment again and
  again, and makes no connection for that.
- *A session the server no longer has* (it keeps one for three minutes without a way) ends
  as soon as the server says so, and the next stream begins another.
- *Where the program's clock goes on in the sleep*, as on Windows, a way was silent for
  longer than 25 s once the device wakes, and is given up uncounted, as before.

Measured with a client whose own clock is held while it is stopped (`lab/sleep` on the
branch `lab`), over a line of 140 ms that stops nothing: how soon the user was answered
once the phone woke, three to eleven runs of v0.106.0 and two to ten of v0.107.0, and how
many of the connections were held against the network for it.

| | 60 s of sleep, v0.106.0 | v0.107.0 | 100 s, v0.106.0 | v0.107.0 |
|---|---|---|---|---|
| QUIC | 3.5 to 3.7 s, all | 0.6 s, none | 3.7 to 4.2 s, all | 0.6 s, none |
| the CDN over HTTP/3 | 1.9 s, all | 0.8 s, none | 1.9 to 2.1 s, all | 0.8 s, none |
| the CDN over TCP | 3.2 to 3.4 s, all | 0.7 s, none | 1.0 s, 1 of 6 | 1.0 s, none |
| TLS | 3.1 s, all | 0.6 s, none | 0.9 s, 1 of 6 | 0.9 s, none |
| reality | 3.1 s, all | 0.6 s, none | 0.9 s, 2 of 6 | 0.9 s, none |
| XHTTP | 3.2 s, all | 0.7 s, none | 3.4 s, all | 0.9 s, none |
| SSH | 3.8 s, all | 1.3 s, none | 1.6 s, 1 of 6 | 1.7 s, none |
| WebRTC | 2.1 to 3.2 s, none | 1.3 s, none | 2.1 to 3.1 s, none | 1.3 to 1.9 s, none |
| DNS alone | 0.2 s, none | 0.2 s, none | 26 to 30 s, none | 0.6 to 0.9 s, none |

After 30 s of sleep, which is less than the server waits, the first answer comes as
before, within 0.2 to 3.8 s; nothing is counted there either, where v0.106.0 counted 26 of
some 56 connections. After five minutes the session is no more at the server, and another
answers within 1.2 to 3.1 s, where QUIC took 9 s and DNS 21. A phone in a pocket, four
sleeps of 36 s with a second and a half awake between them, had 17 of its connections
counted in ten runs, and has none in fourteen. Five networks that do stop connections, by
packets, by time or by how a flow begins, are counted and learned as they were, with a
sleep in the middle but for what was slept through, and the same without one.

**False addresses** (implemented, core v0.49.0). A connection of the
tunnel device's to an address of the local network, whose application sent
a name the internet knows (one with a public suffix, which the rules send
through the tunnel by name), is one to an address a network gave for a
site it hides, or one an application kept from before the tunnel: the name
is looked up through the tunnel, and where its address is not on the local
network, the connection goes through the tunnel by the name.

**A start like a web page** (implemented, core v0.51.0). A filter that
cannot read a way can still look at its shape: what the server answers
in the clear, how many records go each way in the first moments, how big
they are, and how regularly they come. Measured beside Xray's reality on
loopback, Novra's way was told apart by all four, and a friend's ways in
Iran died some 0.6 s after they began while Xray's to the same server
held. Now: a reality server asks its site, as a browser would, which key
exchange and protocol (ALPN) it answers with, for each name, again every
30 minutes, and answers its clients the same way (the ServerHello's group
is in the clear; it had always been X25519MLKEM768 and h2, whatever the
site did); each end's first things go in one piece (the Noise channel is
corked from its first write to its second, or 5 ms: the hello with the
first frames, the welcome with the first answers, each a message of its own
since core v0.91.0: a welcome can be read though the network stops the 16 kB
of answers that came with it); a Noise write goes
below in one write, and a way's writer puts what is ready, up to 64 kB,
in one, so that TLS makes records of its own size (up to 16 kB) and not
one of 4131 bytes per 4 kB message and one per small frame; the server's
first ping waits 1 to 4 s (at once in a split session, which shares by
round trips) and every interval between pings is 40 % longer or shorter
at random; a tunnel's other lanes open 2 to 6 s after the first, and the
ways kept beside the chosen one 8 to 16 s after it took over. A reality
way's first second is now: from the client its Finished, the Noise
handshake and one record with the hello and the first ping; from the
server its encrypted handshake, a ticket, the Noise handshake and one
record with the welcome and the pong. Nothing of the protocol changed:
either end works with the other's older versions. Not verified from Iran.

**XHTTP without TLS** (implemented, core v0.50.0). A network may let
through plain web requests where it stops TLS to the same server: SSH and
plain HTTP pass where every way that begins with a ClientHello is cut
after a few kilobytes. An XHTTP way can be plain (`"plain": true`): its
requests go to the server itself as HTTP/1.1, by default on port 80,
packet-up (stream-up needs HTTP/2, which goes over TLS). A filter sees a
GET whose answer is a stream of events and POSTs, to the server's secret
path and a random session id; what they carry is the session's own
Noise encryption, so the user, where they go and what comes back are not
seen, and the server is known by its key alone. Names, pins, CAs,
fingerprints, fragments and CDNs are for TLS and are refused with it.
The server's `plain` inbounds listen on port 80 unless told otherwise,
have no certificate and no forms; their chains are named `xhttp:plain`.

**Padding** (implemented, core v0.52.0). The sizes of the first records
of a way, and those of a TLS handshake carried inside a session (a
browser's, to the site the user opens), are what a filter can tell a
tunnel by when everything else is a web page's: a ClientHello of about
1.5 kB inside, a certificate chain of 2 to 4 kB back. Both ends offer
`noise.Pad` in the handshake; when both have it, the first 4 writes of a
way, and the next 6 after a ClientHello or ServerHello is seen going
through any stream (either way), carry a pad frame of random bytes: a
write under 900 bytes becomes one of 900 to 2,200, a bigger one grows by
64 to 1,364. What is sent is never held back for it. An end without
`Pad` gets none, so old and new clients and servers work together. A
way over DNS is not padded, at either end (core v0.73.0): a filter there
sees queries of about one size each, not the sizes of writes, and a pad
cost the way what it can carry (a session's first writes alone, 6 kB:
44 packets of 139 bytes, which on a DNS way held to 5 queries a second
had connecting take 11 s). Both ends still take pad frames on one.

**A way's own certificate** (implemented, core v0.52.0). A `tls`, `xhttp`
over TLS, `quic` or `cdn` way can be given a certificate an authority
signed, for a name or for the server's IP address: pasted or uploaded
(`PUT /api/inbounds/{n}/certificate` with `{"use":"files","certificate",
"key"}`; kept under `own-certs/` beside the configuration, the key
readable by the server only), asked of Let's Encrypt (`{"use":
"letsencrypt","name","email"}`, the address's six-day certificate when
the name is an address, renewed by the server), or the server's own
again (`{"use":"self"}`); `"all": true` gives it to every way that takes
one. The certificate is checked before it is used, its key and its
dates; whether it is for the way's name or address is shown (`fits`),
and one that is not is pinned in the links. A way that does not start
with it is put back as it was. Let's Encrypt is answered on port 80 by the server's own
plain XHTTP way where there is one, else on 80 or 443 where they are
free. A certificate an authority signed for what the client checks is
not pinned in the links, so the client checks it as a browser would,
and through a CDN as well. A way known by its IP address and no name
sends no name at all (a browser sends none to an address); its
certificate is checked against the address, and its chains have no
`sni` form, there being no name to cut the hello around.

**What a browser says** (core v0.84.0). The requests are the engine's own: a
browser's ClientHello (uTLS) over TLS, and its words in the headers, which can be
read where there is no TLS. From core v0.52.0 until then an Android app could
have its own copy of Chrome's network stack (Cronet) make some of them, which
gives nobody its sockets; what goes ahead of a way's first message, or in it
(§8.4), needs them.

**XHTTP over HTTP/3** (implemented, core v0.53.0). An XHTTP way over TLS
can offer HTTP/3 too (`"http3": true`): the server listens on the way's
port over UDP as well, with `h3` as its ALPN and the way's certificate,
and says so in every answer over TCP (`Alt-Svc: h3=":443"; ma=86400`), as
a site that offers HTTP/3 does; through a CDN, it is the CDN that is
reached over HTTP/3. Links give such a way more chains: `xhttp:h3`
(`"http3": true`, no fragment, QUIC's ClientHello going whole in its own
packets), and before it, for a filter that tells a flow over UDP by its first
packets and stops one that begins as QUIC, `xhttp:h3-stun`, the same begun as a
call is (`"first": "stun"`: "A port that begins as a call does", §9.3; core
v0.84.0), and `xhttp:h3-dns`, begun with a DNS query (`"first": "dns"`, core
v0.88.0), as a way over QUIC has them: ahead of the first packet of each socket,
and again after 15 s of silence. Which of the three links have is the owner's
choice (`"http3_first": ["stun", "dns", "whole"]`, `whole` being nothing), and
they come in that order; with none named, STUN and nothing. After all other ways
but DNS comes `xhttp:h3-own`, for "Packets written for a network" (§9.3; core
v0.98.0). A core that does not
know one leaves that chain and goes on at once. The client takes them
over QUIC (quic-go's HTTP/3, pins or an authority as for TLS), stream-up to the
server itself. What becomes of them is told with the steps and the packets, as
of the other ways.

**WebRTC** (implemented, core v0.54.0). A `webrtc` way answers on one UDP
port as a media server does (LiveKit's 7882 unless told): ICE-lite,
DTLS, SCTP and data channels (pion's, as LiveKit's are), with no
signaling. What a browser would learn from an offer and an answer, the
link carries: the server's address, its ICE name and password (`ufrag`,
`pwd`; the way's `user` and `secret`) and the SHA-256 of its DTLS
certificate (`dtls`; `webrtc.pem` beside the configuration, made once).
The server answers only checks signed with its password, from addresses
it has not heard from too: a check without it, or DTLS from an address
that has not passed one, gets nothing back. Each data channel carries a
session, checked inside as on every way (`internal/rtc`), and is sent by
BBR ("Data channels send so too"). On a phone the
channel is the browser's own: the app's WebView runs a page
(`mobile.WebRTCPage`, `internal/hostrtc`) that opens a peer connection,
answers its offer with an answer the engine writes (ice-lite, passive,
one host candidate) and passes data over a port; every packet is
Chrome's. Elsewhere, and where that browser can open no channel ("An old
WebView", below), the engine sets the channel up itself as Chrome 158
does: its checks (their attributes and their pace, GOOG-NETWORK-INFO,
nomination at once, a check every 2.6 s after), and its DTLS hello (its
suites, its extensions in an order of each connection's own, a key share
of X25519MLKEM768 and one of X25519, records marked DTLS 1.0, 1200-byte
datagrams), though the handshake that follows is DTLS 1.2, as with any
server that has no 1.3. `ways.browser: "off"` keeps the WebRTC ways on the
engine's own.

**An old WebView** (core v0.110.0). The phone's browser is as old as its
Android where nobody ever updated it, and some can open no channel, on
whatever network. The engine's own WebRTC goes in its place, within the same
try, straight or through a relay (`transport.HostRTC`, `hostrtc.Bridge`),
and the log says why: «the engine's own WebRTC goes in the place of the
device's».

- Android 11 came with Chrome 83, which asks the system for its network
  cards in a way that is refused to an app made for Android 11 or later
  (RTM_GETLINK; Chrome 85 asks in another). It finds no address of the
  device: its peer connections gather for ever and say nothing, and each try
  was given up after 15 s. The page knows that one by its version, until it
  sees it find an address. Any other that has found none for two seconds may
  be another such one, or on a phone without a network: the engine's own is
  tried beside it, and of the two the one that is open first is taken. So a
  channel asked for before there is a network is the browser's as before.
- Android 7 came with Chrome 52, which has no `RTCPeerConnection` by that
  name and cannot read the page's script: the app asks it for both once the
  page is loaded, and takes its WebRTC back.
- Before Chrome 74 (Android 8 and 9 as they came) an address the browser
  found is in the candidate's text, and nowhere else. The page looked
  elsewhere, and said of every relay that it gave none; it reads the text.

Each Android as it came, on an emulator, over the WebRTC way alone:

| Android | its WebView | straight | through a relay |
|---|---|---|---|
| 7.0, 7.1 | Chrome 52 | never → the engine's | never → the engine's |
| 8.1, 9 | 61, 69 | the browser's | never → the browser's |
| 10 | 74 | the browser's | the browser's |
| 11 | 83 | never → the engine's | never → the engine's |
| 12 to 16 | 91 to 133 | the browser's | the browser's |

**TURN relays** (implemented, core v0.55.0). A WebRTC way can be reached
through TURN relays (`relays`), each a way of its own in the links beside
the way straight to it (`webrtc:relay`, its session's `relays` given as a
browser's ICE servers, used alone). A relay is one of: this server's own
TURN way (`own`); URLs with credentials of their own, as a TURN service
gives them; URLs and a secret each user's credentials are made with (TURN
REST, as coturn's static-auth-secret and another Novra server's TURN way
take them), lasting as long as the user, a year at most; or a Cloudflare
Realtime TURN key, with which the server asks Cloudflare for each user's
credentials (kept a day, so that a link asked for again is the same), its
TURN URLs ordered UDP first, then TLS on 443. A `turn` way is pion's TURN
server on one port, over UDP and TCP (3478 unless told), taking the
credentials its secret makes, and relaying only to this machine's own
public addresses, the addresses its WebRTC ways are reached at, and the
peers it names (`peers`: the servers whose WebRTC ways name it, for a
server that only relays). On a phone the WebView is given the relays and
uses them alone; elsewhere the engine's own TURN client (`internal/turnc`)
allocates as Chrome does (a binding first; an allocation asked without
credentials, then with them; no FINGERPRINT; indications until the channel
is bound; the allocation, the permission and the channel kept up; TLS as
Chrome's), trying each URL for a few seconds, and opens the channel
through it.

A client of the `turn` way keeps its allocation and its channel for as long
as it sends (core v0.108.0). TURN gives both for ten minutes, and a browser
asks for them anew after nine, by a clock that stands still while the phone
sleeps: one that had slept for more than a minute meanwhile asked too late,
and its way fell silent ten minutes after it was made, as 19 of the 23 did
that a server of ours saw end in two hours. pion counts from the client's
last Refresh and has no setting for it, so the relay asks in the place of a
client that sends, every half a minute at most: a Refresh goes to pion among
what the client sends, and its answer to no one (`server/turn_keep.go`); a
channel lasts as long as its allocation. The client is told 600 seconds as
before, and one that is gone is let go within ten minutes of its last packet,
as is one whose credentials are over.

**Ways that hold, by kind; a stalling line; fewer connections** (implemented,
core v0.69.0). A tester's line in Iran stopped some kinds of way a second
after they were made (through a CDN, XHTTP, REALITY, plain QUIC and QUIC
that begins as DNS) while WebRTC, QUIC that begins as STUN, and SSH held to
the same address for minutes; and every few minutes the whole line stalled,
every way answering in 1 to 8 s. Resting the address sent him to DNS, the
stalls were taken for cuts, and his device made some 80 connections to the
server in 42 minutes. Now: what is noted of a network is how each kind of
way fared at each address (a kind is the session stage's type, and the form
where that is another protocol on the wire: QUIC that begins as STUN or DNS,
scrambled TCP in its second form, XHTTP over HTTP/3 or without TLS, WebRTC
through relays; the forms of TLS are one kind). A way's loss counts against it only where another way of
its session answered as ways do meanwhile, or it was broken rather than
silent (`transport.WayNews.Counted`); a way is given up for silence sooner
than 25 s only while another answers, and a way that went silent lived
until it was last heard. A kind rests at an address when one of its ways
was lost young twice in a row, or two of its forms once each within two
minutes: every form of it there, for two minutes (ten until core v0.78.0),
twice as long each time after, to twenty (two hours until then), and while
it rests it is tried at most once, in its best form. An address rests as a whole only when two kinds rest at it and
no kind held there within half an hour. A way held once it was up and
answering for a minute, which its stage says as it happens. Connecting,
the first race is the ways whose kind does not rest, at an address that
does not rest or of a kind that held on the network, then the ways over
DNS; the rest only once those failed. Where every way of the session has
been silent for 4 s, a way of another kind is made beside them (of a kind
that held here, then one not tried here, then the same kinds at other
addresses, then the chosen chain itself, unless it runs over DNS, whose
resolvers' pool tells a stalled line from resolvers that stop (§6.2) and
where a second link would only ask the same services): if it answers while they stay
silent, they were stopped, counted so, and the session moves to it at
once; if it is not made either, the line stalls, and nothing is counted. (A
way over DNS was in every such trial too; since core v0.99.0 one is made beside the ways
apart from it: below, *DNS beside the others*.) How a way that
was lost is made again, and when one is kept ready beside the chosen one, has
changed since (core v0.78.0, "Connections let through and then stopped").
The chosen way's further connections (`settings.ways.lanes`, still 2 by
default) open once it has held a minute.
Off a way over DNS, the other ways are tried three at a time at the most (core v0.108.0;
one until then), each with one connection: kinds that held here, then those not tried here (whether their
address rests or not), the kinds that rest last. Nothing is measured for
speed, nor the other ways checked, within two minutes of a stall. Where the
check of the connection fails while a way of it answered within 25 s, the
connection is kept and another way made beside it; it is given up once no
way answers, or the check has failed for two minutes. (Until core
v0.78.0 every new connection to a server waited its turn in one bucket, six
at once and then four a minute; it is gone: where a network stops each
connection after its first packets, the next must be made at once.) A ping of the ways times one form of each kind at each address
unless asked for every form (`forms`).

**Kinds that carry little, and the way back to DNS** (implemented, core
v0.72.0). The same tester's line let XHTTP up, and through it its first
20 to 40 KiB, and then nothing, though XHTTP's pings still answered: up,
XHTTP won every race, was kept two minutes on its pings, and was taken
again; and on DNS, which carried, every silence of the line moved the
session to XHTTP, never back. Now, on a network where a way over DNS
carried 64 KiB in one connection (within 24 hours), a kind of way whose
last connection there was given up having brought less than 64 KiB, its
ways answering, or was lost having so (counted: another way answered, or
it was broken), or went silent in a trial while a way of another kind
answered, and none of whose connections brought more since, comes after
the ways over DNS: when connecting it is raced only once the first round
failed, and the session is moved to it only after the ways over DNS. For
an hour it is not made beside the connection, nor tried to leave DNS, nor
in a trial; after that, off DNS, it is tried last, on its own, with a
session of its own, the session left on DNS: its way is filled with
64 KiB over that one connection (core v0.78.0, below; the session there
makes its way again no more: on a line that cuts each connection after a few
KiB, the rest would otherwise come over a new one), and only if all of it
comes does the kind take the session, nothing open through the tunnel lost. Lines do
not all stop a connection after as much: the kind is then on trial until
a connection of it has brought 1 MiB over five minutes; one that goes
silent, or is given up, before is back behind DNS, and is waited for
twice as long as the time before: one hour, two, four, eight at most,
counted anew once the last fall back is a day old. (From core v0.91.0 on a
kind that is of use over short connections is not left behind: below.) What the connections
brought is kept between runs with the tallies (`Tally.Small`, `Big`,
`Proven`, `Tries`), for 24 hours; the latest decides. A connection not
over DNS whose check fails while its ways answer, having brought less
than it must since it was taken, is given up at once, not kept two
minutes; where nothing answered while it was checked, the line may have
stalled, and nothing is counted. On such a network, until a connection
not over DNS has brought enough, what trickles through it is not news
that it works, and it is checked every 20 s: a line that lets a trickle
through after the first kilobytes would otherwise keep it unchecked. A
way of it that goes down having brought too little while another way of
the session answers, or is lost so, notes the kind too, and the
connection is left at the next look, the ways over DNS first; ways of
such a kind kept beside a way over DNS are let go, not moved to. A session
back on a way over DNS has the ways tried to leave it again at once and on the usual
schedule (two minutes, doubling to eight), not after the half hour a look
that took it off DNS before waits.

**DNS beside the others** (implemented, core v0.99.0). A way over DNS carries little, and so
it is the last there is to go to; but it takes some seconds to be made, and where a network
stops the others one after another each of those takes as long to come to nothing. On a fixed
line in Iran (December 2026) a session lost its way, eleven others were tried ahead of DNS,
each for eight seconds, and what the user asked for got no answer for more than two minutes;
the one over DNS, when its turn came, was up in three seconds. (Before, from core v0.75.0 on,
a trial had one over DNS last, and waited for it, up to twenty seconds in which the silent
ways were not made again either: where DNS was closed too that alone was half a minute of
silence.)

- *Connected* (`internal/engine/beside.go`), one is made at the first sign of trouble, apart
  from whatever else is tried: the way in use is to be left, as one that does not hold or
  through which nothing that is asked is answered; or is down; or every way has been silent
  for a second and a half. It joins the session, which goes over it by itself while no other
  way answers, and off it as soon as one does; nothing is moved for that. Meanwhile the others
  have their turn as they would without it, and the first that answers has the session: also
  where the way in use is not to be left, but has been down for three seconds and DNS alone
  answers. It is not one of the ways kept ready (`ways.most`), and takes the place of the way
  in use only once each of the others was tried and came to nothing; not from a way whose
  connections bring 64 KiB or more before each is stopped, unless that stays down for eight
  seconds. It is let go once all has been well for a minute, and where it does not come up
  within twenty seconds the next the profile has is tried twenty seconds later.
- *The ways to move to* are made apart from the loop that watches those there are, the next
  begun three seconds after the last or as that one fails, three at a time at the most.
- *Connecting*, the ways over DNS have a race of their own. It begins once every other came to
  nothing, or after ten seconds beside those that are being tried yet. Once one is up the
  others have five seconds more, unless they all came to nothing; then the session is on DNS,
  and connected, and the others go on being tried, with all they had begun: the first of them
  that comes up takes it over. Those that did not hold on the network lately come after DNS,
  as before.
- *On DNS*, the others are tried at once, the next begun a second after the one before, three
  under way at the most (core v0.108.0; one after another until then), and then on the usual
  schedule; not where they had their turn just before. One that nobody answers is given up
  after ten seconds (*A silent network*, above), and as soon as one has the session so are the
  rest. Where SSH alone is open, its handshake 2.3 s, the session was on it 7.4 s after it had
  begun on DNS, and 18.5 s before.
- *A way that is being tried leaves the session to DNS* (`way.proving`,
  `internal/session/durable.go`). A way not over DNS had the session's bytes as soon as it
  joined, and where the network stops each after a few packets one after another took them
  from the way over DNS as it was filled to see whether it carries, and died with them. Now it
  takes them once what it was asked to bring came (or it answers for ten seconds, on a slow
  line). The server goes by the client: it knows a way is being tried by the first word on it,
  which asks to be filled, and puts its bytes there once the client's bytes or acks come on
  it.
- *Told*: a way over DNS made so has in its report how long after the trouble began it was up,
  or was given up (`trouble_ms`).

**Connections that answer nothing, and ways that stop again and again**
(implemented, core v0.78.0). Twenty minutes on a mobile network in Iran
showed five things, and what was done about each:

- *Up, and answering nothing.* Three times the connection was up while no
  name and no destination asked through it was answered, for 32 to 63
  seconds: its way answered its pings, slowly, or a trickle came, and either
  counted as news that it worked. Now what is asked through the tunnel is
  kept count of (`asks.go`): streams opened and names looked up. Once three
  in a row have waited, the first for three seconds, with less than 4 KiB a
  second coming, the connection is checked at once, every target together,
  for four seconds, and another connection of the same way is made in its
  place meanwhile. An answer that comes after more than five seconds counts
  as none; one the server gives counts, whatever it says. If the check gets
  no answer either, the connection is left (`dead.go`), some seven seconds
  after the first thing asked: the session moves, nothing open through it
  lost, to a way kept beside it that answers, or to another made now, one to
  another address first. Only where another connection answers what it did
  not is the way counted as stopped, and not taken again for five minutes
  while another can be. Where there is no other, or none within ten seconds,
  it is connected again. If that answers nothing within a minute, the
  session itself is taken to be stuck: the next connection has a new one;
  and the next after that waits 30 seconds, then twice as long each time, to
  four minutes, as the server itself may not reach the internet. Where every
  way is silent the trial above tells what it is, and a way over DNS, whose
  answers take seconds, is not judged so.
- *To and fro.* A way that took 153 ms once, and by then 370, stopped every
  two or three seconds, and was taken back each time it answered again, five
  times in 16 seconds, from one that answered all along in two seconds. Now
  a way that was passed over must have answered for five seconds before it
  carries again beside one that does, twice as long for each stop more in a
  row, to a minute; a minute without a stop, and they are forgotten; and
  ways are compared by what the one to move to takes now, not by the
  shortest it took of late (`way.settled`, `way.takes`). Off a way over DNS,
  one that stopped once is taken back at once. Both ends do so.
- *Two ways, one address.* The way in use and the one kept ready, both QUIC,
  went to one address, and were stopped together. The one kept ready now is
  of another family (`familyOf`: every way over QUIC, XHTTP over HTTP/3
  among them; every one that is TLS over TCP; WebRTC; SSH), and of those to
  another address first, through a CDN or to another address of the
  server's; of the same family, or to the same address, only where none
  else can be made.
- *The cap.* Four ways pinged used up the cap on new connections, and the
  user who then pressed connect waited for it. The cap is gone.
- *Tries nobody heard of.* The user tried a way for 14 seconds and called it
  off, and neither the server nor the device's own tally had it; nor did the
  server hear of the ways checked beside the one in use. Both do now
  (§8.5), and the tally counts a way called off after three seconds or more
  as one that failed. For a way through a CDN the log says of each of its
  addresses how far it got: TCP refused, or not made; TCP made and the hello
  sent, with no answer, or cut; the hello answered, but the handshake not
  ended; answered.

**Connections let through and then stopped** (implemented, core v0.78.0).
Networks in Iran let the first packets of each connection through and then
stop it without a word: ten packets of one to some hosts (net4people/bbs
#692, for OVH and Hetzner), some tens or hundreds of kilobytes of one to a
CDN. That a way connected says nothing of whether it carries, and a
connection that stopped is not to be waited for.

- *A way is proved.* Each way the engine makes, to connect over, to keep
  ready, to move to, to check, measure or ping, is filled by the server with
  64 KiB (`transport.Prover`, `internal/engine/prove.go`): the client asks
  for them on that very connection (frame type 10, FILL, four bytes of how
  many, where the handshake agreed on `noise.Fill`), and the server answers
  with PAD frames, on that connection alone. They are part of the session's
  framing, not of a stream: none of them counts against the user's quota,
  and there is no limit on how many ways can be proved, as each connection
  is filled once. All of them come: the way is healthy. Nothing comes for
  2.5 s (or four round trips) though they are due, or it is cut: choked.
  Neither: not known, as on a slow line, or with a server that does not fill
  (older ones, which do not agree on `noise.Fill`): such a way is taken and
  not blamed. A way over DNS is not filled: that alone would take it long.
  Connecting, a choked way is not taken, and the next is tried; where every
  way that connects is choked and no other does, the one that brought the
  most is taken all the same. What is tried last may hang then, a connection
  that was stopped without a word or to an address that does not answer: once
  nothing was done in any of them for ten seconds they are called off, and not
  waited for until their minute is over (core v0.107.0,
  `internal/engine/hangs.go`). A ping says `choked` of such a way, and gives
  it no time.
- *A stopped connection is made again.* The session's stage finds that its
  way stopped by what is due on it: an answer to a stream's bytes, or to a
  ping, for which nothing has come for 2.5 s. It makes another connection of
  the same way beside it, within three to eight seconds, joins it to the
  session saying that it comes in place of the other, and the session goes
  on over it: what was under way goes again on the new one, and nothing the
  user has open is closed. The one that stopped is kept until the new one
  answers. If it answers again meanwhile, the line had stalled, and it is
  kept; if the new one does not answer either, the line may be stalling, and
  it is tried again a second later, then two, to five. In the test, a way
  that stops each connection after 200 KB carries a download on so at some
  70 KB a second.
- *One at a time.* Of such connections, made on trial while the ways are
  silent, one is under way at a time in the whole session
  (`transport.Gate`): the stage's own first, and where nothing comes on any
  way for 4 s, one of another kind the engine makes ("Ways that hold",
  above). One over DNS is made beside whatever there is (*DNS beside the others*, above).
- *Blame.* A way counts as stopped only where another connection answered
  while it stayed silent, and for as long again as it had been silent, six
  to ten seconds at most, after: as a stall ends, a new connection is often
  the first to get through. Connecting, the ways that went silent are held
  open until that is known. A way that held (a minute, answering) counts as
  one that holds only if 64 KiB or more came on it.
- *Leaving a kind.* Two such in a row, or two forms, and the kind rests as
  before (for less long), and the session moves to another kind; but not to
  one over DNS from a kind whose connections bring 64 KiB or more before
  each stops: made again each time, it brings more than DNS does.
- *Ready soon.* A way is kept ready from 4 to 8 s after the session is on the
  one in use (50 to 70 until then), also where ways keep being lost.
- *What the user is told.* While nothing comes through though something is
  due, for 3 s, the status says `stalled`: the app and its notification do
  not say that it is connected then.

**A port left before it is stopped** (implemented, core v0.82.0). A network
that stops each connection after its first packets counts them, it seems, by
connection: one of the client's sockets and one of the server's ports. A QUIC
connection is not tied to either. So a way over QUIC goes on over another of
the server's ports first, with all that is under way on it, before another
connection is made; and where a port was stopped, the next are left before
they are: from core v0.83.0 on only where one that began as a call does was
stopped too (the next paragraph). Only the client does so; the server, but for what
is said of it below, and what the packets look like are as they were.

- *A silent port.* An answer is due, the ping sent for it is not answered, and
  no packet at all has come on the port since the ping went, for 0.7 s or four
  round trips: the way goes on to the next port and asks there at once, three
  times in a row at the most and for no more than 5 s in all
  (`portsInARow`, `internal/session/durable.go`). Only where those are silent
  too does what is said above begin. A way over QUIC is pinged half a second
  after the session's bytes went on it, not 0.8 s. Packets that do come on the
  port, though the answer does not, as behind one that was lost, are not
  silence: the way keeps the port, and is not taken for choked before the 5 s
  are over either. (Two round trips in place of four did no better on a line
  that loses much.) Where a packet came after the ping and then none, the port
  is pinged once more halfway through the silence (core v0.83.0): after a port
  was stopped the server's QUIC waits, longer each time, before it sends what
  was lost there again, and its answer waits behind that; the second ping it
  acknowledges at once. Without it, one time in three, the port after a stopped
  one was taken for stopped as well.
- *A port that answered is gone back to* (core v0.110.0). In the blackout of January 2027 no
  connection could be made from one moment on, and those there were went on; and a way over QUIC
  left its port by itself, for one on which nothing ever came. So a port that is left by
  plan, while it was answering (something came on it within 45 s), stays open, and nothing goes on it, until
  something comes on the next. Where nothing does, the way goes back to it, and stays
  there for three minutes whatever was learned, twice as long each time in a row, up to 24.
  With the real programs on a line on which nothing new begins after 40 s, a message each half
  second for 100 s: 59 of 100 were answered over the way with many ports, and now all.
- *The server goes on at once* (`internal/quicgo/moved.go`, core v0.109.0). To
  the server each port that the client goes on to is the same connection from
  the same address, where the client's NAT keeps the port that the socket has
  outside. Some give a socket another for each place that it sends to. Then
  quic-go took each for a new path: it answered over the one before until the
  new one was validated (PATH_CHALLENGE, and the next packet after its answer),
  and kept track of three at a time, each for five seconds. A client that left
  its ports faster than that was answered at ones that nobody read any more,
  took the port in use for stopped, learned from that to leave them sooner
  still, and so on (Irancell, January 2027: 1,116 ports in two hours went
  silent so, and it left each after 5 to 18 packets). Now the server goes on to
  another port of the same address with the first packet from there that is
  newer than all before, and asks nothing of it; to another address, as before.
  Clients of every version have that from a server that does.
- *A connection beside one that hears nothing* (`firstMade`,
  `internal/session/besides.go`, core v0.109.0). QUIC waits ten seconds for its
  first answer, and where the network loses what its first packet was none
  comes. So where a way over QUIC straight to a server has heard nothing for
  1.2 s another connection is begun beside it, from another socket, and so on,
  until one is made: that stays, and the others are dropped. One that was
  answered, and is not made, has one beside it after four times as long as its
  answer took; and all of them end when the first gives up, ten seconds after
  it began. What goes ahead of them is that of the first again once each of the
  beginnings had its turn, and so on; and every second round has small first
  packets (*Large packets that are lost*, below).
- *What is learned* (`udpway.Limits`). Where the next port answers, the one
  before was stopped; where it does not either, the line may be stalling, and
  where something comes late on the one before, it was slow: nothing is learned
  of those. L is how many packets, both ways together, the stopped port had let
  through when the last came; the least of an hour counts. From then on ports
  are left after a third of it, five packets at the least and 64 at the most.
  Fewer than eight, or a third or less of what another port let through within
  a minute, is a packet lost and nothing more; and 400 or more tells of no
  count. A port stopped after a second or more has the next used for half as
  long at the most, from 1 to 30 s, for a network that counts seconds.
- *Off again by itself.* After 64 ports left and none stopped they are left
  after twice as many, though for an hour after the last was stopped not after
  more than half of L; after eight where a single port was ever stopped, which
  may be chance. Where a connection leaves more than twenty in a second it sends
  fast, and they are left after half of L at once; and after twice as many where
  it leaves as many still, as a network that lets so much through counts nothing.
  (Until core v0.102.0 after twice as many at once: two thirds of L and more, and
  most were stopped before. By quic-go's own control so many were not left in a
  second where ports are stopped; by BBR they are, over 3 Mbit/s up.) Above 256
  nothing is counted any more, and ports are left every 30 s as before. On a
  network where no port was stopped nothing is ever counted.
- *Known to the next.* What is learned is kept for a day, and between runs
  (`internal/engine/ports.go`): else each new connection would be stopped once more. Since
  core v0.99.0 each way has its own, being one form to one server, and where none of its
  ports was stopped yet it goes by the most that others were let through (*Each way for
  itself*, below); until then all the QUIC ways on a network had one together.
- *Ports and sockets.* Once all the ports have had their turn another socket is
  opened, for a filter a connection it has not seen; what is under way to the
  one before is still read for 3 s. With one port each move is to another
  socket, which takes the server's QUIC a round trip to follow. What goes first
  on a port (`first`) counts as any packet does.
- *Told.* A report says of a QUIC way how often it went on over another port,
  how many of those it left the network had stopped, and after how many packets
  each (`moves`, `stops`, `stops_at`).

Measured with the real programs over a line made for it (140 ms there and back,
0.2 % lost, 12 Mbit/s down and 3 up; a message every half second and a page of
211 KB in 15 pieces again and again, for 100 s, nothing learned before): the
share of messages answered within 3 s, and how long a page takes.

| Each connection stopped after | v0.81.0 | v0.82.0 |
|---|---|---|
| 40 to 56 packets | 16 to 32 %, 31 to 34 s | 100 %, 1.6 to 1.7 s |
| 26 to 36 | 3 %, 75 s | 100 %, 1.9 to 2.4 s |
| 16 to 24 | none | 96 to 100 %, 2.7 to 3.2 s |
| 110 to 130 | 64 %, 13 s | 100 %, 1.2 to 1.3 s |
| 40 to 56, 250 ms and 3 % lost | seldom connects | 85 to 96 %, 91 on average; 4.4 to 5.7 s |
| 1.6 to 2.6 s | 95 %, 4.1 s | 100 %, 1.3 s |
| nothing stopped | 100 %, 1.2 s | 100 %, 1.1 to 1.3 s |

(The lossy line does 88 to 95 % with nothing stopped.) A line that stands still
for 4 s of every 30, and one of 60 Mbit/s, do as before, and nothing is learned
on them.

**Large packets that are lost** (implemented, core v0.109.0). A line of Irancell's into a
house (January 2027, two hours over QUIC) lost 42 to 47 in a hundred of the large packets that
the phone sent, 1,292 bytes on the line, at any rate from 2 to 70 KB a second and while answers
took no longer than else; of the small ones it lost next to none, and a download went well. What
loses them, and from which size on, is not known: by what it does to connections it is so by
flow, one of two losing all of them. The first packet of a QUIC connection is a large one, so one
of two was never answered either.

- *Packets have 1,200 bytes at the most* over this way (`udpway.PacketMost`; 1,240 on the line),
  the client's and the server's. It costs nothing that could be measured.
- *Where many are lost all the same smaller ones are tried* (`udpway.Sizer`, told by the
  congestion control of what becomes of each packet, `internal/session/sizing.go`): where more than
  20 % of 32 large packets were lost, and answers took less than half as long again as at the
  soonest (longer, and the line is full), every other one has 1,000 bytes. So both go over the same
  ports at the same time. Of 64 and 64, where no more than half as many of the smaller ones were
  lost, all are for 32 packets, and where that holds then too they stay so; else it is 800 bytes'
  turn, and where that is no better all have 1,200 again, and nothing is tried for an hour. The
  last step is for a line that lets just so many bytes a second through: of packets of two sizes the
  smaller find room there more often, and alone they do not. It takes some 250 large packets, a
  second of an upload of 3 Mbit/s.
- *What was found is kept* for a day, for the network and the way (`udpway.Sizes`, `sizes-by-way`
  in the memory): the next connection begins so. Its first packets too, where the server takes
  them: QUIC has a server drop first packets of less than 1,200 bytes, and one from core v0.109.0
  takes them from 800 on over a way of its own that is scrambled, and says so in the session's
  handshake (`noise.SmallFirst`). Where the packets are not scrambled, and seen to be QUIC's, the
  first have 1,200 always.
- *A connection that is not answered* gets one beside it whose first packets have 800 bytes (and
  1,200 where less was found), unless the server is known to take none. One that is made so goes on
  with such for a while, and then has both tried: where nothing large got through at all it would
  hear nothing of what is lost.
- *The log* says what was tried and found, with how many of each size were lost; and at the end of
  each way over QUIC how large its packets were and how many of the large ones were lost (`packet
  size`, `large packets lost`). Nothing is tried, or kept, where the user has what is learned of
  networks off.

Measured with the real programs (January 2027, `lab/flows` on the branch `lab`): 140 ms there and
back, 3 Mbit/s up, 101 ports, a NAT that gives each a port of its own, and a phone that had learned to
leave a port after 5 or 12 packets; v0.108.0 and v0.109.0 at both ends by turns on the same machines.

| | v0.108.0 | v0.109.0 |
|---|---|---|
| 45 % of the flows lose packets of more than 1,280 bytes: an upload of 3 MB; messages beside it answered within 3 s | 43 to 95 s; 78 % | 9.1 to 9.2 s; 100 % |
| the same, 72 connects, each of a phone that knows nothing (1.3 s where all is well) | 66 made in 30 s, 25 of them after more than 4 s | 72, the latest after 1.5 s |
| the same, of more than 1,100 bytes: the first upload, in which the size is found; the next ones | 34 to 93 s; 25 to 72 s | 9 to 16 s; 9.2 to 9.6 s |
| the same, connects as above | 43 of 48 made | 432 of 432, the latest after 3.8 s |
| of more than 900 bytes: the first upload | 29 to 77 s | 10 to 21 s |
| nothing lost: an upload; ports taken for stopped in it | 11 to 12 s; 2 or 3 | 9.1 s; none |
| nothing lost, and the phone asks for 1 KB every 3 s: packets both ways in 2 minutes | 1,765 to 2,512 | 1,378 to 1,502 |
| two other uploads fill the line: the upload | 16 to 38 s | 14 to 18 s |
| of all packets 10, 20 and 30 % lost: the upload, on the average | 15, 39 and 66 s | 13, 22 and 66 s |
| each port stopped after 1.5 to 4 s: an upload of 4 MB, messages beside it; a download of 8 MB | 21 to 27 s, 78 %; 9 to 19 s, 84 % | 12 s, 100 %; 6.5 s, 100 % |
| after 26 to 36 packets: messages; a page | 97 %; 4.6 s | 100 %; 3.1 s |
| half of the flows dead, the rest stopped after 1.5 to 4 s: messages; a page; 24 connects | 93 %; 5.0 s; the latest after 21 s | 95 %; 5.2 s; 6.3 s |

A client of v0.108.0 with a server of v0.109.0 has what the server does for it: the upload where
nothing is lost takes 9.0 s, and the quiet phone 1,400 packets. One of v0.109.0 with a server of
v0.108.0 does as v0.108.0 there.

**How much a network lets a connection carry** (implemented, core v0.90.0). Some
networks stop each connection without a word after so many packets, so many bytes or
so long, whatever way it is of. How much that is is learned of the ways over TCP and
over HTTP/3 too, by network and way (`internal/engine/ports.go`; until core v0.99.0 by
kind of way: *Each way for itself*, below), for a day and between runs.
`settings.ways.learn` set to `off` learns nothing, of QUIC's ports either.

- *Over TCP* (`internal/limits`). Of a connection that the network stopped, and not the
  line, wherever that is found (the 64 KiB asked of a new one, a way that is silent
  while another answers, one lost where the next answers), three things are kept: how
  many packets it carried, how many bytes, and for how long, until the last that came;
  what is sent again after that is not counted (`wire.Count.Passed`). Which of them the
  network goes by need not be known: from then on a connection is made anew, the way
  it always was after half an hour or a gigabyte, at half the shortest time and half the
  fewest bytes of the last day. It is made before the old one is let go, and nothing
  waits; and it is there by then, for its making begins sooner by as long as the last took
  (nine round trips, for SSH) and by as much as goes meanwhile, though by no more than half.
  Not so while it is tried whether the network stops them still (below): there the one is to
  be stopped well before another is made for it, or nobody knows. For fewer than 400 packets that is no help, the server sending as many at once,
  and nothing changes.
- *Idle.* A connection on which nothing of the session's went for so long is left as it
  is, stopped or not: a device in a pocket makes none. What goes on it next has another
  made at once, in its place where nothing was heard of it meanwhile, so that both ends
  send again there what the old one had. Of one that nothing had gone or come on for 3 s
  when it was found stopped nothing is learned: neither when it was stopped is known, nor
  that it was not for being idle.
- *By chance.* Where another connection of the kind carried more than twice as much, by
  all three, within the hour, nothing is learned of one that was stopped. Where two are
  stopped so while others are made anew in time, within 64 of those, the network goes by
  no certain amount, and making them anew is no help: it is left, and nothing is learned
  there for a day.
- *Otherwise than before* (core v0.103.0). A network that let connections carry megabytes
  may begin to stop each after its first packets, while one is connected too. Where three
  are stopped one after another, each after fewer than 400 packets or none after far more
  than another, and none of those made meanwhile was let go farther, it was not by chance:
  what the network let through before says nothing any more, and of the three it is learned.
  It takes six where the network was found to go by nothing before; and none, where one way
  after another is stopped as one connects (*In connecting*, below). One that was stopped
  after few packets itself does not say that another was by chance. Until then nothing was
  learned for an hour after the last that went farther, and for a day once two were stopped,
  and the session went on over one whole connection after another. Measured with the real
  programs, a way through a CDN alone, on a network that begins to stop each connection after
  27 to 68 packets, or 35 to 51, once one has been connected for 40 s: in 7 of 12 runs nothing
  was answered any more; now, 20 s after it began, 96 to 100 % within three seconds in all 12.
- *Off again by itself.* After 64 connections made anew and none stopped the next goes on
  for four times as long, though for an hour after the last was stopped not beyond half of
  the least; after eight where one alone was ever stopped. Beyond 20 minutes nothing is
  known any more. Four times and not two, for twice half of it is the limit itself: a
  connection made anew just as it is stopped waits, and does not tell why.
- *Over HTTP/3* a QUIC connection goes on over another port of the device's, as a way over
  QUIC does over the server's (`udpway.Hopper` with the server's one port), also behind a
  CDN: Cloudflare keeps a connection that moves so every two or three seconds, and gives
  up one that does several times a second (`server/ech_live_test.go`, December 2026). So
  a port is used for two seconds at the least, unless nothing comes on it any more. One
  stopped only after 400 packets or more was not stopped for how it began: after how long
  the next are left is known from it, and they do not begin as calls do first. Where a
  network does not let it go on over another port either, each connection is made anew
  (*HTTP/3 connections that live for a second or two*, below).
- *Told.* A report has what was learned with each way that connected (`limit`: `packets`,
  `kb` and `ms`, the least of each; `renewed`, how many were made anew before that, and
  `stopped`, how many were stopped all the same, since it was last told).
- *Whose word it is.* What a user set in their own app goes first; where they set nothing,
  what the server's owner has (`learn` in its file, `auto` or `off`; `GET` and `PUT
  /api/learn`), which the client is told as it connects, with the server's hints
  (`internal/engine/ports.go`: `learnsTo`). WARP has nothing of the owner's.

**Short connections** (implemented, core v0.91.0). Of a connection that is stopped after
fewer than 400 packets making it anew in time is no help: the server sends as many at once,
and does not know of the limit. (Reports from Iran, December 2026: each connection to a CDN
stopped after 124 to 147 packets on one network, after 50 to 62 on another, in whatever form
it begins.) There a way of a session is made of many connections: a stream that goes over
them one after another and a few side by side, each with a share that is used up before the
network stops it (`internal/short`, `internal/session/bundle.go`). To the session it is one
way as any other: it is joined to it, pinged, let go for another and lost as any is.

- *When.* After the first connection of a way that was stopped after fewer than 400 packets,
  where no other is known to carry more (`internal/engine/goshort.go`): one that has not
  carried more than twice as much yet tells nothing. What was open goes on over them, and
  what was on the one that was stopped goes again there at once. Such a way is tried right
  after those that held on the network, one of each kind at a time (core v0.99.0; after all
  others but those over DNS until then), and goes over short connections from its first on;
  it is so for the ways over TCP: tls, reality, scrambled TCP, a CDN and XHTTP. Each
  is made in the form that got through, a decoy's pause and all; not in pieces, nor with its
  name in pieces, REALITY's too, as those take most of what the network lets one carry.
- *Never over SSH* (core v0.100.0; it did until then). Making a connection takes 26 packets
  there, of which nothing can be left out the next time, and a device that makes a hundred of
  them in a minute looks like one that guesses passwords. How much one carries is learned as
  of any way, and one is made anew before that; where each is stopped after fewer than 400
  packets the session goes to another way. What the release before remembered of short ones
  over SSH is forgotten (`staysWhole`, `limits.Whole`).
- *In connecting.* Where one way after another comes up and is stopped so, of two kinds or
  forms, or behind two names of a decoy (core v0.107.0), and one of them with no name of its own
  to be seen, a way that carries on is looked for for ten seconds; then the one of those stopped
  whose connections would carry the most each is made again over short ones, beside the others,
  which go on: some of them come to nothing after a minute only, with UDP closed. As it may hang
  the next of them is begun after three seconds, or as it fails. The first that connects has the
  session, and the others are tried beside it. The first of a kind has to show that short
  connections carry there: it is filled with 24 KB, which takes several of them, and is not
  taken where that takes longer than three seconds; the way goes over none for a while then
  (*Each way for itself*, below). So it is wherever one is about to have the session, and not
  again once they were seen to carry; and where nothing else connects one is taken whatever it
  brings, as a whole connection is. One each of whose connections would carry no more than the
  least that is worth it, XHTTP's in most cases, has its turn ten seconds after the others: a
  CDN's or another that is stopped a little later does better. (With them, since core v0.106.0,
  where nothing is left to try but the next names of ways behind a decoy: these go on beside
  it.) Not where so little would be left for each that it is not worth it; and where fewer than
  36 packets get through only once the others came to nothing, those over DNS among them, as
  short ones may not do there either. The next time such a way has its turn after the others
  that worked on that network lately and one that was not tried on it, and before those that
  failed.
- *Ahead of DNS.* Each connection of such a kind brings little, so where a way over DNS
  carried on the network too it would come after those (*Kinds that carry little*, above).
  Not where 36 packets or more get through and its server takes short ones: one way of each
  kind that brought little is tried ahead of those over DNS then, the rest of its forms after
  them, and the session leaves DNS for it as for any other. Whether a server takes short
  connections each handshake says, over whatever way, and it is kept between runs. A server
  that never said, as after the client was brought up to date, is asked so: the first of
  these ways that comes up is let go again where it says no, those over DNS have their turn
  at once, and all is as it was without short connections from then on.
- *How much each carries.* With P the fewest packets a connection was stopped after, and S
  those that making it took, two thirds of P less S, 650 bytes to a packet; half of P for
  XHTTP. That leaves packets to spare: where it comes to less than 8 KB an eighth more of P
  is used, up to that, as long as none of the short ones is found to be stopped as well. And
  where either leaves less than 5 KB, the least that is worth a connection, 5 KB are used
  while P less S is 6 KB or more. (A connection to a CDN takes 17 packets to be made, 19 in
  two pieces. Where the network stops each after 28 to 34, December 2026: over shares of 5 KB
  all that was asked was answered in 3 s; over one whole connection after another, which the
  session went back to before, 0 to 38 % of it.) The
  client says a connection's share, the stream's name and its own number as each
  begins (a frame of the session's, sealed as all of it is), and both ends put no more on
  it. Each piece of the stream goes with its place in it, on the oldest connection with room;
  what does not fit goes on those after it at the same time. What comes is acknowledged a
  moment later, what came ahead of its order too, on any of the connections. A piece that is
  not, 0.7 s after it went or four round trips and 0.24 s, goes again on another, and the
  one it was on takes no more: late counts from the first byte that is not answered.
  Where something comes again after a while in which nothing did, the line may have stood
  still, and what is under way has that time anew: once, until something of it comes (core
  v0.101.0). It had it each time until then, and there is such a while between any two
  answers where a small word goes every half second: one of them lost was not found late as
  long as the others went, and all that came after it waited for it. (In virtual time, a page
  and a word every half second over connections of which many are stopped before their share
  is used up: in every third half minute something was waited for for 4 to 25 s, and since
  then in none of a thousand for 4 s: `TestNothingIsWaitedForLong`.)
- *Where nothing comes at all.* Then the others that stand ready may be stopped too, as they
  are where a network lets each live for a second. They are in doubt until something comes on
  one of them: new ones are made, on which what is due goes first, and once one could be made
  those still in doubt are left. While nothing comes no more than 8 KB is under way on each,
  so that there is room for the far end's word of it where P is less than was thought.
- *One that hangs as it is made*, over a port of one that was stopped perhaps, keeps no other
  waiting: after a second, or three times as long as making one takes, another is begun, and
  it is given up after four seconds, or ten times as long.
- *How many.* Three with room are ready while there is much to carry, more where making one
  takes long, twelve at the most; one while nothing but small words went for 30 s, so that a
  device in a pocket makes none. The server begins to fill one as it is made, with up to a
  megabyte waiting in the session.
- *It goes on learning.* How many packets each short connection carried is kept, of the last
  twenty-four, and whether it was stopped before its share was used up: P comes down to the
  second least of those that were, unless more than three others went farther for each that
  did not. One that is stopped over a port which another had in the last minutes is left out:
  the network may have counted on from there, or have stopped that one. (Ports are given in
  turn since core v0.100.0, *Cheap to make*, below.) Where even the least share does not fit
  the network counts something else, time perhaps: the way goes over none for a while, and
  over one connection as it did.
  One connection comes in the place of the short ones then, at both ends at once: these may
  all be stopped, and the far end hear on none of them that they are done with.
- *A way that carries on* is looked for at once, beside, as in connecting: the others are
  begun one after another, a second apart or as one fails, and one of another family than
  those under way first. Up to ten are under way at once, each for its minute while somebody
  answers and for ten seconds where nobody does (*A silent network*, above), so that none
  that is silent keeps another from its turn. (Core v0.108.0; three seconds apart until then,
  and each for its whole minute.) Each is filled with more than twice
  P, and the first that brings it takes the session, the rest let be; but one of a kind that was stopped
  within seconds on the network in the last hour only once it has stood for twenty seconds
  (core v0.99.0): one over HTTP/3 may carry far more packets than a short one before it is
  stopped a second later. One that failed is tried again after 30
  seconds, and twice as long each time, ten minutes at the most. Every ten minutes one whole
  connection of the way in use is tried so too, and then one of each other kind that was
  stopped after few packets, another way of it each time: of one that carries on what was
  learned is forgotten, and the
  session goes to it, or over one connection again.
- *Another address.* A way none of whose connections was stopped yet goes by what others of
  its kind were let carry, wherever those go, and a network may stop those to one address of
  a server's and not those to another. So one of a kind that is known to be stopped is still
  given one whole connection beside the short ones to an address where none of it was
  stopped, nor came to nothing: where that carries on it has the session, over one
  connection, and by what others were let carry it goes no more.
- *Beside others.* Where a session has such a way and ways of one connection each, in
  connecting perhaps, its bytes go on that one, and so does at once what was under way on the
  others: the network was seen to stop those. And an end that is done with it says so on each
  connection there is, with how much there was in all, for the network may have stopped any;
  the far end sends no more on it then, and the session goes on over another way at once.
- *Older ones.* A server says that it takes such connections as it greets each (a flag of
  the handshake's); to one that does not, and from a client that does not know of it,
  nothing changes. Devices and traffic are counted as of one connection, for the way runs
  under the first one's account. A report has one row of a way that went so, once it is
  over (`short`: `conns`, on how many something was `late`, how many the network `stopped`,
  the last `share` in bytes, `packets`, P, and `setup`, S; since core v0.100.0 `tickets` and
  `begun` too, below).

**Cheap to make** (implemented, core v0.100.0). On a fixed line in Iran (27 December 2026)
connections were stopped after 35 to 51 packets, and making one took 20 to 29 of them: 5 KB
were left for what it was made for. Through a CDN, whole, one took 22 packets and five round
trips up to the first of what it carries, and ending it some ten more. Now it takes 11 and
three, or 7 with the smaller hello, and one to end.

- *No certificates* (`carrier.Tickets`). A connection to a CDN goes on with the TLS session of
  an earlier one to the same address, by a ticket of TLS 1.3, as a browser's does: most of the
  CDN's answer are its certificates, three packets of Cloudflare's, and one without. A ticket
  goes with one connection, but the last there is with others too. They are in memory alone,
  and by address, as each of a CDN's sites has keys of its own; one that is not taken costs
  nothing, for the handshake is as without it. After a handshake with one that came to nothing
  the next begins without; not after one that was given up here (core v0.101.0), as those on
  their way are when a way ends. So it is for `cdn` and `xhttp`, and since core v0.101.0 for
  `tls`, straight to a server; not where the name goes encrypted, nor as Go's own TLS. A
  server's own certificate, which the link names by its key, is a third of a packet, and is
  checked as the session is first made: a ticket is of use only with the secret of that. One from
  an authority, with those that signed it, is two or three packets: over `tls` making a
  connection takes 7 in place of 10 then, and 7 with the server's own as before.
- *The last message of the handshake waits for the request* (`carrier/together.go`), 3 ms at
  the most, and goes in one packet with it.
- *Less is acknowledged* (`sockmark.Sparing`; Linux and Android). The system acknowledges what
  first comes on a connection packet by packet; told not to before it connects, and again once
  it has, as some forget, it does so for two at once, and TCP's own word goes with the hello.
  One that is to carry on is given back to the system's ways once it is made.
- *One packet to end each.* The client ends one 0.9 s after its share was used up and all of it
  had come, by RST; before, the WebSocket, TLS and TCP each said so and were answered. The
  server does after 4 s, so as not to be first.
- *Ports in turn* (`sockmark.InTurn`). One that ended so leaves no trace in the system, which
  gave its port to another within seconds; the network goes on counting where the one before
  was. So the client gives short connections ports of its own choice, one after another of 28
  thousand.
- *The session's first message goes with the request* (`noise.Early`, `session/early.go`). In
  the request that opens the WebSocket a cookie holds the client's first Noise message, and in
  that, behind the device's name, the connection's hello; a cookie of the response has the
  server's answer and its welcome, and the first of what the way carries comes right behind.
  So two of five round trips are left out. The server says in each handshake that it reads
  this (the last of the flags there is room for), and to one that did not nothing changes. A
  request may be sent again, by whoever sees it whole, as the CDN does: what came so is one
  more connection of a way that is there, of each number one, and begins none. Where the
  response has no answer the client says the same inside, over the connection there is; after
  two of those in a row it does so from the start.
- *One address at a time.* The address that answered last is alone for twice as long as a
  connection there takes, and 0.3 s, a second at the least and four at the most, before the next
  is tried beside it (core v0.105.0; a second, whatever it takes, until then, and before core
  v0.100.0 180 ms, when four connections over TCP were begun for each that was of use). How long
  it takes is learned, a quarter of each told. One counts as good only once the server itself
  answered there, not as soon as TLS was made, and no more where it does not; but one that
  answered another connection in the last five seconds stays the good one (core v0.105.0), for
  where a line stands still for a moment it says nothing of the address that one connection, of
  many that are made, came to nothing. Nor do the others help there: as long as it is one of those,
  they are begun 1.2 s apart, for any connection through the CDN, and not as many as there are
  within 6 s. One that refuses the name (403, an address of some of the CDN's customers alone) is
  tried last for six hours, and the next at once.
- *What making one takes is learned apart* (`limits.Made`): a connection's number and share are
  said as it is begun, and so its share goes by those before it: the middle of the last eight,
  the first left out, which had the certificates sent, unless three in a row had; and without
  what came right behind the answer.
- *A smaller hello* (`limits.Hellos`). Where one is stopped after fewer than 60 packets it
  begins as Chrome did (120) before one of its key shares was for quantum computers: with one
  packet, and the answer is one. Whether a filter minds is not known. So none does while one
  that did hangs, and for a day once two in a row on the network had no answer to it; those
  that were under way together are one, the line having stood still for them all (core v0.109.0).
- *The form that leaves the most room first* (`byRoom`). Of the forms of one kind that are of
  use over short connections the one goes first of which P less what making one takes is the
  most; where none was made in a form yet, disorder is taken for one packet more than whole,
  decoy two, split five and records nine. The user's own order stands.
- A report says of how many the TLS went on with an earlier session (`tickets`), and how many
  connections over TCP were begun for all of them (`begun`).

A way that is not whole takes little more: 9 packets split, in two records, disordered or with an
urgent byte, 7 behind a decoy (which is one more, ahead of them), all with the smaller hello;
XHTTP over HTTP/2 takes 18. So it is with Android's own system too (14, on an emulator).

Measured over the line above (110 ms there and back, 0.3 % lost, 8 Mbit/s down and 1.5 up; a
message every half second and a page of 211 KB again and again, for a minute, or a download beside the
messages; 28 December 2026, `lab/cheap.py`), over the way through the CDN alone unless it is
said, each network two to five times:

| each connection over TCP is stopped after | v0.98.0 | v0.100.0 |
|---|---|---|
| 35 to 51 packets: a page | 1.9 to 2.2 s | 1.3 to 1.4 s |
| the same: a download | 98 to 126 KB/s | 290 to 440 KB/s |
| the same: all the packets of the minute | 26 to 27 thousand | 14 thousand |
| the same, over XHTTP over HTTP/2: messages answered within 3 s | 64 to 86 % | 97 to 100 % |
| 24 to 30 | nothing came | 100 %, a page in 1.4 to 1.5 s |
| 27 to 68 | a page in 3.1 to 3.2 s | 1.3 to 1.4 s |
| 35 to 51, 150 ms and 2 % lost | 4.1 to 4.6 s | 2.4 to 2.7 s |
| 111 to 171: a download | 543 to 551 KB/s | 764 to 813 KB/s |
| all together have 150 packets, and 35 more a second; every way, HTTP/3 closed | 69 to 75 %, a page in 11 to 14 s | 98 to 99 %, 1.4 to 1.5 s |
| none is | a page in 1.4 to 1.5 s | the same |

On a line that carries 40 KB a second each way, 230 ms there and back, that loses 2 % and stops
each connection after 35 to 51 packets (core v0.105.0, v0.104.0 beside it): of the messages 84 to
97 % are answered within 3 s (67 to 70), with 33 addresses of the CDN 89 to 96 (70); and for each
connection that was of use 1.02 to 1.07 are begun (1.67). On the line of 110 ms, where it stands
still for 4 s of every 20, 1.12 to 1.26 are (1.93).

**Each way for itself** (implemented, core v0.99.0). What was learned of how much a connection
carries, and that short ones were of no use, had been one for all the ways of a kind, whatever
form each begins in and whichever server it is to. On a fixed line in Iran (27 December 2026)
short connections of one form to one server were stopped after 27 to 68 packets, and none was
tried for an hour with any other form, nor to the other server, where each connection was
stopped after 124 to 147. A network that stops one that shows its name after few packets may
let one that hides it carry more, or the other way about.

- *A way* is one form to one address of one server (a chain's digest), on one network. It has
  its own numbers, and its own word on whether short connections are of use: of the ways over
  TCP and over HTTP/3 (`internal/limits`), and of the ports of those over QUIC. They are kept
  for a day, and between runs, for the 48 ways of a network's that learned last. A way that
  does not connect tells nothing of them; one that connects and is stopped has short ones
  tried; one that is not stopped has the one connection.
- *A first guess* (`limits.Kin`). A way none of whose connections was stopped yet goes by the
  most that a connection of another way of its kind was let carry on that network, and from
  the first of its own that is stopped by its own alone: so that not each has to be stopped
  once to know that connections are. What a release before had learned of a whole kind is such
  a guess too; that the session went over short connections then stands for its ways, that
  they were of no use does not.
- *Of no use.* Where short connections of a way are, they are left for two minutes, and then
  for 10, 20, 40 and 60 each time that they are again; and tried once sooner where, after the
  first time, a whole connection of the way was stopped after one and a half times as many
  packets as they had been judged by, or more. The way in use is left for another as soon as
  that is found of it, but not for one of which it was found too: where it was of every way
  the session stays on the one it is on, made again each time it is stopped, and the status
  says that the ways do not hold. A report says for how many minutes (`limit.no_short`).
- *In turn* (`limits.Turns`). Once those of three ways in a row were of no use, those of the
  next wait for a minute, then two, four, eight and ten: a network that lets all of a device's
  connections over TCP have so much together takes each try from the others. Once those of any
  are of use there is no wait any more.

**HTTP/3 connections that live for a second or two** (implemented, core v0.99.0). On the same
line each connection over HTTP/3 was stopped after 1.4 to 3.3 seconds, and of 38 times that
one went on over another of the device's ports about six got an answer, while of eleven new
connections eight were answered within 1.2 s. Short means short in time there.

- *At the first silence* of one, another connection is made beside it as it goes on over
  another port, not after three of those, and up to two more 1.2 s apart while none answers.
  Whichever answers first has the session.
- *Before the next is stopped* (`limits.ByTime`): from the first that was, another takes the
  place of each within half of the shortest that one lived in the last hour, counted from the
  first packet of its making, as the network does, but no sooner than 0.7 s after it carried
  first. All goes on over it, and nothing waits. The other rules of what is learned do not
  hold there: lives differ, so that one that lived for more than twice as long says nothing
  against it; and that so many were made anew in time says little where there is one every
  second. Once none was stopped for five minutes one goes on for four times as long, to see:
  where that is stopped the next such try is after ten minutes, twenty, forty, an hour. One is
  gone by at once, before it is known whether the network stopped it or the line stood still,
  and is forgotten where it was the line. Where three of five are stopped all the same that is
  no help, and it is left for a while, as short connections are.
- *The server goes where the client does* (`durable.follow`). The client says on a connection
  that it lets it go; where the network stopped that just before, the server heard nothing,
  and kept the connection among its ways for a minute: its bytes went on one of these after
  another, a second and a half each, as such a one had once been quicker than the newest, of
  which no round trip was known. Now they go where the client's come as soon as nothing was
  heard for a second on the way they go on, nor of what went on it; and of its ways the server
  takes one that was heard of a second or more after another rather than that one.
- (Many connections side by side, as over TCP, were not made: this met what was asked of it.)

Measured with the real programs over a line made for it (110 ms there and back, 0.3 % lost,
8 Mbit/s down and 1.5 up; a message every half second and a page of 211 KB again and again,
for two minutes, all the ways of a server, whose own address is silent, and resolvers that answer;
28 December 2026, `lab/each.py`): the share of messages answered within 3 s, and the longest time
without an answer.

| | v0.98.0 | v0.99.0 |
|---|---|---|
| HTTP/3 closed; each over TCP stopped after 111 to 171 packets, but after 24 to 28 those that show the name whole, from the fifth on | 74 to 100 %, 14 s | 98 to 99 %, 5 s |
| each over HTTP/3 stopped after 1.4 to 2.5 s, and hardly let go on over another port; over TCP after 111 to 171 packets | 69 to 74 %, 7 s | 99 to 100 %, 3 s |
| the same, the line standing still for 4 s of every 45 | 69 to 80 %, 25 s | 95 to 97 %, 7 s |
| the same HTTP/3, and no other way | 63 to 67 %, 7 s | 100 %, 3 s |
| all connections over TCP have 150 packets together, and 35 more a second; HTTP/3 as above | 58 to 62 %, 36 s | 99 to 100 %, 4 s |
| the same, HTTP/3 closed | 68 to 73 %, 10 s | 87 to 95 %, 10 s |
| only DNS is left, 25 s on | 26 to 84 %, 105 s | 95 to 100 %, 5 s |
| only SSH straight to the server is left, 25 s on | 88 %, 13 s | 99 to 100 %, 4 s; on SSH after 35 s, not at all before |
| connected, where only DNS answers | after 45 s | after 16 s |
| nothing stopped | 100 %, 1.1 s | 100 %, 1.1 s |

**How many connections a device may have** (implemented, core v0.91.0). A network may find a
server by how many connections go to it from one device. A way of a server's may have a bound
(`device_connections` in its file, 2 to 1000, or none, as at first): of a device's
connections over that way, all its sessions' together, each of the short ones, and of
XHTTP's one for all the requests that carry one (`internal/session/seats.go`). Not TURN's,
which is no way of a client's.

- *The client* is told the number in the welcome of each connection, not in the link, and
  opens no more (`transport.Seats`): those being made count, and one place is left for the
  connection made in another's place. With fewer than 24 short connections are let go as
  soon as nothing is due on them.
- *The dead give way.* A connection the network stopped would hold its place for 70 s, until
  the server finds it dead, and a device stand before the door meanwhile. So where a way has
  a bound, one that was silent for 5 s with an answer due is closed once another of the
  device's answers; and where there is no room for a new one, the one that owes an answer
  for longest, for more than a second, gives it its place at once. Where none owes one, all
  are asked for a word, and only when every one has answered is the new one turned away. The
  last connection of a device's is not closed so: it may be asleep.
- *Without a bound* nothing of this is done. How many were turned away is written once a
  minute, in one line for each way.

**A port that begins as a call does** (implemented, core v0.83.0). Tests of
others from inside Iran say that its filter tells a flow over UDP by its first
packets: one that begins as a browser's call goes through whole, and one it
knows nothing of is stopped after 13 to 19 packets; and that it forgets a flow
that is silent. So once a port was stopped each begins as a call does, and only
where one of those is stopped too are packets counted.

- *How a call begins* (`stunmsg.CallStart`). Two STUN binding requests of 96
  bytes, one right after the other, as Chrome checks a pair of addresses with:
  of the same user name (four letters or digits, a colon, four more) and
  tie-breaker, each a transaction of its own; with GOOG-NETWORK-INFO,
  ICE-CONTROLLING, PRIORITY, a MESSAGE-INTEGRITY that is random, there being no
  password it could be of, and a FINGERPRINT. They go ahead of the first packet
  on each socket and port, and again ahead of the next where none went for
  15 s, by the clock on the wall, which goes on while a phone sleeps. No answer
  comes: a Novra server, as a WARP endpoint, takes them for what it cannot read.
  The ways over QUIC (`udpway.Hopper`; `udpway.Greeting` through another
  stage) and WARP over WireGuard and over HTTP/3 (`warp.Noise.Over`) send the
  same. Until core v0.82.0 a QUIC way of the form `stun` sent one simple request
  of 28 bytes once to each port, and WARP one of 20 and then random bytes; WARP
  begins so unless its profile says otherwise from core v0.84.0 on.
- *After a port was stopped* each begins so, in whatever form its way is and for
  all the QUIC ways on the network, those under way too: they go on to another
  port at once. Nothing is counted, and such a port is not left every 30 s
  either: the next would have to be taken for a call again. After 15 s of
  silence it is left, for what the server sent meanwhile may have been taken for
  the beginning of something else.
- *Whether it helps* is known from the first of them. One that let twice as many
  packets through as the port that was stopped, or more, tells that it does. One
  stopped before that tells that it does not: no port begins so any more, not
  even in the form `stun`, since it costs two of the few packets a port lets
  through, and all are counted as above. Where it was known to help, or that one
  was stopped after fewer than half as many as the first, it takes two, for the
  line may have stood still; the ports begin so meanwhile, and are counted.
- *Not answered at all.* A network may stop just what begins as a call. Where
  nothing comes on such a port, for as long as a silent one is given or for 2 s
  while the connection is made, the next does not begin so; and where that is
  answered, twice one after another, none does any more.
- *Known to all*, for a day and between runs, with what is said above. What core
  v0.82.0 had learned on a network, by counting at once, is asked anew: ports
  begin as calls there first.
- *Told.* A report says of a QUIC way whether it helped (`stun`).

Measured as above, each version four times on each network, at the same time:
the share of messages answered within 3 s, how long a page takes in the middle
of all of them, and how soon the first connection was made.

| | v0.82.0 | v0.83.0 |
|---|---|---|
| over UDP, only what begins as a call goes on after 16 packets | 96 %, 2.8 s, 2.3 s | 100 %, 1.6 s, 2.2 s |
| the same after 40 to 56 | 99 %, 1.9 s, 3.1 s | 100 %, 1.4 s, 2.6 s |
| each connection stopped, however it begins, after 16 to 24 | 99 %, 3.0 s, 3.4 s | 100 %, 3.1 s, 5.1 s |
| 26 to 36 | 99 %, 2.4 s, 3.3 s | 100 %, 2.6 s, 5.0 s |
| 40 to 56 | 100 %, 1.9 s, 3.0 s | 100 %, 1.9 s, 4.4 s |
| 110 to 130 | 100 %, 1.4 s, 2.2 s | 100 %, 1.4 s, 2.2 s |
| 40 to 56, 250 ms and 3 % lost | 97 %, 5.6 s, 4.4 s | 99 %, 5.6 s, 8.4 s |
| after 1.6 to 2.6 s | 99 %, 1.5 s, 1.0 s | 100 %, 1.4 s, 1.0 s |
| nothing stopped | 100 %, 1.4 s, 1.0 s | 100 %, 1.4 s, 1.0 s |
| nothing stopped, 250 ms and 3 % lost | 98 %, 5.7 s, 2.1 s | 98 %, 4.9 s, 2.1 s |
| a line that stands still for 4 s of every 30 | 95 %, 1.4 s, 1.0 s | 95 %, 1.4 s, 1.0 s |

Against the first of these filters v0.82.0 used some 950 connections in 100 s, of
which 117 were stopped; now one is, and each QUIC connection keeps the port it is
on after it. What is new costs a second and a half to two (four on the lossy
line) where a call's beginning does not help, once a day on a network: one more
port has to be stopped before anything is counted. Known from before, the first
connection is made in 1 s there and in the first case. The filter forgets a flow
after 15 s in which the client sent nothing: with the client stopped for 20 s,
as a phone that sleeps, the first answer came 0.3 to 1.8 s after it went on,
whatever the filter does with what the server sent meanwhile.

**Packets written for a network** (implemented, core v0.98.0; package `firsts`). What has a
flow over UDP let through differs from one network to another and from one month to the
next, and a call's beginning and a DNS query, which are in the code, are two guesses. So
each way over QUIC, and over HTTP/3, through a CDN or straight to a server, has one more
form, `own`, whose first packets are written as text, by the owner of a server for each
network, or by a user in their own app.

- *The language* is the one there is for this, of AmneziaWG's `I1` to `I5` and Xray's noise
  of type `exp`: `<b HEX>` for bytes, with `0x` before them or without, `<r N>` or `<r A-B>`
  for so many random ones, `<rc N>` for letters, `<rd N>` for digits, `<t>` for the time and
  `<c>` for a counter, in 4 bytes each, and `<n>` for 8 random bytes; so
  `<b 0d0a0d0a><t><r 24>`. A beginning has a name and one to three packets, of 1250 bytes at
  most, that go one right after another: they are taken from what a network lets a port
  carry, which may be five. There are up to four for a network, 64 networks, and 16 KB in
  all. What is wrong with a text is said at once, and at which character.
- *The way* is added by the server to each such way in, but not where only what is encrypted
  is asked for (`ech`, §8.5): the last of a link, ahead of DNS. The link has the form's name
  alone, some ten characters more in a short one; no text is in it, for a packet of 1200
  bytes would make a link of 600 characters one of 2400.
- *What holds* on a network is the user's own (`settings.ways.firsts`), else what the server
  gives for the mobile network's codes, for the provider's number, for the country, or for
  all: the first of these that has something, as the names of decoys (`firsts.On`). The
  server has it in its file (`firsts`: `all`, and `by` network; `GET` and `PUT /api/firsts`)
  and tells it to a client with its hints (`relay.Hints`), after each connection; so one that
  never connected has only its user's. Hints that would be too long to be read leave out the
  networks that the fewest tries came from.
- *Where nothing is written* the way is none: it is not tried, checked, pinged or shown
  (`internal/engine/own.go`; `unwritten` in `profiles.list`), and nothing is as it was
  before only in that. Where something is, it is a form like another: after the others, till
  what it did puts it elsewhere, and tried by the engine itself while connected, as one of the
  ways least is known of.
- *Each beginning has a connection of its own* (`behindEach`), on a socket of its own: until
  QUIC's handshake is over a server answers the first address alone that the connection came
  from, and a filter goes by what came first. The next is tried where 2 s brought no answer to
  the connection itself: a text that is a whole packet of QUIC is answered as one by whoever
  gets it, which says nothing. (Over QUIC straight to a server since core v0.109.0 where 1.2 s
  did, beside the one before, and once each had its turn from the first on again, as above.) The one behind which a connection was made last goes first the
  next time on that network, kept between runs; then those that were answered, one time in four at
  the least, whether a connection was made or not; then those hardly tried; and last those left
  without an answer three times and more (core v0.104.0; until then one that was answered with none
  made went last, behind those that never were). Several addresses tried at once are one time.
- *On each new socket and port* they go first, made anew, and again after 15 s in which
  nothing went, as a call's beginning does. They are never exchanged for that: neither where
  a port was stopped, nor where calls are known to be let through. What such ports carry is
  learned apart, and says nothing of whether calls help the others (`Limits.OwnFirst`).
- *Told.* A report names the beginnings a way went behind (`names`: `silent`, or `answered`)
  and which list it was (`texts`, a digest of it): never a packet, which no log has either.
  What a way did with another list is not held against it, neither in the client's memory nor
  in the server's hints.
- WARP has none of this: its own beginnings are the app's (`warp.Noise`).

Measured with the project's own ways, through a filter that lets a flow over UDP go on only
where its first packet is of one kind (27 December 2026; `lab/netlab -rule begins`):

| | connected in |
|---|---|
| QUIC, QUIC over many ports, HTTP/3 through a CDN and straight, with that kind written | 0.9 to 1.2 s |
| the same with STUN, a DNS query or nothing first, or another text | not at all |
| four beginnings, the fourth of them the right one: the first time | 6.9 to 7.2 s |
| and the second time, that one first | 0.9 to 1.35 s |
| v0.95.0, every way of a real server, on a network where all is well (50 runs) | 1.36 s, at the median |
| the same with nothing written, and with four texts that are of no use | 1.36 s, 1.37 s |
| v0.95.0 where only TCP is let through, nothing written, four of no use | 1.36 s, 1.36 s, 1.36 s |

Where nothing gets through but DNS, what goes first on each way and the order of the ways are
those of v0.95.0. Through Cloudflare itself (`ech.yml`) a way over HTTP/3 behind each of three
texts was up in 0.4 to 0.8 s, and carried 5 MB down in 2.8 to 4.0 s and 1 MB up in 2.1 to 2.9 s,
as with STUN, a DNS query or nothing first. The links of the project's two servers have 640 and
622 characters, with some 18 more.

**A session that stood still with its ways answering** (mended, core v0.82.0).
Of two ways passed over one after the other, one could be left the one to carry
the session's bytes while the other alone answered: neither carried any, until
the first was pinged again, for up to half a minute; the server's end, which
pings seldom, most of all. Seen after a line stood still, a connection having
been made in the place of another. Now the bytes go on the best way that answers
whenever the one they go on is passed over (`durable.relieve`).

**Uploads over a slow line, and what else two logs showed** (implemented, core
v0.85.0). They came from a fixed line in Iran that carries some 90 KB a second
up, and whose network stops each connection over TCP to a CDN after 75 to 105 KB.
What was wrong was shown by a test of v0.84.0 first, each time.

- *Nothing waits for a close.* What closes a way says goodbye first, which over a
  CDN's WebSocket, over SSH and over HTTP/2 to WARP waits for the write under way;
  one that a stopped connection takes no more of never ends. So an attempt did not
  end, nor its round, and in the last 98 s of a log nothing else was tried; and
  after a loss the next chain waited for the lost one to be closed. Now a
  connection has 200 ms for the goodbye of its kind (`soonClosed`), the session's
  CLOSE 400 ms on a way that takes nothing (`way.bye`), and then the sockets under
  it are closed (`wire.Meter.Cut`). A dial whose time is over is waited for 300 ms
  more, and the engine closes chains beside what it does next (`Engine.shut`).
- *About a second of the line under way* (`internal/session/pace.go`; in another form, and at
  both ends, since core v0.104.0: "Downloads that leave room", below). What a way
  was given and its far end has not had waits below the session, in the order it
  was given: in the system's buffers, in the CDN's, on the line. Up to 4 MiB, it
  was 45 s of such a line, with the pings and each new request behind it, and a way
  that carried the upload well was left as one the network had stopped. The client
  now finds how quick each way is, by how much of what it was given the server has
  had, and in what time (`flow`), and has as much under way (64 KiB before that is
  known) as goes in a second, or in half a second more than its path takes where
  that is longer; a quarter of that for one round trip every five seconds, for the
  time of the path alone to show.
  While that is less than the 4 MiB, the streams wait their turn before the session
  as they do over DNS. Where it is more, on a quick line, nothing changes, nor does
  what the server sends.
- *A POST is a quarter of a second of the line* (`postSize`), from 8 to 256 KiB.
  The server has nothing of one before it has it whole, and the four of 256 KiB
  under way at once took 11 s. Beside four, one that is full goes at once, up to
  sixteen, where all go over one connection: an upload does not wait behind the
  small ones of a moment before.
- *Slow is not stopped.* In the logs none to four packets came on a stopped
  connection in the 25 s after its last word, and over a hundred in five seconds
  on one that carried the upload. So a way is silent only where its connection
  carries nothing either: what the sockets say was taken and came
  (`wire.Meter.Taken`; packets where they do not say) counts as a word where it is
  more than 2000 bytes, and 4 KiB a second, since the last (`way.look`), and so
  does the answer to a POST. What the server takes counts beside what comes where
  what is asked through the tunnel has no answer (`outbound.moved`). An answer is
  due since the first of what went and had none (`dueSince`), not the last: some
  more goes on a way that has stopped, until there is no room on it. And a new way
  over which the server took 32 KiB of the upload that waited is one that carries
  (`provesTaken`), though what is asked through it waits behind that.
  A way kept ready beside the one in use is not taken for stopped either while it
  waits behind what that one has on the line (not where that is one over DNS: its queries leave the line free), or what goes on it is lost there and
  sent again seconds later: it is given eight times as long as that one takes to
  answer now, before it counts as silent (`durable.behind`).
- *After every way was stopped.* What had gone on a way that was passed over while
  no other answered goes again as soon as one does, on either end; the server sent
  it again only once it gave that way up, after 70 s, and the session stood still
  till then. A way that joins while none answers says that it comes in the place of
  the one before, which has servers of before do the same. And the session goes on
  over a way that was heard of since another fell silent (`lateSince`), not over
  one that was the quicker until both were stopped.
- *A session does not end with the connection it began over*, over WebRTC either.
  What a WebRTC server hands on ran under its peer's context (`rtc.Server.run`):
  30 s after that connection fell silent the server ended the session, though it
  went on over another by then, and an upload that had gone on after the cut stood
  still for good. It runs under the server's now.
- *One that did well goes first again* (`internal/engine/well.go`). A chain lost
  within five minutes went after all the others for half an hour, for a network
  that lets each connect and stops it seconds later; so did the only one that
  worked, having carried 4 MB, and its turn came 27 s after the loss. Now one that
  carried a megabyte as the one in use, or lasted 30 s, is the first tried after it
  was lost, unless another did better within the half hour, lasting longer. It has
  another turn after the others in the same round, as the network may be back only
  then; and that it did well is forgotten once another connects where it does not.
  One that stopped sooner goes last, as before.
- *More is asked where a way stops soon* (`internal/engine/short.go`). One that
  network stopped after 75 KB had brought the 64 KiB it was filled with: it was
  taken for one that carries, "connected" was said, and 0.8 s later it was dead.
  Where a way to a CDN is stopped within 20 s having brought from 64 to 256 KiB, those
  to a CDN made on that network after it, over TCP and HTTP/3, are filled with twice or
  four times as much, for a day or until one brought 256 KiB (`noise.FillMore`: a server
  of before fills with 64 KiB as it did). A way straight to the server is filled with
  64 KiB always, and says nothing of what the others are filled with (since v0.108.0:
  where a network stopped each such connection after some 400 packets, 256 KiB of filling
  was all that it carried; how much one is let carry is learned of it by itself, and it
  is left before). Its kind rests at once, and those like it, every way over TCP
  to a CDN among them, are tried after the others, over other servers too. The
  search for addresses of a CDN fills each with 128 KiB at the least. And a chain
  connects only once its own way answered: it shares a session with others to the
  same server, and what was asked through it could be answered over theirs.

Measured with the real programs over a line made for it (90 KB a second up,
8 Mbit/s down, 140 ms there and back; a message every half second beside an upload
of 5 MB), three times or more over each of eight kinds of way: a CDN's WebSocket,
XHTTP over HTTP/2 and HTTP/3, QUIC, WebRTC, REALITY, scrambled TCP, SSH.

| | v0.84.0 | v0.85.0 |
|---|---|---|
| the upload | stood still after 9 to 66 s, not over after 237 s, over every kind | whole in 60 to 65 s: 86 to 93 % of the line, 87 over WebRTC, whose own bytes are a tenth |
| messages answered within 3 s while it went on | almost none | all |
| the way said to be stopped, lost or left | 1 to 4 times in an upload | never |
| every connection stopped amid it: found | after 3 to 11 s, on average, by kind | after 2.2 to 2.7 s |
| and the upload goes on | after 3 to 16 s, or never | after 2.8 to 4.3 s, 5.0 at the most |
| 60 Mbit/s, 40 MB over one connection, up or down | 2.8 to 3.5 MB/s, by kind | as much, within 3 %; down over XHTTP a tenth more |
| the same, 1 MB up at first | 0.8 to 1.4 s | as soon; 0.1 to 0.2 s later over XHTTP, whose POSTs count once they are whole |
| one way of seven works, and is stopped; connected again after the loss | 17 to 19 s | 1 s |
| TCP to the CDN stopped after 75 KB, WebRTC free: "connected" on WebRTC | after 11 s, each time | 7.2 s the first time, 1.8 s from then on |
| nothing stopped: connected after | 0.6 to 1.6 s, by kind | the same |

**Scrambled TCP** (implemented, core v0.79.0; experimental). The
`scrambled` way (`internal/scramble`, `session.ScrambledName`) is there to
try whether a network leaves alone what it does not know: it does to TCP
what the quic way's scrambling does to QUIC's packets, so that the two can be
compared. From the first byte to the last each side is random: a nonce, and
then what is sent, over which ChaCha20's stream under a key from the way's
secret, which the links carry, is XORed. No header, no name and no length is seen that
is always the same. The first eight pieces each side writes say, in the
stream, how long they are and how many bytes after them are to be thrown
away, both drawn at random (up to 1300 bytes in all), so that the sizes of
its first packets are other ones each time; after them the stream is what is
sent and nothing more. All of those pieces is XORed, for the handshake goes in them, whose
keys are not random to look at. After them, since core v0.105.0, it is of each of the
session's messages the two bytes that say how long it is, and no more: the rest is sealed,
which is random, and XORing that too took a server more of its time than sealing it. The
session inside is secured as on any way (§8.1), and who a user is, is checked there.

Whoever does not hold the secret gets no answer. The client's stream begins
with its clock and a proof of the clock and the nonce, made with the secret,
as random to look at as the rest; the server looks at the first packet of a
connection alone, as a reality way does at the hello, and takes it if the
proof is right, the clock within six hours of its own, and the nonce not seen
before (kept in memory for twice as long, until the server starts again).
Anything else, a client's first packet recorded and sent again among it, is
read and not answered, and the connection closed after 40 s to 3 min, a time
drawn before anything came. In links the way comes after the others
that are not over DNS; in reports it is a way of its own, and so is a QUIC
way with its packets scrambled (`quic-obfs`, since core v0.80.0), for the two
to be compared.

**Its second form** (implemented, core v0.81.0; off unless the way's `forms`
name it). From November 2021 China's firewall was seen to stop a connection
whose first packet from the client looks random: it is of no protocol the
firewall knows, has little text in it, and has from 3.4 to 4.6 bits set in a
byte, on average (Wu et al., "How the Great Firewall of China Detects and
Blocks Fully Encrypted Traffic", USENIX Security 2023; the authors saw it stop
doing so by 15 March 2023, and whether it does now is not known here). The
first form begins with such a packet, by design. In the second
(`"first": "uneven"`, `scramble.Uneven`) bytes with few of their bits set, or
with many, are strewn among that packet's, so that it has fewer than 3.25 bits
set in a byte, or more than 4.75, and so has as much of it as goes first where
a network's segments are short (from 200 bytes on). It begins with a seed of
24 bytes, as uneven as what is strewn; the seed and the way's secret say where
in the packet the first form's bytes are, and how long it is. Which way it is
uneven, how much is strewn and how long the packet is (up to 1300 bytes) are
drawn anew for each connection. All that comes after that packet, all that the
server sends, and the first form itself are as they were.

The server reads either form on the way's one port, and looks at the proof,
the clock and the nonce in the second's first packet as in the first's. The
way's `forms` say which the links have: `whole`, the first, alone if none are
given; `uneven`, the second. Each is a way of its own in the links, in what is
learned of a network, and in the reports (the form `uneven`). In China a port
where one connection was stopped stayed shut to that client for two or three
minutes, whatever came next: there the second form wants a way, and a port, of
its own.

**Downloads that leave room, and ways that are kept** (implemented, core v0.104.0). A log from a
fixed line in Iran (28 December 2026) that carries some 40 KB a second showed a user who was
connected for whom nothing worked beside a download: names were not found, no new connection
began, and the app changed ways again and again, none of them better.

- *About a second of the line under way, at both ends* (`internal/session/pace.go`). What the
  server had given a way and the client had not had, up to 4 MiB, was over a minute of such a
  line, and every answer, name and ping waited behind it. Both ends now have as much under way as
  comes through in about a second (`queued`: 1 s at the server, 0.9 s at the client), counted by
  the session's own acks and not by what the sockets say, for behind a CDN most of it waits in the
  CDN. How quick a way is, is what came over the last round trip, or over the last 1.5 s where that
  says less, one such after the other telling a part of it; but as it begins, and while it is found quicker by a quarter from one
  round trip to the next, what says so is believed at once, or a way beside another program's
  download would long not get its share. How long something
  waited is by how much longer it took to come *there* than the least that anything did, which an
  ack that says when it came tells (`noise.Times`) though the two clocks have nothing in common:
  how long the ack took back says how much the *other* end has under way, and with a download and
  an upload at once neither could tell its own from the other's. Once a minute, 5 s
  after a way began, and once all that went in for two round trips waited half as long again as it was to,
  less is under way for a moment, so that the path shows. What
  TCP loses, and loses again as it goes again, holds up all that went after it for two seconds and
  more: that is no longer path, nor is what comes all at once in the end quickly carried. So a path
  is taken for twice as long as before at the most, and where that is not enough what goes in from then
  on tells whether it is longer yet; how quick a way is, is judged by the whole of the time that what came
  was under way for, and how late the acks come by a part of each. (Taken for a path of 1.5 s
  in place of a quarter of one, such a stop had the server put several times as much ahead of all that was
  said, and move the session to its other connection, which seemed much quicker, and back, each time
  sending all again.) A way begins with 16 KiB, or as much for each second that making it took, to 48; has as much more
  as its path is long (three quarters of that); and at the server, where it carries over 400 KB a
  second, up to twice as much, for more is held up there behind what was lost: over 100 for one over
  QUIC, whose packets go out in bursts where a network stops its ports. What goes
  again over another way says nothing of how quick that one is, until something after it comes. Over
  DNS all is as it was.
- *Short connections have a second of the line too* (core v0.105.0). A way made of them had up to
  1 MiB under way whatever the line carries, 25 s of one of 40 KB a second, and streams were let
  write in the order they came. Now what is under way there is as much as on any other way, 1 MiB
  at the most, the streams write in turn, and what came is said after 150 ms (400, until then),
  for the other end to know how quick the way is; that is a word on connections that are there
  anyhow.
- *Turns* (`internal/session/room.go`). While there is less than the 4 MiB, the streams write in
  turn: ahead of the way there is a sixteenth of what may be under way (2 to 256 KiB), a turn being
  as much and no more than 32 KiB, and the next is the one that was
  let write least: a stream that is new, or says little, goes before those that write on and on, by
  up to 16 KiB. One that had nothing to write for a tenth of a second counts as new again: else a
  chat, the only one to write for a while, waited behind the first 16 KiB of each stream that a page,
  or eight downloads at once, begin with. A client that has a download gives way to it: its upload
  waits less by as long as its acks come late.
- *What waits is kept in blocks* (`internal/session/held.go`), of 16 KiB. What an end wrote and the
  other has not read was one piece of memory, all of which was copied into a larger one again and
  again as more came: a twelfth of the processor's time of a server that many download from.
- *A resolver's connection has a time of its own* (`carrier.Options.DialWithin`, `carrier/own.go`).
  It takes three round trips before a name is answered over it, and was given up with the query that
  asked for it, after 4 s: on a line where a word takes 2.5 s there and back it was never made. It has
  20 s now, however long the queries may wait, which all share it; it is begun as soon as the client is
  connected, and again when the session is moved to another chain; and an answer is taken for as long
  as its query lives, 10 s, the second resolver being asked beside the first after 4 s. A name that
  had waited when the connection to the server was lost is asked again over the next, in what is left
  of its time (`tundns.Config.Again`). Resolvers that carry a way over DNS are asked as before.
- *Far is not dead.* How long a way's handshake took is what its first ping is judged by
  (`way.trip`), at both ends: one that took longer to answer than a silent way is waited for (2.5 s)
  was taken for one that the network had stopped, each time anew. So what is asked through the tunnel
  is waited for by three round trips where these are longer than a second (`asks.over`).
- *A way that is made anew keeps the session.* The connection made in the place of the one that
  carried the session takes it at once (`durable.after`), at the server's end too, which knows it by
  the way it came in by. Its round trip not being known yet, another was taken for the quickest, five
  times as slow as it might be. It begins with what is known of the path (`durable.known`), for its
  own first word waits behind what the one before has under way yet. And a way that carries much is
  compared with one that is idle without what waits on it (`way.free`).
- *A new stream goes where it is answered sooner* (`tunnel.pick`, `durable.answersIn`). A lane that
  stood still carried nothing, and so was the least busy. Now a lane counts as answering later by as
  long as an answer is due on it already, and only lanes within half as long again, and 100 ms, of the
  quickest are looked at for the least busy.
- *In the log*, at both ends and in debug: which way each line is of, as `scrambled:9443`, and the
  lane; and once a minute in which a session carries something, how much went and came, how many
  streams are open and how much waits (`session/minute.go`).

Measured with the real programs on a line of 40 KB a second each way, 230 ms there and back, that
loses 2 % (three runs of each, a minute and a half; core v0.103.0 beside it), one, three and eight
downloads going on:

| | v0.103.0 | `ssh` | `scrambled` | `quic` | `cdn` |
|---|---|---|---|---|---|
| messages answered within 3 s | under 1 % | 99.5 to 99.7 % | 98.6 to 100 % | 99.8 to 100 % | 97.3 to 99.5 % |
| names, asked by the tunnel device, within 3 s | 1 of 90 | 99.3 to 99.7 % | 98.3 to 100 % | 100 % | 97.3 to 99.3 % |
| first byte over a new TLS connection within 8 s | none | 100 % | 100 % | 100 % | 98.3 to 100 % |
| the downloads, KB/s (v0.103.0) | | 31 (30) | 31 (31) | 32 (35) | 29 (26) |

What they lose over QUIC is what the rest has now, which had nothing before: with messages alone
beside them they carry 34.9 KB a second (35.7). Over two lanes, 64 runs of five minutes with three or
eight downloads, 99.5 % of the messages were in time, and in none fewer than 95.8 %. With an upload
beside the download, that has 13 to 17 KB a second (5 to 15), and the downloads 23 to 30 (20 to 34),
for the upload does not wait behind them any more; 96.7 to 99.5 % of the messages are in time then.

On the lines the BBR of core v0.102.0 was measured on, and on ones of 2 and of 60 Mbit/s, the downloads carry
95 to 120 % of what they did, but for four: where 1 % is lost and the network stops each port of the
QUIC way after some fifty packets 94 %, and over `cdn`, whose far end sends as TCP does by itself, 94 % with
2 % lost, 90 % with 3 % and 84 % where that is a quarter of a second away. There TCP stands still for a second and more
again and again, and has less to catch up with; 96 to 97 % of the messages are in time, where one in
a hundred was.

| names | v0.103.0 | now |
|---|---|---|
| 2.5 s there and back | none is ever found | all: the first after 4.0 to 4.8 s; of the next, over `cdn` and `quic` 93 % within 4 s and none in more than 4.8, over `ssh` and `scrambled` three in four within 4 s and none in more than 6.3, most of the slow ones while another way is made and filled |
| forty at once as it connects, beside three downloads: the slowest | 1.3 to 1.9 s | 0.5 to 1.4 s |
| a line that stands still for 6 s of every 30 | 96.9 % over `ssh`, all over the others | all but 1 of 1,196 |
| a good line, the first | 0.2 s | 0.06 s |

Every connection stopped for good amid a download: it goes on as soon as before, but over QUIC on the
thin line a second later, for there each was taken for stopped before it was. Twenty phones that download
from one server at 40 MB a second together: 9.7 s of a processor for each GB over QUIC (10.8), 5.2 over
scrambled TCP (6.4), and 120 and 99 MB of memory (150 and 122).

A typical ladder:

1. WARP over WireGuard
2. WARP over MASQUE / HTTP/3
3. WARP over MASQUE / HTTP/2
4. `noise-kcp` session over DNS
5. WARP over MASQUE / HTTP/2 over a DNS tunnel in pipe mode

---

## 10. Engine state machine

The engine is an actor: one goroutine owns all state and receives commands and
events on channels. Nothing else mutates state.

| From                                          | Event        | To            |
|-----------------------------------------------|--------------|---------------|
| Idle, Failed                                  | `connect`    | Connecting    |
| Connecting, Reconnecting                      | `validated`  | Connected     |
| Connecting, Reconnecting                      | `failed`     | Failed        |
| Connected                                     | `path_lost`  | Reconnecting  |
| Connecting, Connected, Reconnecting, Failed   | `disconnect` | Disconnecting |
| Disconnecting                                 | `stopped`    | Idle          |
| Connecting, Connected, Reconnecting           | `switch`     | Connecting    |

This table is implemented verbatim in `internal/engine`; any other
transition is rejected as a programming error.

What the events mean in practice (implemented):

- **`validated`**: a chain was built, and a stream opened through it to one
  of the health targets in the settings (two public addresses on port 443
  by default). A stream that opens, or is refused, was answered from the far
  end; nothing is sent on it. A chain that is up and carries nothing is
  closed and the next is tried.
- **`failed`**: in `Connecting`, one round over the ladder connected
  nothing, unless the connection was asked for with `keep_trying`, in which
  case rounds repeat with back-off (2 s doubling to 60 s) until one does. In
  `Reconnecting` rounds always repeat, for as long as the settings say
  (`reconnect.give_up_after_s`; forever by default). On failure everything
  is taken down, the listeners included.
- **`path_lost`**: the active chain stopped carrying traffic. Every stream
  that opens through the tunnel is news of it, so the engine asks only when
  there has been none for `health.interval_s` (60 s by default), or when
  three dials in a row failed in the way a dead tunnel fails. A check that
  fails is made once more before the path counts as lost.
- **`switch`**: another profile was asked to connect while one is up or
  coming up. That session is taken down, as a disconnect would, but for
  its tunnel device, which the new session takes over when it asks for the
  same device and `tun.close_on_switch` is not set: what applications send
  meanwhile stays in the device, carried by the new session's rules and
  resolvers from then on, and refused until its chain is up, instead of
  going around the tunnel while the device is closed and opened again.

The ingress (the SOCKS5 listener) belongs to the connection, not to the
chain: it stays where it is while chains are replaced under it, and what
dials through it meanwhile is told there is no connection.

---

## 11. Control API

- **Protocol:** JSON-RPC 2.0, one JSON object to a line.
- **Transport:** a Unix socket, `novrad.sock` in the engine's directory
  (Linux, macOS, Android, and Windows 10 and later, which has Unix sockets
  too), and in-process: the same handler can be called without a socket,
  which is what the Android binding will do and what `novra` does for
  profiles and settings when no engine is running. So there is exactly one
  API.
- **Access:** the socket is a file in a directory of its owner's, readable
  by its owner alone. No network listener. An engine that is the system's
  service (`novrad -socket-group GROUP`; `packaging/linux` holds the
  systemd unit, `/run/novra/novrad.sock`) is the exception: its socket is
  open to everyone to knock on, and the engine asks the system who is at
  the other end (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). Root
  and its own user may do everything, the members of the group (by their
  program's groups or the user database, so that someone just added is in
  at once) everything but change `routing.lists`, whose files the engine
  reads with its own rights; anyone else is told the command that would
  let them in (code 6). This is how the desktop app, its user's, drives an
  engine that runs as root.

| Method                         | Purpose                                     | |
|--------------------------------|---------------------------------------------|-|
| `engine.status`                | state, active chain or those being tried, counters | implemented |
| `engine.connect`               | connect with a profile ID                   | implemented |
| `engine.disconnect`            |                                             | implemented |
| `engine.check`                 | look at the connection now: the network changed | implemented |
| `profiles.list/get/put/delete` | manage profiles                             | implemented |
| `profiles.import`              | import a `novra://` link or QR payload      | implemented |
| `profiles.link`                | a stored profile as a `novra://` link       | implemented |
| `warp.register`                | register a WARP device and store its profile | implemented |
| `events.subscribe`             | stream of state changes and logs            | implemented |
| `settings.get` / `settings.put`|                                             | implemented |
| `scan.start` / `scan.cancel`   | search for resolvers that carry a chain's DNS tunnel (§9.1) | implemented |
| `engine.speed`                 | measure the connection: latency, download, upload (§9.2) | implemented |
| `engine.faster`                | for WARP over MASQUE, move to a faster way to the endpoint (§9.2) | implemented |
| `routing.import`               | read an Xray routing into rules, and put them in the settings (§5.3) | implemented |
| `routing.check`                | what the rules make of destinations (§5.3)  | implemented |
| `geo.info` / `geo.update`      | the geosite and geoip lists read, and downloading newer ones (§5.3) | implemented |

Parameters, results and error codes are in
[`docs/control-api.md`](control-api.md). Closing the UI never stops the
engine.

---

## 12. Configuration

One versioned schema, stored as JSON. A profile names its chains from the top
stage down:

```json
{
  "schema": 1,
  "id": "example-com",
  "name": "example.com (hemn)",
  "chains": [
    {
      "exit":    { "type": "relay" },
      "session": { "type": "tls", "server": "203.0.113.7:443", "name": "example.com",
                   "pins": ["<64 hex digits>"],
                   "server_key": "<64 hex digits>", "user_key": "<64 hex digits>" },
      "carrier": { "type": "direct" }
    },
    {
      "exit":    { "type": "relay" },
      "session": { "type": "noise-kcp",
                   "server_key": "<64 hex digits>", "user_key": "<64 hex digits>" },
      "wire":    { "type": "dns", "zone": "t.example.com", "stealth": true },
      "carrier": { "type": "dns",
                   "resolvers": ["10.0.0.1", "tcp://10.0.0.2",
                                 "https://dns.example/dns-query#192.0.2.1"],
                   "fingerprint": "chrome", "rate_limit": 50,
                   "cover": { "every_ms": 5000 } },
      "off": false
    }
  ]
}
```

Each stage decodes its own options and rejects fields it does not know. A
chain with `"off": true` is a way the user turned off: it is kept and not
tried, and whether a chain is off is not part of its digest (§9.3). One
with `"old": true` is a way its server no longer gives, kept for a while
and tried after the others (§8.5, the ways given again). A
profile with every chain off is not valid. The server writes users' links
(§13); links made before users existed have no `user_key`, and may name
`"protocol": "novra"` on the session and `"profile": "native"` on the wire,
which are still read.

**Settings** are what the engine runs with whichever profile is connected,
in a second versioned schema (`config.Settings`):

```json
{
  "schema": 1,
  "socks5": { "listen": "127.0.0.1:1080" },
  "connect_on_start": "home-dns",
  "health": { "targets": ["1.1.1.1:443", "8.8.8.8:443"], "interval_s": 60 },
  "reconnect": { "give_up_after_s": 0 },
  "routing": { "direct": ["ir", "private"] },
  "tun": { "enabled": false, "dns": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"] },
  "discovery": { "enabled": true, "lists": ["system", "iran", "global"] }
}
```

`socks5.listen` may be `"off"`; an address other devices can reach needs
`username` and `password`. `routing` is described in §5.3; empty, everything
goes through the tunnel. `tun` is the tunnel device (§5.1, §5.2), with a
`name` (`novra0`) and an `mtu` that can be set, and is better left at 1500
(§5.1 says why). `discovery` is the
search for resolvers when a chain's own do not reach its server (§9.1).
`experimental` holds what is being tried out, each off unless set, and is
written only when something in it is: `masque_connections` (§8.4, several
connections). They take effect with the next connection.

**The store** (`internal/store`) is one directory, `novra` in the user's
configuration directory unless another is named: a file for each profile,
one for the settings, one for the engine's memory (§9.3). Everything in it
is for its owner alone, and each file is replaced in one step.

**Share links:** `novra://` followed by base64url (no padding) of the
DEFLATE-compressed profile JSON. Secrets in links are limited to what a client
needs: the server's public key, never its private one, and the user's own
private key, which makes the link the user's secret. A server gives one link a
user (`Server.UserLink`), and so does a panel for each of a customer's servers.

**Short links** (`internal/config/short.go`, core v0.89.0) hold the same profile
packed closer, for what a person copies and for a QR code: 603 characters where
the link of a server of the project's own, with 25 ways, has 1,492. Opened, the
profile is the same to the letter, so a way keeps its digest and the engine sees
no difference. After `novra://`, in base64url, there are:

- the number of the packing, 6 for this one. No DEFLATE stream begins with a byte
  whose second and third bits are both set, so an older link is never taken for a
  short one; the numbers of later packings are to be 14, 22, 30 and so on, and a
  version that does not know one says that a newer one is needed;
- a DEFLATE stream (RFC 1951) of a text close to the profile's JSON, with a fixed
  sample of such a text for its dictionary (`internal/config/sample.go`), which has
  the name of every option, way and form, and no address, name or secret;
- the bytes of the keys, pins, secrets, paths and IPv4 addresses, which the text has
  only the places of: as text they take a third to twice as much, and do not compress;
- the CRC-32 of all that, so that a link that lost a character on its way is an error
  and not another profile.

In the text the server's key, the user's and the server's address are there once,
each way once, and each other form of it as what differs from an earlier one; the
exit `relay` and the carrier `direct` are not mentioned. What the sample does not
know is written as it is. A profile unpacked is at most 64 KB, as with any link, at
every step of its unpacking. The sample is part of the packing: it does not change
once released, and a test holds its digest and links that were made with it.

Only what a person copies or scans is short: `profiles.link` (the app's copy and QR
code), `novra-server user show`, and the panel's. A subscription's page, a page's link
(below), the server's management API and what a server gives a client that is
connected to it keep to the older packing, which every version reads.

A subscription's page is fetched through the tunnel while there is one, and directly
where that fails; but not where its certificate was not taken, which is the same one
from anywhere: to ask for it directly would only show the network where the page is.
With no tunnel, as the first time there never is one, it is asked for as the ways
through a CDN begin (`internal/engine/page.go`, core v0.86.0): whole, and where that
is stopped in the next of their forms, with the user's or its servers' names, order
and numbers, and by what is known of the network, which its tries teach as the ways'
do. Its address comes from `internal/names`, which puts the last good one in the place
of one that no server on the internet has. Behind the CDN, or where its name is looked
up falsely or not at all, it is asked for at addresses of the CDN too: those of the
user's and the servers' that work, or a few others. The sockets go outside the tunnel.
A page with a pin, one at an address and one over plain HTTP go over a plain
connection, and one at a server of its own as well at first.

A page may have a picture, which an app shows beside its name (core v0.105.0,
`internal/control/icons.go`). The page's answer says only which (`Novra-Icon`, the
first 32 digits of its SHA-256): on a network that stops each connection after 35 to
51 packets the whole of that answer has to stay small. The picture, a PNG of 100 KB
and 512 pixels a side at the most, is at the page's address with `/icon` at the end, and
is fetched as the page is, once the page was fetched and taken up, where it is another
than the one that is kept. Nothing waits for it, and nothing is said of one that does not
come or is not the one named; where nothing was connected it is asked for again as soon
as something is. A picture whose connection was let through and then stopped is not asked
for in another form, and nothing is learned of the network from it: it was stopped for how
much it is.

A page that gives links (a subscription: a panel's page for a customer) can
offer one that holds them all and says where they came from:
`novra://A.B?sub=ADDRESS&name=TITLE`, the payloads of its links with a dot
between two, the page's address (with its `#pin=`) and what the page calls
them, both escaped as in a web address. Opened, it gives the profiles at
once, whether or not the page can be reached then, and they are the page's
from then on: fetched from it as soon as it answers, and now and then
after. An app older than v0.67.0 cannot read it.

---

## 13. Server

`novra-server` is one static binary, `server` with a command line. It is
described by its configuration file, `/etc/novra-server/config.json` (§8.5):

- Its ways in (`inbounds`): DNS for a tunnel zone on UDP and TCP port 53,
  answering as described in §7.3, and TLS on TCP port 443 with a decoy for
  whoever is not a user (§8.5).
- Its users, each with a key, a quota, an end date, and on or off; what each
  has used, counted on every way alike and kept in a state file
  (`/var/lib/novra-server/state.json`), written every minute and when it
  stops. A user whose quota is used up, whose time has run out or who is
  turned off is cut off at once and refused with the reason.
- `keyless`: whether clients without a user key (links made before users
  existed) are let in; their traffic is counted as `keyless`.
- What is done with each stream (`exit`): `relay` or `pipe` (§8.3), with the
  ports a relay may reach and whether it may reach private addresses.
- The management API (`api`), on the loopback, with a bearer token (§8.5).

The commands:

```sh
novra-server init -zone t.example.com -name example.com -address 203.0.113.7 -user hemn
novra-server run                       # the file at /etc/novra-server/config.json
novra-server user add ali -quota 50GB -days 30
novra-server user show ali -qr         # the link, and its QR code in the terminal
novra-server user set ali -days 30 -reset
novra-server user list
novra-server user del ali
```

`init` writes a first configuration (refusing to overwrite one): the
server's key, a certificate of its own for the TLS way, a token for the API,
the DNS way if a zone is given and the TLS way if a name or an address is,
and a first user. The `user` commands ask the running server through its API
where it answers, so that a change takes effect at once and what users have
used is shown; where it does not, they change the file (and `-reset` the
state file) themselves. `-config FILE` names another file for all of them.
`SIGHUP` makes a running server read its file again: users, keyless clients
and the exit at once, the key and the ways in when it is started again.

The older way of running stays, for servers set up before the file:
`run -zone … -key …` serves DNS alone, to clients without user keys, as
before; `keygen` and `link` with flags too.

One command sets it up as a systemd service, with its key, its file and its
first user, and says which DNS records to make and which ports to open:
`install.sh` in NovraServer. On a server it set up before the file existed,
it writes a file with the old zone and key and `keyless` on, so that the
links given out before keep working, and adds a first user.

Operator setup for the DNS way: point an `NS` record for the tunnel zone (for
example `t.example.com`) at a name that resolves to the server, and open port
53 for UDP and TCP. For the TLS way, open TCP port 443; with
`"certificate": "acme"` the name must resolve to the server for Let's
Encrypt. A client adds the user's link and connects; `novra connect
'novra://…'` gives a SOCKS5 proxy on `127.0.0.1:1080`, for TCP and, with the
relay exit, UDP.

---

## 14. Platforms

| Platform  | Ingress                 | Engine host                      | UI          |
|-----------|-------------------------|----------------------------------|-------------|
| Android   | `VpnService` TUN fd     | in-process (gomobile AAR)        | Flutter     |
| Windows   | Wintun                  | Windows service                  | Flutter     |
| macOS     | `utun`                  | launchd daemon                   | Flutter     |
| Linux     | `/dev/net/tun`          | systemd service (`packaging/linux`) | Flutter/CLI |
| OpenWrt   | `/dev/net/tun`          | procd service, static binary     | CLI         |

Release targets for the static binaries include `linux/{amd64,arm64,arm,mips,mipsle}`
(MIPS with `GOMIPS=softfloat`), `windows/{amd64,arm64}`, `darwin/{amd64,arm64}`.

On OpenWrt (23.05 and later) the client is one program: procd runs
`novra service`, the engine `novrad` runs, with its profiles and settings in
`/etc/novra` (`NOVRA_DIR`), which firmware upgrades keep. `install-openwrt.sh`,
published with each release and naming it, installs it: it picks the
program by `DISTRIB_ARCH` and checks it against the release's checksums and
by running it; loads `tun`, or installs `kmod-tun` from OpenWrt's packages
(`apk` or `opkg`) or from a file; keeps the program compressed when the
overlay is short of room, unpacking it into `/tmp` at each start; sets
`GOMEMLIMIT` to a quarter of the memory; and adds a firewall zone for the
device that the LAN forwards to. The routing rules of the device
(`internal/tundev`) take forwarded traffic as well as the router's own, so
every device behind the router goes through, and the queries dnsmasq sends
to its upstream servers are caught by the port-53 rule and answered by the
engine's resolver (§5.2); the network's own resolvers, for names sent
directly, are those OpenWrt keeps in `/tmp/resolv.conf.d/resolv.conf.auto`.

Tested in CI and before every release: OpenWrt booted in QEMU with a
device on its LAN and the tunnel's server on its WAN
(`scripts/openwrt-e2e.sh`) — the x86-64 image of 25.12, 24.10 and 23.05,
and the big-endian MIPS image (Malta) of 25.12 and 24.10, the processor
most routers have — through installing from a release, names, the
router's own traffic, the end of a request, a reboot, the compressed
program, removal, and a router without the TUN driver or the internet; the
programs for ARM and little-endian MIPS are started under user-mode
emulation. Not yet run on a physical router. ARMv5 and ARMv6 are not
supported (`GOARM=7`). Connections from the internet to the router or its
LAN (port forwards) do not work while connected: their replies are routed
into the device.

Android shell (Kotlin) responsibilities, and nothing more: obtain VPN
permission, run the foreground `VpnService`, hand the TUN fd to the engine,
quick-settings tile, and be startable by the system for an always-on VPN
(implemented; the app is in [its own repository](https://github.com/iprodev/Novra),
and its `docs/android.md` describes it). The engine is in the app's process,
bound by gomobile from package `mobile`: the app calls the control API
through one function and is told the engine's events through a callback. The
app keeps itself out of its own VPN, so the engine's sockets need no mark
there.

---

## 15. Repositories and layout

Novra is three repositories, each with its own versions and releases:

| Repository | What it holds | What it releases |
|------------|---------------|------------------|
| [`NovraCore`](https://github.com/iprodev/NovraCore) (this one) | the engine, both ends of every protocol, the command line client `novra` and its service `novrad`, the binding apps are built on | `novra` and `novrad` for every target; the Go module `github.com/iprodev/novracore` |
| [`NovraServer`](https://github.com/iprodev/NovraServer) | `novra-server`, the program a server's operator runs | `novra-server` for every target |
| [`Novra`](https://github.com/iprodev/Novra) | the apps: Android now | the APKs |

The other two are built on this one, as a Go module at a version they name.
They can use these of its packages, and only those:

- `server` is the server side of a tunnel: its configuration, running it,
  its keys, and the link its clients need. `novra-server` is this package
  with a command line. The protocol's two ends stay together here, where
  each change to one is tested against the other.
- `cli` reads command lines the way Novra's programs do and says what is
  wrong with one.
- `sharelink`, `check`, `hellos` and `certs` are for a panel, which is not a
  server itself: a link packed closer and what it holds, trying each way of a
  link, how the ways over TLS begin, and certificates.
- `mobile` is the engine as an app has it. What it answers is written down
  in `mobile/testdata/api.json`, which a test here keeps true and an app's
  own tests read.

Everything else is under `internal/`, where it can change without notice to
anyone.

```
cmd/
  novra/            CLI
  novrad/           engine service
server/             the server side of a tunnel, for novra-server (public)
cli/                reading command lines and saying what is wrong with one (public)
sharelink/          a link packed closer, and what it holds (public)
mobile/             the engine as an app has it: the control API and a host, through gomobile (public)
internal/
  transport/        Address, capabilities, stage interfaces, registry, Join
  chain/            builds a profile chain from the registry
  builtin/          registers every compiled-in stage
  carrier/          dns (resolver pool over UDP, TCP, TLS and HTTPS); direct
  deadline/         resettable deadlines for channel-based connections
  scan/             resolver scanner
  dnswire/          DNS wire profiles, tunnel client and server, wire stage
  noise/            Noise NK channel and keys
  session/          noise-kcp
  exit/             relay, socks5; warp (masque, wg), direct
  relay/            relay protocol and its server side (relay and pipe)
  socks5/           SOCKS5 server and client handshake
  e2e/              client↔server tests over an impaired network; tunnelserver, the server as a program for tests
  warp/             WARP registration, handshake probe and endpoint scan
  masque/           WARP's MASQUE tunnel: QUIC, and the HTTP/3 it needs
  hostdns/          host name lookups on Android, where Go finds no resolver
  netstack/         the user-space TCP/IP stack (gVisor): as a host, for exits, and as a gateway, for the TUN ingress
  ingress/          packets from a tunnel device into streams, flows and DNS queries
  tundev/           the system's TUN device and the routing into it (Linux)
  tundns/           the resolver a tunnel device's applications get
  sockmark/         the mark that keeps the engine's own sockets out of its device
  router/           rules, lists and decisions; the name in what is sent first
  quicinitial/      opens the first packets of QUIC, which everybody can, and their keys
  torrents/         what of a server's users is BitTorrent, refused as it goes by
  udpfrag/          keeps a server's UDP sockets from sending fragments
  discovery/        ladder
  engine/           actor, state machine, lifecycle, health, memory of chains
  control/          JSON-RPC API: server, client, in-process calls
  service/          engine, store and control API run together: what novrad is
  store/            profiles, settings and memory as files
  provision/        profiles that need a device registered first (WARP)
  config/           schemas of profiles and settings, validation, share links
  platform/         per-OS integration (build-tagged); network identity
  version/          build metadata
docs/               this document, the control API, protocol notes
scripts/            licence check
```

A package or binary is created in the milestone that first gives it real
code; the tree never holds empty placeholders.

---

## 16. Dependencies and references

### 16.1 Go dependencies

Each is added in the milestone that first needs it, after its licence is
checked against §16.4.

In use:

| Module                                  | Use                       | Licence    |
|-----------------------------------------|---------------------------|------------|
| `github.com/xtaci/kcp-go/v5` **v5.7.3** | KCP, in tests alone since core v0.110.0: what an older end speaks (§8.1) | MIT |
| `github.com/xtaci/smux`                 | stream multiplexing       | MIT        |
| `github.com/flynn/noise`                | Noise protocol            | BSD-3      |
| `golang.org/x/net` (`dns/dnsmessage`, `http2`) | DNS messages, HTTP/2 | BSD-3    |
| `github.com/refraction-networking/utls` **v1.8.2** | browser TLS handshakes | BSD-3 |
| `golang.zx2c4.com/wireguard`            | WireGuard                 | MIT        |
| `gvisor.dev/gvisor`                     | user-space TCP/IP         | Apache-2.0 |
| `github.com/vishvananda/netlink`        | addresses, routes and rules for the TUN device on Linux | Apache-2.0 |
| `golang.org/x/mobile`                   | gomobile: the engine bound for the Android app | BSD-3-Clause |
| Flutter, `material_ui`                  | the app's screens         | BSD-3-Clause |
| quic-go **v0.67.0**, a copy with changes of the core's own (`internal/quicgo`) | QUIC, HTTP/3 | MIT |
| `github.com/quic-go/qpack`              | HTTP/3 header compression | MIT        |

kcp-go is held at v5.7.3: from v5.7.4 it depends on `juju/ratelimit`, which is
LGPL-3.0. Its own dependencies (`reedsolomon`, `cpuid`, `tjfoc/gmsm`,
`pkg/errors`, `x/crypto`, `x/sys`, `x/time`) are MIT, Apache-2.0 or BSD.

uTLS is taken at v1.8.2 or later: earlier releases have published advisories
about handshakes that could be told from the browser's. It brings
`andybalholm/brotli` (MIT) and `klauspost/compress` (BSD-3, Apache-2.0, MIT).

quic-go is not a module the core takes, but a copy of a release in it, for the sake of
the few changes it needs: which they are, and how the copy is kept (`scripts/quic-go.sh`),
stands in its `README.md`. No tool tells of a newer release or of an advisory for a copy, so
`scripts/quic-go.sh news` is run before every release of the core. Its HTTP/3 carries XHTTP
(§9.3), and is the server the MASQUE client is tested against. The
HTTP/2 of `golang.org/x/net` carries DNS over HTTPS and the MASQUE tunnel
over HTTP/2.

Data that ships inside the binaries:

| Data | Use | Source and licence |
|------|-----|--------------------|
| Address prefixes registered in each country (`geoip:CC`, the countries' lists) | the routing (§5.3), `internal/geo/data/ip.dat.gz` | [ipverse/country-ip-blocks](https://github.com/ipverse/country-ip-blocks), aggregated from the registries' delegation statistics; CC0 1.0 |
| Names by site and country (`geosite:TAG`) | the routing (§5.3), `internal/geo/data/site.dat.gz` | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community), its `dlc.dat` as it is; MIT (`internal/geo/data/LICENSE-v2fly`) |
| The countries' top-level domains | the countries' lists (§5.3), `internal/router/countries.go` | the root zone, as the [Public Suffix List](https://publicsuffix.org) gives it; facts, not its text |
| Vazirmatn 33.0.3 | the app's typeface, for Persian and Latin | [rastikerdar/vazirmatn](https://github.com/rastikerdar/vazirmatn); SIL Open Font License 1.1 |

`internal/geo/data/SOURCES` says which release of each list was taken, and
when; `go run ./gen` in `internal/geo` takes them again. They are refreshed
with releases; between releases `novra geo update` downloads newer ones.

### 16.2 Specifications implemented

RFC 1035 (DNS), RFC 6891 (EDNS(0)), RFC 7766 (DNS over TCP), RFC 7858 (DoT),
RFC 8484 (DoH),
RFC 4648 (base32), RFC 9000/9001 (QUIC), RFC 9221 (QUIC datagrams),
RFC 9114 (HTTP/3), RFC 9220 (Extended CONNECT over HTTP/3), RFC 9113 (HTTP/2, a library's),
RFC 9297 (HTTP Datagrams and Capsules), RFC 9484 (CONNECT-IP),
the Noise Protocol Framework (patterns NK and IK), the WireGuard whitepaper,
RFC 8446 (TLS 1.3, Go's own and uTLS), and RFC 8555 with RFC 8737 (ACME and
its TLS-ALPN challenge, the library golang.org/x/crypto/acme/autocert). The
dnstt protocol description (public domain) was followed until dnstt
compatibility was removed (§8.5).

### 16.3 Projects studied for ideas (no code reused)

Oblivion, Aether, dnstt, dnstt_xyz_app, SlipNet, NoizDNS, VayDNS,
slipstream-rust, SlipStreamGUI.

### 16.4 Licence

Novra is licensed under **AGPL-3.0-or-later**.

- Every Go file starts with `// SPDX-License-Identifier: AGPL-3.0-or-later`.
- Dependencies must be permissively licensed (MIT, BSD, Apache-2.0, ISC, CC0).
  GPL-family (including LGPL) and proprietary dependencies are not accepted.
- `make license-check` enforces both in CI: the header on every file, and a
  licence file without GPL-family text in every module linked into a binary
  (`scripts/check-dep-licenses.sh`).
- The AGPL's network clause applies to `novra-server`: whoever runs a modified
  server that others connect to must offer those users the modified source.
  Unmodified builds need nothing beyond a link to this repository.
- Copyright is held collectively as "The Novra Authors"; no personal names
  appear in source headers.

---

## 17. Conventions

- **Go:** version pinned in `go.mod`; `gofmt` and `go vet` clean; no `panic`
  outside programming errors; errors wrapped with `%w` and matched with
  `errors.Is/As`; sentinel errors per package.
- **Logging:** `log/slog`, structured, with a `component` attribute. Every
  log the engine and the programs write goes through `internal/redact`:
  addresses and names are replaced by a tag (`ip-3f2a`, `host-9c01`), the
  same within one run, so that a log can be shared and still be followed;
  so is what comes after the host in the address of a page (`path-77b1`), where a
  subscription has its token, and all of a link (core v0.104.0);
  ports stay, and so do the device's own loopback addresses and `0.0.0.0`.
  Nothing turns it off, debug logging included. How much is logged is a
  setting (`log.level`: debug, info, warn, error, none), changed while
  the engine runs. A server's log is its operator's and keeps addresses;
  `server.Logs` keeps its last 5,000 lines (at most 2 MB) for the
  management API (`GET /api/logs?after=SEQ`), and `PUT /api/log` changes
  its level at once and in the file. A panel shows it with addresses
  hidden until asked. The server also keeps the machine every two
  seconds for an hour and every minute for a day
  (`GET /api/system/history?window=SECONDS&points=N`, at most N points,
  300 by default, each keeping its peaks), and under systemd can be
  started again from the API (`POST /api/restart`). `GET /api/system`
  also says the country and provider of the machine's public address
  (`country`, `provider`), so that a panel can group its servers. The
  management API compresses an answer of more than about 1.4 kB with
  gzip when the asker takes it: a panel reads every user of a server every
  half minute, about 2 MB for 10,000 users as they are.
- **Concurrency:** every goroutine is started by an owner that cancels it via
  context and waits for it before returning.
- **Testing:** table-driven unit tests; fuzz tests for every codec; an
  in-memory network with configurable loss, delay and MTU for layer tests;
  in-process client↔server end-to-end tests.
- **Builds:** `CGO_ENABLED=0`, `-trimpath`, version injected with `-ldflags`;
  release artefacts ship with SHA-256 checksums.
- **Workflows:** in each repository, `check` checks and tests on every
  change, `build` builds what the repository releases for every target, and
  `release` calls both with the release's version and makes the tag and the
  release only when they succeeded. Here `check` also binds package `mobile`
  for Android, to see that it still can be.
- **Commits:** small, imperative subject lines, one logical change each.

---

## 18. Security and privacy

- No telemetry, no analytics, no remote configuration. The one thing a
  client tells beyond what it carries is the report of how a Novra server's
  own ways did, to that server alone, and it can be turned off (§8.5). The routing lists are
  part of the binary or files of the user's; none is fetched.
- Profiles and keys are stored with owner-only permissions.
- Threat model: an on-path censor with DPI, active probing, resolver
  hijacking, IP blocking and throttling. Out of scope: a compromised device.
- Active probing resistance: the server answers non-tunnel queries like any
  other authoritative server, its TLS port answers like a web site, and a
  session cannot be opened without the server's public key and, unless the
  server lets clients without keys in, a user's key. A handshake that is not
  a known user's gets no answer, over DNS, and the decoy, over TLS.
- What a server operator learns: which user's key opened each session, and
  how much each user moved; not what was inside, beyond where the relay was
  asked to connect. With reports on (§8.5), also how the server's ways did
  for each user, from which country and on which mobile network; not the
  address.
- Resolvers are reached by IP address only; the system resolver is never asked
  (§6.2). Encrypted resolvers must present a certificate that verifies.
- What a resolver sees is the tunnel zone and opaque names under it. The
  payload is encrypted end to end between client and server whatever the
  transport to the resolver.

---

## 19. Roadmap

| Milestone | Scope                                                                                   | Status |
|-----------|-----------------------------------------------------------------------------------------|--------|
| **M0**    | Repository skeleton, core interfaces, state machine, config schema, CI.                  | done   |
| **M1**    | DNS wire (`native`, `compat`) with fuzzing; DNS carrier over UDP with round-robin resolvers; `noise-kcp` session; `relay` and `socks5` exits; chain builder; `novra connect` (SOCKS5) and `novra-server` (`relay`, `pipe`); end-to-end tests over a lossy network; interop with stock dnstt. | done |
| **M2a**   | Resolver pool with health scoring, setting aside, probing and fan-out; resolver scanner and `novra scan`; release workflow. | done |
| **M2b**   | Resolvers over TCP, DoT and DoH; pool exploration; server on TCP/53, with truncation so that requesters with small UDP sizes come back over TCP. | done |
| **M2c**   | Browser TLS handshake towards TLS and HTTPS resolvers (uTLS); stealth query names; cover traffic; per-resolver rate limit. | done |
| **M2d**   | Answers in AAAA records; UDP over the tunnel (relay command, datagram capability, SOCKS5 `UDP ASSOCIATE`); SOCKS5 username and password for LAN sharing. | done |
| **M3a**   | `direct` carrier; `warp-wg` exit (WireGuard in user space, also through the relay over a DNS tunnel); exits on exits (`via`); WARP registration and `novra warp register`. | done |
| **M3b**   | WARP endpoint scanner (`novra warp scan`): a WireGuard handshake probe, paced, over the documented ranges and ports. | done |
| **M3c**   | `warp-masque` exit over HTTP/3 (QUIC, with the HTTP/3 it needs written out; pinned endpoint key; reopening; a check that the tunnel carries data); MASQUE key enrolment and `novra warp register -masque`. | done |
| **M3d**   | One device for every WARP exit: one registration, one link with a chain for each, and exits that move the device between its two keys through the API. MASQUE over HTTP/2 (`warp-masque-h2`). A scan for MASQUE endpoints, and `novra warp prefer`. The HTTP/2 exit and the move between keys are tested against stand-ins, not yet against Cloudflare. | done |
| **M4a**   | The engine as an actor (connecting, validating, watching, reconnecting); memory of which chain connects on which network; profile and settings store; control API over a Unix socket; `novrad`; `novra profile`, `up`, `down`, `status`, `log`, `settings`; `novra connect` on the same engine. | done |
| **M4b**   | Router: rules by name, address, list, port and network, with actions `tunnel`, `direct` and `block`; the lists `iran` (domestic bypass; a list for every country since M8) and `private`, and lists of the user's own; `novra route`; the name in a TLS ClientHello or an HTTP request, for the TUN ingress to come. | done |
| **M4c**   | TUN ingress with netstack; DNS inside the tunnel, split by the routing rules; the device and the routing into it on Linux, with the engine's own sockets marked. Tested on a real kernel with the real programs, in networks of their own. Devices on Android, Windows and macOS come with their milestones. | done |
| **M5**    | Android: Kotlin shim (VPN service, quick-settings tile, always-on), gomobile binding, Flutter UI in Persian and English, right to left: connect, the way taken drawn stage by stage, profiles from a link or made with WARP, the domestic bypass, the log. Built and released as APKs by CI, and run on an emulator against a real server there. | done |
| **M6**    | Connection ladder; desktop UI; OpenWrt packaging; installer script. Done so far: the chains of a profile are raced (§9.3); the server's installer is in NovraServer; the relay carries the end of sending (§8.1); OpenWrt: `install-openwrt.sh` and `novra service` under procd (§14); the engine as Linux's system service, driven by its users (§11, `packaging/linux`), for the desktop app, whose Linux packages are in the app's repository. Resolvers found where a chain's own do not reach its server, from lists that come with the program, and remembered per network; `scan.start` (§9.1). A trial of WARP endpoints through a real tunnel before they go into a link (§9.2). The status names the chains being tried, and a chain lost soon after connecting goes last for a while (§9.3). The `quic` session was measured and set aside (§8.2). Since 2026-12-10, by the owner's choice, only the Android app is built, tested and released: the core's checks (Go tests and the Android binding) run on every change and its releases are the module versions the app is built on, with no programs; the builds and the router and Linux service tests are run by hand, and so are the server's. v0.23.0 is the last release of the core with programs (every kind of machine, Android's included) and the router installer. | in progress |
| **M7**    | Novra's own protocol (§8.5): users with keys of their own in the handshake, their traffic counted and held to a quota and an end date; one session over many ways; the server's configuration file and management API. Phase 1 done (core v0.29.0, NovraServer on it, Novra v0.27.0): users, the file, the API, the `tls` way with its decoy, links with every way, the account and refusals in the status and the app, ways turned off, dnstt compatibility removed, the installer. Tested end to end with the real programs and the installer on real machines in CI; not yet on a VPS with a real domain, nor from Iran; Let's Encrypt never run. Phase 2 done (core v0.31.0): `reality`, `cdn`, `quic` with port hopping and scrambling; no steady rate. Phase 3 done (core v0.32.0): a session outlives its way, taken up again over the same way or another, open connections going on. Phase 4 (core v0.33.0): several ways at once, in standby (one more way kept up, taking over at once) or split; the panel in NovraPanel. Phase 5 (core v0.34.0): free ports, XHTTP and SSH ways, three TLS forms, the server's routing, Let's Encrypt. Phase 6 (core v0.35.0): the DNS tunnel — A records, each resolver in the roomiest record type it lets through, learned and remembered per network; each resolver's rate found; cut-short answers asked again over TCP; KCP's window by packet size; the user's resolvers (added or in place of a link's) and resolvers left out, in the settings, taken at once while connected; more resolvers looked for while connected when few answer; `engine.resolvers`. Forward error correction measured and not built (§8.1). | phases 1 to 6 done |
| **M8**    | For every censored country, not one: Novra is used in China, Russia, Iran and elsewhere (decided 2026-12-10). Step 1: Xray's routing (§5.3) — names and addresses as Xray writes them, geosite and geoip from Xray's files, built in and downloaded, a list for every country, protocols sniffed, the domain strategy with lookups through the tunnel, rules that name another profile's chain, and Xray routing imported (`routing.import`, `routing.check`, `geo.info`, `geo.update`; `novra route import`, `novra geo`). Step 2: the engine builds the chains of the profiles rules name, when first needed, and watches them (`others` in the status). Step 3: the app in Chinese, Russian, Turkish and Arabic as well, English where the phone's language is none of its own, a country chosen for the domestic bypass, Xray routing imported. Then phase 2 of M7. | in progress |
| Later     | Nested exits, Tor as an isolated module, peer-to-peer sharing.                          |        |

---

## 20. Open decisions

- Distribution channels (GitHub releases, Telegram, F-Droid, direct APK sharing).
- Settled: the relay carries "the application has finished sending" to
  the destination (command 3, §8.1); old servers keep working.
