# Novra Core

**English** · [فارسی](README.fa.md)

Novra gets you onto the open internet from heavily censored networks — in
China, Russia, Iran, Turkmenistan or wherever the internet is filtered — even
during shutdowns when the only thing still leaving the country is DNS through
domestic resolvers.

It is one engine that stacks a few well-defined layers in whatever order the
network allows, finds a working path on its own, and pairs with a single
static server binary.

This repository is the core: the engine, both ends of every protocol, and
the engine's command line. Novra is three repositories:

| Repository | What it is |
|------------|------------|
| **NovraCore** (this one) | the engine, the command line client `novra` and its service `novrad` |
| [NovraServer](https://github.com/iprodev/NovraServer) | `novra-server`, the program a server's operator runs |
| [Novra](https://github.com/iprodev/Novra) | the Android app |

```
your apps
  └─ Novra engine
       └─ exit      WARP (MASQUE / WireGuard), own relay, or direct
          └─ session   Noise + KCP
             └─ wire      DNS queries and answers
                └─ carrier   many resolvers at once, UDP / TCP / DoT / DoH
```

## Status

**Milestones M1 and M2 — DNS tunnel, resolver pool, scanner, encrypted
resolvers, harder-to-spot traffic, UDP.** A client and server tunnel TCP through DNS queries sent
via ordinary recursive resolvers, encrypted with Noise and made reliable with
KCP. Resolvers are reached over UDP, TCP, DNS over TLS or DNS over HTTPS, the
last two with the TLS handshake of a browser.
Queries are spread over a pool of resolvers that are scored by speed and loss,
and dead ones are set aside on their own; `novra scan` finds resolvers that
work. The client offers a SOCKS5 proxy for TCP and UDP, which can be shared
with other devices, behind a password or, where that is said, without one.

**Milestone M7, phase 1 — Novra's own protocol.** A Novra server has users,
each with a key of their own in the handshake, a quota and an end date, and
counts what each moves; it is reached over TLS on port 443, where it answers
whoever has no key like a web site, and over DNS, with one link per user
that holds both ways. It is set up from one configuration file and run
through a local management API. Novra speaks to Novra servers alone: dnstt
compatibility was removed. **Phase 2** adds three more ways in: **reality**,
whose handshake is a browser's for a real site's name, the server handing
whoever is not a client to that site; **cdn**, a WebSocket through
Cloudflare or another CDN, the server behind it; and **quic**, over UDP,
moving between many of the server's ports, its packets scrambled if asked.
One link holds every way the server has, and the engine finds the one that
works. **Phase 3** lets a session outlive its way: when the way under it is
cut, the session is taken up again over the same way or another, and what
was open on it — a download, a call, an SSH login — goes on. **Phase 4**
carries a session over several ways at once: in standby (the default) one
more of the server's ways is kept up and takes over within a second or two
when the first stops; split, the session's bytes go over several
connections together, which helps where each connection is slowed. A way
that falls silent is given up within seconds, and what is opened while the
next is being made waits for it instead of failing; one that is only slow, an
upload filling the line, is kept, and leaves room for what else is asked. Once
connected, the
client tells its server how the server's ways did — which it tried, which
connected and how soon, the mobile network it is on — so that whoever runs
the server sees which ways work where; never the device's address, and it
can be turned off (`no_report` in the settings). What all those reports
say comes back to each client: a phone on a network it has not been on
tries first the server's ways that worked there for others. Logs never hold addresses
or names: each is replaced by a tag, the same within one run.

**Milestone M3 — exiting through Cloudflare WARP.** `novra warp register`
creates a Cloudflare WARP device and gives a link that exits through WARP,
directly or on top of a DNS tunnel, so the address the world sees is
Cloudflare's and the tunnel server sees only an encrypted tunnel. One link
and one device reach WARP three ways, tried in turn: over WireGuard, over
MASQUE (HTTP/3 on UDP 443), the protocol of WARP's newer clients, and over
MASQUE on HTTP/2 (TCP 443), which is slow and gets through where UDP does
not. No way to WARP is taken for answering: one after another is tried until
one carries, and where they are looked for, and what a connection shows
meanwhile, are lists you can change. All are tested against stand-ins built
from what is known of WARP, and each has connected to Cloudflare itself. See
[what is known about WARP](docs/protocols/warp.md) for what has been run
where.

**Milestone M4 — the engine as a service.** `novrad` keeps
profiles, connects one and keeps it connected: it checks that the tunnel
carries traffic, notices when it stops, and connects again. It remembers
which way of a profile connected on which network and tries that first;
when that one has not connected within three seconds, the next is started
beside it, and the first to connect is kept. `novra` tells it what to do. Routing rules say what goes through the tunnel,
written as Xray writes them and imported from an Xray configuration:
destinations inside one's own country can be reached directly, so that banks
and public services there keep working, and others refused. On Linux, as root, a tunnel
device takes the whole system's traffic, DNS included. `novra speed`
measures the connection through the tunnel, and for WARP over MASQUE,
`novra faster` looks for a faster way to the endpoint and moves to it.

**Milestone M5 — the Android app.** The same engine with a screen, built on
package `mobile` of this repository. It lives in [Novra](https://github.com/iprodev/Novra).

**Milestone M6, under way — routers.** On OpenWrt one command installs the
client as a service for the router and every device behind it (see below).
See the [roadmap](docs/ARCHITECTURE.md#19-roadmap).

## Download

For now only the Android app is built, tested and released, so that it
moves faster; the core's releases are the versions the app is built on and
carry no programs. Static binaries of `novra` and `novrad` for Android,
Linux (including MIPS routers), Windows and macOS, with SHA-256 checksums
in `sha256sums.txt`, and the router installer, are in
[v0.23.0](https://github.com/iprodev/NovraCore/releases/tag/v0.23.0). On a
phone, the Android binary runs in [Termux](https://termux.dev):

```sh
curl -LO https://github.com/iprodev/NovraCore/releases/download/v0.23.0/novra-android-arm64
chmod +x novra-android-arm64
./novra-android-arm64 connect 'novra://…'
```

The app is in [Novra](https://github.com/iprodev/Novra/releases/latest), and `novra-server` in
[NovraServer](https://github.com/iprodev/NovraServer/releases/latest).

## Quick start

**A server, and a link.** The other end of a tunnel is `novra-server`, on a
machine outside the censored network: [NovraServer](https://github.com/iprodev/NovraServer) says how to
run one and how to make the `novra://` link its clients need. A link for
Cloudflare WARP needs no server of your own; see below.

**Client.** Connect with the link and point applications at the SOCKS5 proxy
on `127.0.0.1:1080`:

```sh
novra connect 'novra://…'
```

To share the tunnel with other devices on your network, for example a laptop
on a phone's hotspot, listen on a network address and set a password:

```sh
novra connect -listen 0.0.0.0:1080 -auth USER:PASSWORD 'novra://…'
```

**Exiting through Cloudflare WARP.** Register a device once and keep the link
it prints; it holds the device's keys, so it is yours alone:

```sh
novra warp register                      # WARP straight from this network
novra warp register -masque              # the same, trying MASQUE before WireGuard
novra warp register -over 'novra://…'    # WARP on top of a DNS tunnel
novra connect 'novra://…the new link…'
```

The link reaches WARP with one device over WireGuard, over MASQUE, and over
MASQUE on HTTP/2, and `novra connect` tries them in that order, one at a
time, until one connects. They look different on the wire — WireGuard on its
own UDP ports, MASQUE as QUIC on UDP 443, MASQUE on HTTP/2 as TLS on TCP 443 —
so where one is blocked another may pass. Cloudflare knows a device by one key at a time,
its WireGuard key or its MASQUE key; going from one to the other is a
request to WARP's API, which Novra makes when it is needed. If a link does
not connect, `novra connect -v` says what the endpoint did.

On a network where the tunnel a link tries first never connects, every start
waits for it to fail. Put the one that works in front:

```sh
novra warp prefer masque 'novra://…your WARP link…'      # or wireguard, or masque-h2
```

Where the endpoint in a link is blocked, `novra warp scan` finds ones that
answer, and with `-set` prints the link again with the fastest through
which a real tunnel carried a question and its answer: a censor may let a
handshake through and stop what follows. `-check` tries a tunnel through
every endpoint that answered and says which carried data. It looks for
the tunnel the link tries first; `-wireguard` or `-masque` names the other:

```sh
novra warp scan -set 'novra://…your WARP link…'
```

Over WireGuard and HTTP/3 the flow begins as a call does, and over HTTP/2 the
connection shows a name that is let by in place of WARP's own: a censor that
judges a flow by its first packets sees nothing else. When the endpoint does
not answer from where you are, or carries nothing after its first packets, the
engine goes on to other names and other WARP endpoints, and keeps what carried
for that network. The names, addresses and ports it goes through are lists of the
settings (`warp`), each of which you can put your own in the place of.

**Finding resolvers that work.** Put candidate resolvers in a file, one or
more per line (any of the forms below, or CIDR ranges such as `192.0.2.0/24`
and `tcp://192.0.2.0/24`), and let `novra scan` test them against your server. With `-top`, it prints your link again with the fastest
ones:

```sh
novra scan -link 'novra://…' -top 10 resolvers.txt
```

Without a file of your own, `-lists` takes the resolvers that come with
Novra: `system` (this network's own), `iran` (public resolvers in Iran) and
`global` (those of the large operators, also over TLS and HTTPS):

```sh
novra scan -link 'novra://…' -lists system,iran,global -top 5
```

The engine does the same on its own: when none of a chain's resolvers
reaches its server from where you are, it searches those lists, connects
over what it finds, and remembers it for that network
(`novra settings set discovery.enabled false` turns that off).

A resolver can be reached in four ways:

| Resolver                                  | Reached over                  |
|-------------------------------------------|-------------------------------|
| `192.0.2.1`                               | UDP                           |
| `tcp://192.0.2.1`                         | TCP                           |
| `tls://192.0.2.1`                         | DNS over TLS                  |
| `tls://dns.example#192.0.2.1`             | DNS over TLS, by name         |
| `https://192.0.2.1/dns-query`             | DNS over HTTPS                |
| `https://dns.example/dns-query#192.0.2.1` | DNS over HTTPS, by name       |


A resolver given by name needs its IP address after `#`: Novra never looks
names up through the system, where the answer may be forged.

**Tuning a profile.** A link holds a profile, which can be read and changed
(`novra link decode`, edit, `novra link encode`): which browser's TLS
handshake TLS and HTTPS resolvers see (`fingerprint`, Chrome by default), a
limit on queries per second to each resolver (`rate_limit`), and ordinary
lookups mixed in at random intervals (`cover`). See
[the architecture](docs/ARCHITECTURE.md#62-dns).

**Keeping profiles, and running as a service.** A link can be kept under a
name and connected by it:

```sh
novra profile add 'novra://…'       # prints the name it got, e.g. warp
novra connect warp                  # in this terminal, until stopped
```

Or let `novrad` hold the connection, and tell it what to do from anywhere:

```sh
novrad &                            # the engine; it stays when the terminal goes
novra up warp                       # connect, and wait until it is connected
novra status
novra log                           # follow what it does
novra down
novra settings set connect_on_start warp   # connect when novrad starts
```

Either way the connection is watched: when the tunnel stops carrying
traffic it is made again, and the way that connected is tried first next
time on that network. `novra settings` shows what can be set.

**What goes through the tunnel.** Everything, unless the routing rules say
otherwise. To reach destinations inside your country directly (banks and
public services refuse visitors from abroad) and the local network too, name
the country by its code — `cn`, `ru`, `ir`, `tr`, any other:

```sh
novra settings set routing.direct cn,private
novra route baidu.com example.com 192.168.1.1   # what the rules make of them
```

A country's list holds the addresses registered there, the names under its
top-level domains, and for China, Iran and Russia the names of their sites
under other domains, from v2fly's lists; `private` holds this device and the
local network. Rules are written as Xray writes them — `geosite:cn`,
`geoip:ru`, `domain:example.com`, `keyword:`, `regexp:`, `ext:file.dat:tag`
— and can also choose by port, by protocol (`bittorrent`, `quic`, `tls`,
`http`) and send what they fit through another profile; see
[the router](docs/ARCHITECTURE.md#53-router). An Xray configuration you
already have brings its routing with it:

```sh
novra route import config.json            # what Novra makes of it, and what it cannot
novra route import -apply -outbound proxy=warp config.json
novra geo update                          # newer geosite and geoip lists, through the tunnel
```

The geosite and geoip lists come with the program; `novra geo update`
downloads newer ones (v2fly's, or those `routing.geo` names). The rules take
effect with the next connection. An application that hands the proxy names
(`socks5h://`, or "proxy DNS" in a browser) is routed by name, one that hands
it addresses by address: Novra looks nothing up to decide, unless
`routing.domain_strategy` asks, and then through the tunnel.

**The whole system, not one application** (Linux, as root). With a tunnel
device every application's traffic goes through the tunnel without being
told about a proxy, and so does every DNS query:

```sh
novra settings set tun.enabled true
sudo novra connect warp             # or: sudo novrad
```

The local network stays reachable, the routing rules apply as with the
proxy, and stopping puts the system's routing back. Names are looked up
through the tunnel (`tun.dns`), except those the rules send directly. On
Android this needs [the app](https://github.com/iprodev/Novra): a program started from Termux may not open
a device.

**The system's service** (Linux, systemd). `novrad` can run as the
system's service while its users drive it from their own programs: with
`-socket-group novra` it answers root and the members of that group, whom
it asks the system about, and `novra` turns to it when its user has no
engine of their own. [packaging/linux](packaging/linux/README.md) has the
unit and the group; [the app's packages for Linux](https://github.com/iprodev/Novra/blob/main/docs/linux.md)
install them with the app.

**A router** (OpenWrt 23.05 or later). One command on the router, as root,
puts the router and every device behind it through the tunnel; the devices
need nothing installed and nothing set:

```sh
wget -O- https://github.com/iprodev/NovraCore/releases/download/v0.23.0/install-openwrt.sh | sh -s -- 'novra://…'
```

(Routers are on v0.23.0 for now: later releases carry the Android programs
alone until the router packages are taken up again.)

It fetches the program for the router's processor and checks it, adds the
TUN driver (`kmod-tun`) from OpenWrt's packages if the firmware lacks it,
and installs a service that starts with the router, with a firewall zone for
the tunnel that the LAN forwards to. Profiles and settings are kept in
`/etc/novra`, which a firmware upgrade keeps. Settings can be given at once,
`-set routing.direct=iran` to reach Iran directly for example (v0.23.0 has that list alone); `novra status`
and `logread -e novra` tell how it is going. Run again with another link, it
changes the profile; `-uninstall` takes it all away (`-purge` the profiles
too).

Where the router cannot reach GitHub, copy over the installer and the
program for its processor (`novra-linux-arm64`, `-arm`, `-mipsle`, `-mips` or
`-amd64`) and, if needed, the `kmod-tun` package of its exact firmware, and
run `sh install-openwrt.sh -binary FILE -kmod FILE 'novra://…'`. The program
takes about 17 MB of flash; where there is less, it is kept compressed
(about 6 MB) and unpacked into memory at each start, where it takes 16 MB
more. Running, it uses about 16 MB of memory. ARMv5 and ARMv6 routers are not supported. Connections
from the internet to the router or the LAN (port forwards, a VPN server on
the router) do not work while connected: their replies go into the tunnel.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — how Novra is built and why.
- [The control API](docs/control-api.md) — how a program drives `novrad`.
- [What is known about WARP](docs/protocols/warp.md).
- [Novra for Android](https://github.com/iprodev/Novra/blob/main/docs/android.md) — the app, in its own repository.

## Building

Requires Go (version in [`go.mod`](go.mod)). No C toolchain is needed.

```sh
make            # checks, tests, and a build into ./bin
make race       # tests with the race detector
make fuzz       # fuzz the link, DNS and resolver-address parsers
make cross      # static binaries for every release target into ./dist
make test-root  # as root: the tunnel device on a real kernel
```

Other programs are built on this one as a Go module,
`github.com/iprodev/novracore`. They can import three of its packages:
`server` (the server side of a tunnel, which `novra-server` puts a command
line on), `cli`, and `mobile` (the engine as an app has it, bound for
Android by gomobile; `make bind` binds it here, which needs the Android
NDK). Everything else is internal;
[the architecture](docs/ARCHITECTURE.md#15-repositories-and-layout) says more.

## Platforms

Android, Windows, macOS, Linux and OpenWrt (including MIPS routers). The
engine and server are Go; the app UI is Flutter; Android adds a thin Kotlin
`VpnService` shell.

## Licence

Copyright © 2026 The Novra Authors.

Novra is free software under the [GNU Affero General Public License v3.0 or
later](LICENSE). You may use, study, change and share it. If you distribute it,
or run a modified version that others use over a network (for example a
modified `novra-server`), you must offer them the source code of your version
under the same licence.
