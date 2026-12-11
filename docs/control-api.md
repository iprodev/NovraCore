# The control API

How anything outside the engine's process drives the engine: the `novra`
command line today, a user interface later. The engine itself is described
in [ARCHITECTURE.md](ARCHITECTURE.md), sections 10 and 11.

## Transport

JSON-RPC 2.0 over a Unix socket: `novrad.sock` in the engine's directory
(`novra` in the user's configuration directory, unless `novrad -dir` names
another). One JSON object to a line, in both directions; a line is at most
1 MiB. Batches are not supported.

The socket is readable by its owner alone, and so is the directory it is
in. There is no listener on the network and no other authentication.

An engine that is the system's service (`novrad -socket-group GROUP`,
[packaging/linux](../packaging/linux/README.md)) has its socket open to
everyone to knock on, and asks the system who is at the other end of each
connection: root and the engine's own user may do everything; the members
of `GROUP`, by the groups of their program or by the user database, may do
everything but change `routing.lists` (the engine reads those files with
its own rights); anyone else has the first thing they ask answered with
code 6 and the command that would let them in, and the connection closed.
On Linux the command line turns to that engine, at `/run/novra/novrad.sock`,
when its user has none of their own.

A request without an `id` is a notification and gets no answer. Parameters
are an object; a field the method does not have is an error.

```
→ {"jsonrpc":"2.0","id":1,"method":"engine.status"}
← {"jsonrpc":"2.0","id":1,"result":{"state":"idle","since":"…","version":"novrad v0.11.0 …", …}}
```

The same handler can be called in-process (`control.Server.Call`), without
an engine for the methods that only need the store.

## Methods

| Method | Parameters | Result |
|---|---|---|
| `engine.status` | none | the status, below, and `version` |
| `engine.connect` | `profile` (ID), `keep_trying` (optional) | `{}` once the request is taken; how it went is told by the status and to subscribers |
| `engine.disconnect` | none | `{}` when the engine is idle; no error if it was idle already |
| `engine.check` | none | `{}`; the connection is looked at now instead of when it is next due, for when something says the network changed |
| `events.subscribe` | none | the status at that moment; from then on the connection also receives notifications |
| `profiles.list` | none | an array of `{id, name, chains, off, subscription}`; `chains` are the stage names of each chain, top down, with no options and so no keys; `off`, left out when there are none, lists the chains turned off by their place in `chains`; `subscription`, for a profile that came from a page, is `{url, fetched, up, down, total, expires}`: where it is fetched from, when it last was, and what the page said of the account (bytes up and down, the quota, 0 for none, and the end) |
| `profiles.get` | `id` | the profile, keys and all |
| `profiles.put` | `profile`, `replace` (optional) | `{id, name}`; a profile that replaces one with the same chains in another order also forgets which of them connected, anywhere and on every network, so that they are tried in the new order. A chain with `"off": true` is kept and not tried; turning a chain off or on is not a change of order, and a profile with every chain off is refused (code 4) |
| `profiles.delete` | `id` | `{}`; what is connected stays connected |
| `profiles.import` | `link` or `url`, `id` (optional), `replace` (optional) | `{id, name}`: the ID it was stored under, which is the next free one (`warp-2`) if the ID is taken and `replace` is not set. `url` is a subscription: a page (HTTPS, or HTTP) that answers `Accept: text/plain` with the link, as a panel's customer page does, fetched through the tunnel while connected and directly otherwise. A fragment `#pin=HEX` trusts the one certificate whose SHA-256 that is, for a page with a certificate of its own; without one, the certificate is checked as browsers do. The page's `Subscription-Userinfo` (`upload`, `download`, `total`, `expire`) and `Profile-Update-Interval` (hours; 6 when it says nothing, at least 1) are kept with it, and the engine fetches it again when that is due. A page imported again takes the place of the profile it gave before. Code 4 for a page that cannot be fetched or gives no link |
| `profiles.refresh` | `id` | `{id, name, changed}` once the profile's subscription has been fetched again: the link it gives takes the profile's place (`changed`), with the ways turned off still off; it is taken the next time the profile connects. Code 4 for a profile with no subscription, or a page that cannot be fetched |
| `profiles.link` | `id` | `{link}`: the profile as a `novra://` link, keys and all |
| `releases.latest` | `repo` (`owner/name` on GitHub) | `{tag, name, url, published, notes, assets: [{name, url, size}]}`: the repository's newest release, asked of GitHub through the tunnel while connected and directly otherwise, for an app to say whether there is a newer one. Code 4 when GitHub cannot be asked, code -32602 for a name that is not a repository's |
| `warp.register` | `masque_first` (optional), `name` (optional) | `{id, name}` of a new profile: a WARP device is registered with Cloudflare and the profile that reaches the internet through it is stored. Registering accepts Cloudflare's terms of service for WARP; whoever calls this has told the user so |
| `settings.get` | none | the settings |
| `settings.put` | `settings` | `{}`; they take effect with the next connection, but for `dns_tunnel.off` and `dns_tunnel.resolvers`, which the chains over DNS that are connected take at once: a resolver left out is no longer asked, and the user's own are asked too |
| `scan.start` | `profile`, `chain` (optional), `keep` (optional) | `{}` once the search has begun; how it goes is told to subscribers (`scan`, below). It looks for resolvers that carry the DNS tunnel of the profile's chain `chain`, or of its first chain over DNS: among the chain's own resolvers, then those of the lists `discovery.lists` names. What it finds is remembered for the network the device is on, so that the chain starts from it there; with `keep`, it is also written into the profile, before the chain's own, and at most 24 resolvers stay (more only if the profile came with more): those earlier searches put in go, the oldest first, and the profile's own stay; what was remembered of the chain goes over to it as it now is. Code 4 for a profile or chain with no DNS tunnel, code 3 while another search runs |
| `scan.cancel` | none | `{}`; the search under way, if there is one, ends as `cancelled` |
| `engine.speed` | `url` (optional) | `{url, colo, chain, network, latency_ms, jitter_ms, down_bps, up_bps, down_bytes, up_bytes, down_error, up_error}` once the connection has been measured, through the tunnel itself (not the routing rules), against Cloudflare's speed test or `url`, a server that answers `GET /__down?bytes=N` and `POST /__up` as it does. `latency_ms` is the median of five small requests on one connection, less what the server says it spent on each (`Server-Timing`), and `jitter_ms` how much one differed from the next; then a download for up to 8 s and an upload for up to 6 s, each over four connections at once, at most 60 MB down and 30 MB up, in bits a second from the first byte to the last (for the upload, to the last answer). `colo` is the data centre that answered, where the server names it; `down_error` or `up_error` is why one of the two moved nothing. About twenty seconds. Code 3 while not connected, while another speed test or a search for a faster way runs, or when the connection changed during the test; code -32602 for a `url` that is not an `http` or `https` address with no query |
| `engine.resolvers` | none | `{resolvers: [{chain, address, record, rtt_ms, loss, share, rate, alive, off, sent, answered}]}`: the resolvers of the chains over DNS that are connected, each chain's busiest first; empty when none is. `chain` is the chain's index in its profile; `record` the type of record the resolver is asked in (`txt`, `aaaa` or `a`; left out where the settings fix it); `rtt_ms` its round trip, smoothed (0 until it has answered); `loss` the share of queries it did not answer, smoothed; `share` its share of the chain's queries; `rate` the queries a second it was found to take; `alive` that it is asked (one that stops answering is set aside a while); `off` that the user left it out (`dns_tunnel.off`) |
| `engine.faster` | none | `{chain, way, way_ms, fastest, fastest_ms, tried, answered, moved, error}` once a faster way for the chain that is connected has been looked for. Only for WARP over MASQUE straight over the network: it measures how long the endpoint takes to present its key the way the chain reaches it (`way`, the best of three, `way_ms`; 0 for no answer), and the same for the ways a search tries (its endpoint in the other ways, and other endpoints in its way; `tried` and `answered` count them), the fastest few asked again (`fastest`, `fastest_ms`). One that takes at most four fifths of the time, and 20 ms less, is built; once it carries traffic it takes the place of the chain in use (`moved`), and it is remembered for the network. What was open through the tunnel is closed then. An endpoint keeps one session for a key, so the chain in use stops as the other is built: if that fails (`error`), the connection is looked at at once and made again if it carries nothing. Up to about half a minute. Code 4 for a chain of another kind, code 3 while not connected, while a speed test or another search runs, or when the connection changed meanwhile |
| `routing.import` | `xray` (an Xray configuration, whole or its routing section: JSON, or a string holding it), `outbounds` (optional: Xray outbound tags to profile IDs), `apply` (optional) | `{routing, warnings}`: the routing section Novra makes of it, and what it cannot do as Xray would (rules left out and why, balancers, names and addresses together). With `apply` it takes the place of the settings' routing, keeping `lists` and `geo`; it takes effect with the next connection. Code -32602 for what is not an Xray configuration, a profile in `outbounds` that is not there, or a `geosite:` or `geoip:` tag the lists do not have |
| `routing.check` | `destinations` (names or addresses, with or without a port; 443 then; at most 256), `udp`, `protocol` (`tls`, `http`, `quic`, `bittorrent`), `routing` (optional: a routing section to check instead of the settings') | `{decisions: [{destination, network, action, outbound, why}]}`: what the rules make of each, without connecting anything, with the lists the engine reads. `why` is `rule N`, `list CC` or `default`; `outbound` is the profile whose chain a rule names. Code -32602 for rules that cannot be used or what is no destination |
| `geo.info` | none | `{files: [{kind, origin, size, tags, modified}], countries, sources}`: the geosite and geoip files the rules read (`origin` is `built in`, or the path of a downloaded file), the codes of the countries there is a list for, and where the built-in lists were taken from |
| `geo.update` | `kind` (`geosite` or `geoip`; empty for both), `url` (optional, with `kind`) | `{updated: [{kind, url, size, tags, taken}]}` once downloaded: from `url`, or the settings' `routing.geo`, or v2fly's releases; through the tunnel while a chain is up, directly otherwise. A file is read whole before it takes the place of the one before; the rules read it from the next connection on. Up to five minutes; code -32602 for a kind or address that will not do |

## Status

```json
{
  "state": "connected",
  "since": "2026-12-07T10:15:02.11+01:00",
  "profile": "warp",
  "name": "WARP",
  "chain": "warp-wg > direct",
  "socks5": "127.0.0.1:1080",
  "network": "192.168.1.0/24",
  "streams_opened": 12,
  "streams_failed": 1,
  "bytes_sent": 48211,
  "bytes_received": 1930442,
  "direct": 3,
  "blocked": 0,
  "account": {
    "name": "hemn",
    "up": 120000000,
    "down": 3400000000,
    "quota": 50000000000,
    "expires": "2027-02-01T00:00:00Z",
    "checked": "2026-12-07T10:15:04.5+01:00"
  }
}
```

`state` is one of `idle`, `connecting`, `connected`, `reconnecting`,
`disconnecting`, `failed`. `error` says why the engine failed, or why it is
reconnecting. While it connects or reconnects, `trying` lists the chains
being tried, in the form of `chain` and the profile's order, for instance
`["warp-masque > direct"]` once WireGuard has failed: chains that do not
get in each other's way are tried side by side. Fields that have nothing to say are left out. The counters are
of what applications sent through the tunnel since the engine left `idle`;
`direct` and `blocked` count the destinations the routing rules had reached
directly, or refused. `tun` is the name of the tunnel device, when the
settings ask for one. `network` is the network the device is on, as the
engine names it to remember what worked there: by the device's address
(`192.168.1.0/24`), or on a phone, for a mobile network, by its operator
(`mobile 432-11`).

`extra` lists the other chains that carry the session beside `chain`, in
the form of `chain`: with a Novra server, the engine keeps more of its ways
up beside the one it chose (`settings.ways`), which take over at once in
standby, or share the session's bytes when split.

`others` lists the chains of the profiles the routing rules send
destinations through (`"outbound"`), other than the connected one:
`{profile, name, state, chain, error}`, where `state` is `idle` until
something is sent through it, then `connecting`, `connected` or `failed`
(with `error`). A chain that stops carrying traffic is `idle` again, and
built anew by the next connection through it. `engine.connect` refuses
(code 4) settings whose rules name a profile that is not stored.

`account` is what a Novra server that keeps accounts says of the user's:
what the user has sent (`up`) and received (`down`) through it, on every
device that has the link, since the count was last reset; how much the user
may move up and down together (`quota`, left out for no limit); when the
user's access ends (`expires`, left out for never); and when the server said
so (`checked`). The engine asks once connected and every minute after,
and leaves it out for servers without accounts, links without a user key,
and other kinds of chain. `refusal` is there when the engine failed because
the server turned the user away on every way: `expired`, `used_up` or
`disabled` (and `refused` for a reason this version does not know). The
engine does not try again by itself then, even with `keep_trying`.

## Settings

The settings are one object, read and written whole; its sections are
described in the [architecture](ARCHITECTURE.md#12-configuration), and
`routing` in [its own section](ARCHITECTURE.md#53-router). Settings that
cannot be used are refused with code 4 and say which setting it was; a
routing list whose file cannot be read is said by `engine.connect`.

`dns_tunnel` shapes every chain over DNS, whatever its profile, and is
left out of what `settings.get` answers while all of it is unset:
`resolvers` are the user's own (as in a link: `8.8.8.8`, `tcp://8.8.8.8`,
`tls://1.1.1.1`, `https://dns.google/dns-query`; at most 64); `mode` is
`add` (the default: they are asked beside a chain's own, and go before
them) or `replace` (they alone are, with what searches find); `record` is
the type of record the tunnel's answers come in: `auto` (the default: each
resolver is asked in the roomiest of TXT, AAAA and A that it lets through,
learned as the chain runs and remembered for the network), or `txt`,
`aaaa` or `a` for every resolver; `off` are resolvers left out, whichever
list they come from (at most 256). A resolver in A records carries a
fifth of what one in TXT does; a server older than this version answers
no A queries.

`experimental` holds what is being tried out, each off unless set, and is
left out of what `settings.get` answers while all of it is:
`masque_connections` (0 to 8) is how many TCP connections WARP over MASQUE
over HTTP/2 spreads its packets over, the packets of a flow all in one. It
is given to the chains of that kind that do not say for themselves (the
exit's `connections` option, [protocols/warp.md](protocols/warp.md)).

## Notifications

After `events.subscribe` the connection receives, in order:

```
← {"jsonrpc":"2.0","method":"event","params":{"status":{ …a status… }}}
← {"jsonrpc":"2.0","method":"event","params":{"log":{"time":"…","level":"WARN","msg":"chain failed","chain":0,"err":"…"}}}
← {"jsonrpc":"2.0","method":"event","params":{"scan":{"profile":"home","chain":0,"state":"searching","done":40,"total":96,"found":[{"resolver":"tls://9.9.9.9:853","rtt_ms":84}]}}}
```

`status` for every change of state, and while the engine connects for
every change of the chains being tried; `log` for every log record of level
INFO and above, of the engine and of the stages it builds; `scan` for how a
search asked for with `scan.start` goes: `searching` when it begins and at
most every 300 ms after, then once `done`, `cancelled` or `failed` (with
`error`). `done` of `total` candidates have been tried; `found` are the
resolvers found so far, fastest first at the end, as a chain writes them,
with the round trip of the first probe. A subscriber that reads slowly
loses log records before it loses anything else. The subscription ends
with the connection.

## Errors

| Code | Meaning |
|---|---|
| -32700, -32600, -32601, -32602, -32603 | as in JSON-RPC 2.0: not JSON, not a request, no such method, bad parameters, internal error |
| 1 | no such profile |
| 2 | a profile with this ID is there already |
| 3 | the engine is in no state for this (connecting what is connected) |
| 4 | not a valid profile, link or settings |
| 5 | the engine is stopping, or there is none |
| 6 | not allowed: the peer may not use this engine, or may not do this |

The `message` says what happened in words.
