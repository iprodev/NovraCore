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
| `engine.status` | none | the status, below, and `version`; and, on Linux and Android, `kernel`, the system's (`Linux 4.14.190`; since core v0.108.0) |
| `engine.connect` | `profile` (ID), `keep_trying` (optional), `way` (optional: the index of the profile's way tried first, alone for a while, in the place of the one remembered; code -32602 for none that is on) | `{}` once the request is taken; how it went is told by the status and to subscribers. Asked while connected, connecting or reconnecting, it is a switch (`switch` in the table of states): the session up gives way, and the engine connects the profile asked for. The tunnel device stays, so that nothing goes around the tunnel meanwhile, unless `tun.close_on_switch` is set or the device asked for is another (name, MTU); the proxies listen anew |
| `engine.disconnect` | `by` (optional: who asked an app for it, for the log to say: `app`, its button; `notification`; `tile`, the quick settings'; or `phone`, which took the VPN away; code -32602 for anything else) | `{}` when the engine is idle; no error if it was idle already |
| `engine.check` | none | `{}`; the connection is looked at now instead of when it is next due, for when something says the network changed |
| `events.subscribe` | none | the status at that moment; from then on the connection also receives notifications |
| `profiles.list` | none | an array of `{id, name, chains, off, unwritten, subscription, servers}`; `chains` are the stage names of each chain, top down, with no options and so no keys; `off`, left out when there are none, lists the chains turned off by their place in `chains`; `unwritten`, likewise, those that begin with packets written for the network (`quic:own`, `xhttp:h3-own`), where none are for the one the device is on: they are not tried there, and not to be shown (since core v0.98.0); `subscription`, for a profile that came from a page, is `{url, fetched, up, down, total, expires, title, name, customer, hours, every_h}`: where it is fetched from, when it last was, what the page said of the account (bytes up and down, the quota, 0 for none, and the end), the name the page gives its profiles (`Profile-Title`) and the user's for them (`name`, to show in its place), whose account it is (`Novra-Customer`, plain or `base64:`), where its users are helped (`support`, the page's `Support-Url`: an https, http or tg address, or a mailto) and what the page has to tell them (`announce`, its `Announce`, plain or `base64:`, lines kept, at most 500 letters), how often the user asked it to be fetched again (`hours`: left out for as the page asks, -1 for never by itself), how often the page asks (`every_h`) and the page's picture by its name (`icon`, for `subscriptions.icon`; left out where the page has none, and until it was fetched: an event names the profiles once it was; since core v0.105.0); `servers`, the servers its ways reach (hosts without ports, a CDN's name, the zone of a way over DNS), each once, in order, left out for none (WARP) |
| `profiles.get` | `id` | the profile, keys and all |
| `profiles.put` | `profile`, `replace` (optional) | `{id, name}`; a profile that replaces one with the same chains in another order also forgets which of them connected, anywhere and on every network, so that they are tried in the new order. A chain with `"off": true` is kept and not tried; turning a chain off or on is not a change of order, and a profile with every chain off is refused (code 4) |
| `profiles.delete` | `id` | `{}`; what is connected stays connected |
| `profiles.import` | `link` or `url`, `id` (optional), `replace` (optional) | `{id, name}`: the ID it was stored under, which is the next free one (`warp-2`) if the ID is taken and `replace` is not set. A `link` that says which page it is from (`novra://…?sub=ADDRESS`) gives its profiles at once and is then as if `url` had been imported: the page is fetched as soon as it can be, and `fetched` is left out until it was. `url` is a subscription: a page (HTTPS, or HTTP) that answers `Accept: text/plain` with the link, as a panel's customer page does, fetched through the tunnel while connected and directly otherwise. A fragment `#pin=HEX` trusts the one certificate whose SHA-256 that is, for a page with a certificate of its own; without one, the certificate is checked as browsers do. The page's `Subscription-Userinfo` (`upload`, `download`, `total`, `expire`) and `Profile-Update-Interval` (hours; 6 when it says nothing, at least 1) are kept with it, and the engine fetches it again when that is due. A page may give several links, one a line (a panel: the one with all of a customer's servers, then one for each): each is a profile, and `ids` lists them, `id` the first's. `Profile-Title` (plain, or `base64:` and its base64) names them together. A page imported or fetched again takes the places of the profiles it gave before, known by the IDs it gives them: one it gives again keeps its place, its ways turned off and the order the user put them in, one it no longer gives is taken away; one added by hand that reaches the same servers as the same user becomes the page's. Ways it no longer gives stay, last, until one it gives now has connected. Code 4 for a page that cannot be fetched or gives no link |
| `profiles.refresh` | `id` | `{id, name, changed}` once the page the profile came from has been fetched again: what it gives takes the places of what it gave (`changed` if any profile is not what it was), with the ways turned off still off; a profile is taken the next time it connects. `id` is the profile's, or the page's first's if the page no longer gives it. Code 4 for a profile with no subscription, or a page that cannot be fetched |
| `subscriptions.set` | `url`, and any of `hours`, `name`, `new_url` | what the user asks of the page at `url`, kept for every profile it gave: `hours` how often it is fetched again (0 as the page asks, `Profile-Update-Interval`, 6 when it says nothing; -1 never by itself; 1 to 168 every so many hours); `name` the user's name for its profiles (at most 64 letters on one line; "" takes it away); `new_url` another address for it, fetched at once: only if it gives profiles do they take the places of those the old address gave, and the result is then that of `profiles.import`, else null. What is left out stays as it is. Code 1 when no profile came from that page, 2 when profiles from `new_url` are kept already, 4 for other hours or names, or a new page that cannot be fetched or gives no link |
| `subscriptions.icon` | `icon` | `{png}`, in base64: the picture of a subscription's page, by the name `profiles.list` has it under; a name is of one picture for good. A page names its picture in `Novra-Icon`, the first 32 digits of its SHA-256, and gives it at its own address with `/icon` at the end (before `#pin`): a PNG of at most 100 KB and 512 pixels a side. It is fetched once the page was, as the page is, and only where it is another; what does not come, or is not that, is left out. Code 1 when there is none of that name (since core v0.105.0) |
| `subscriptions.delete` | `url` | null once every profile the page at `url` gave is taken away; what is connected stays connected. Code 1 when none came from it |
| `profiles.ping` | `ids` (optional; none for every profile), `url` (optional), `timeout_ms` (optional, 5000; at most 30000), `parallel` (optional, 4; at most 16), `ways` (optional), `forms` (optional, with `ways`: every form of each kind of way timed too), `only` (optional, with `ways` and one id: the ways to time by index, on or off, as a screen has them before saving) | `[{id, ms, reason, health, error, way, ways}]`; with `ways`, every way that is on (or each in `only`) of each profile is timed on its own (the way in use through the tunnel, a way holding what it holds `in_use`), but of each kind of way at each address only its best form unless `forms` (the way in use, else as the ways did lately; each way timed is a new connection to the server), the others `same_kind` with `as` the index of the way timed in their place; `ways` says how each did (`[{way, ms, reason, health, as}]`, by the way's index) and `way` is the index of the soonest, one whose `health` is `unknown` only when none other answered, and one over DNS only when no other did, which `ms` is of and `engine.connect` can be asked to try first. Without it, in the order asked, once each profile has been tried: how long a `GET` of `url` (by default `http://connectivitycheck.gstatic.com/generate_204`) took through it, from the start of the connection to the answer's head. The connected profile is asked through the tunnel in use; another is connected on its own, by its first way that answers, and closed again. Where it did not answer, `ms` is left out and `reason` says why in a word: `timeout`, `in_use` (it holds what the tunnel in use holds, as WARP's ways of one device do, and cannot be tried beside it), `no_way` (every way off), `choked` (it connected, and nothing more came through after the first packets) or `other`, with `error`. `health` is `healthy` where 64 KiB came over the one connection, which the server sends, `choked` as in `reason`, `unknown` where neither is known (a server older than 0.57, a slow line), and left out where it is not asked: a way over DNS, or not to a Novra server; a ping takes up to five seconds longer than `timeout_ms` for it. Code 4 for options out of bounds, and for `only` without `ways` and one id or naming a way the profile has not |
| `engine.address` | none | `{ipv4, ipv6, asn, org, country, country_code, region, city, lat, lon, source}`: where the tunnel comes out, as public pages see it, asked through the tunnel: ipinfo.io, then ip-api.com, then ifconfig.co, until one answers; `ipv6` from a page reached over IPv6 only, left out when there is none. Remembered for a minute for the chain in use. Code 3 while not connected |
| `backup.export` | none | `{novra_backup, made, profiles: [{profile, subscription}], settings}`: every profile, keys and all, with the page it came from, and the settings. As secret as the links it holds |
| `backup.import` | `backup`, `replace` (optional), `no_settings` (optional) | `{profiles, settings}` once the backup is taken: its profiles in the places of those with the same IDs, the others staying unless `replace`; its settings in the place of these unless `no_settings`. Nothing changes unless all of it can be used: code 4 for a version this engine does not read, a profile twice or one or settings that cannot be used, code 6 for settings that name files for the engine to read from a peer that may not |
| `profiles.link` | `id` | `{link}`: the profile as a `novra://` link, keys and all. For a person to copy and for a QR code: since core v0.89.0 it is a short one, which engines before v0.89.0 cannot read |
| `releases.latest` | `repo` (`owner/name` on GitHub) | `{tag, name, url, published, notes, assets: [{name, url, size}]}`: the repository's newest release, asked of GitHub through the tunnel while connected and directly otherwise, for an app to say whether there is a newer one. Code 4 when GitHub cannot be asked, code -32602 for a name that is not a repository's |
| `warp.register` | `masque_first` (optional), `name` (optional) | `{id, name}` of a new profile: a WARP device is registered with Cloudflare and the profile that reaches the internet through it is stored. Registering accepts Cloudflare's terms of service for WARP; whoever calls this has told the user so |
| `settings.get` | none | the settings |
| `settings.put` | `settings` | `{}`; they take effect with the next connection, but for `socks5` and `http`, which the connection there is takes at once (an error that one "cannot listen" says that the settings are kept and the proxy is not open), and `dns_tunnel.off` and `dns_tunnel.resolvers`, which the chains over DNS that are connected take at once: a resolver left out is no longer asked, and the user's own are asked too |
| `scan.start` | `profile`, `chain` (optional), `keep` (optional) | `{}` once the search has begun; how it goes is told to subscribers (`scan`, below). It looks for resolvers that carry the DNS tunnel of the profile's chain `chain`, or of its first chain over DNS: among the user's own resolvers (`dns_tunnel.resolvers`, but those `dns_tunnel.off` leaves out) and the chain's, then those of the lists `discovery.lists` names, a service at a time (Google, Cloudflare and Quad9 are one service each at all their addresses and names, and the network's own resolvers one more; any other is one by its address), until it has resolvers of 12 services, at most two of each, and none of a service the chain, connected, has found banning it. What it finds is remembered for the network the device is on, so that the chain starts from it there; with `keep`, it is also written into the profile, before the chain's own, and at most 24 resolvers stay (more only if the profile came with more): those earlier searches put in go, the oldest first, and the profile's own stay; what was remembered of the chain goes over to it as it now is. Code 4 for a profile or chain with no DNS tunnel, code 3 while another search runs |
| `scan.cancel` | none | `{}`; the search under way, if there is one, ends as `cancelled` |
| `cdn.scan` | `profile`, `chain` (optional), `ranges` (optional), `tries` (optional, 400; at most 4096), `want` (optional, 8; at most 32), `keep` (optional) | `{}` once the search has begun; how it goes is told to subscribers (`cdn_scan`, below). It looks for addresses of the CDN that the profile's way `chain` through a CDN (or its first) goes through, that answer where the CDN's name does not (clean IPs): `tries` addresses in `ranges` (prefixes; by default Cloudflare's, with a tenth of the tries in each of `104.16.0.0/12`, `172.64.155.0/24` and `104.18.128.0/20`), each in another /24 while there are enough and then more in each, are asked whether the CDN answers there, 32 at once: for a name that the network is known to let through, of those a decoy shows (`cdn.now`), and not for the way's own, which may be what is stopped; where none of the first 32 answers, for the next of them, at most 6, and last for the way's own, as it is and then cut in two, since another CDN than Cloudflare has none of the others. Then the way itself is carried, 4 at once, through those that answered soonest, in every form that the server has it in (`whole`, `decoy`, `split`), in the order they have on the network, until `want` of them carried it or 3 times as many were tried: a CDN does not serve every name at every address. Where none carried 128 KiB of it, those are found at which the server answered and the network stopped the connection soon after: short connections do with them (before core v0.109.0 the way's own name alone was asked for, and the way carried in one form through `want` addresses). With `keep`, those found go first into the settings' `cdn.addresses`, which at most 64 stay in. Code 4 for a profile or chain not through a CDN, or for options out of bounds; code 3 while another search of a CDN runs |
| `cdn.cancel` | none | `{}`; the search of a CDN under way, if there is one, ends as `cancelled` |
| `cdn.now` | `id` (a profile's) | how the ways over TLS begin, through a CDN and, since core v0.87.0, straight to a server. `servers`, for each of the profile's servers with such ways: `host`, the name the CDN serves it under, or, where none of its ways goes through one, the name they ask for or its address; `names`, `ttl`, `split`, `record` and `forms`, what holds on the network the device is on, each with where it comes from (`names_from`, `ttl_from`, `split_from`, `record_from`, `forms_from`: `user`, `panel` for what the server gives, or `initial`); `clean`, the server's addresses of the CDN for the network; `shown`, the name a decoy shows next; `stops`, that the network was seen lately to stop connections by their names, on the way to the CDN or to the server, until which none goes there in a form that hides its own. `initial`: the `names`, `ttl`, `split`, `record` and `forms` that come with Novra. `decoys`: that this system sends them, and `disorders`: that it sends a message in the form `disorder`; a form it does not have is left out, wherever it stands |
| `warp.now` | none | what WARP is looked for with: `names`; `http3`, `http2` and `wireguard`, each `{addresses, ports}`; `api`, `resolvers` and `fill`; `from`, where each comes from (`user` or `initial`), under `names`, `http3.addresses`, `http3.ports` and so on; and `initial`, the same lists as they come with Novra |
| `engine.speed` | `url` (optional) | `{url, colo, chain, network, latency_ms, jitter_ms, down_bps, up_bps, down_bytes, up_bytes, down_error, up_error}` once the connection has been measured, through the tunnel itself (not the routing rules), against Cloudflare's speed test or `url`, a server that answers `GET /__down?bytes=N` and `POST /__up` as it does. `latency_ms` is the median of five small requests on one connection, less what the server says it spent on each (`Server-Timing`), and `jitter_ms` how much one differed from the next; then a download for up to 8 s and an upload for up to 6 s, each over four connections at once, at most 60 MB down and 30 MB up, in bits a second from the first byte to the last (for the upload, to the last answer). `colo` is the data centre that answered, where the server names it; `down_error` or `up_error` is why one of the two moved nothing. About twenty seconds. Code 3 while not connected, while another speed test or a search for a faster way runs, or when the connection changed during the test; code -32602 for a `url` that is not an `http` or `https` address with no query |
| `engine.resolvers` | none | `{resolvers: [{chain, address, record, rtt_ms, loss, share, rate, alive, off, sent, answered, service, banned, banned_until, itself, over}]}`: the resolvers of the chains over DNS that are connected, each chain's busiest first; empty when none is. Ahead of them, with `itself` true and no `address`, stands the chain's server where it was asked itself, on port 53: `alive` that it answers, `over` over what (`udp` or `tcp`). `chain` is the chain's index in its profile; `record` the type of record the resolver is asked in (`txt`, `aaaa` or `a`; left out where the settings fix it); `rtt_ms` its round trip, smoothed (0 until it has answered); `loss` the share of queries it did not answer, smoothed; `share` its share of the chain's queries; `rate` the queries a second its service is let take now (it starts at 8 and grows by a fifth every 30 s in which it held queries back, to 30, or to half the rate the service banned the device at on this network); `alive` that it is asked (one that stops answering is set aside a while); `off` that the user left it out (`dns_tunnel.off`); `service` the service it belongs to (`google`, `cloudflare`, `quad9`, `local` for the network's own, or its address), whose resolvers share one budget; `banned` that the service stopped answering for 10 s, at least 5 queries in a row, while others answered, as a ban looks: it is left alone until `banned_until` (Unix seconds), 5 minutes, then 10, then 30, and asked once when that is over |
| `engine.faster` | none | `{chain, way, way_ms, fastest, fastest_ms, tried, answered, moved, error}` once a faster way for the chain that is connected has been looked for. Only for WARP over MASQUE straight over the network: it measures how long the endpoint takes to present its key the way the chain reaches it (`way`, the best of three, `way_ms`; 0 for no answer), and the same for the ways a search tries (its endpoint in the other ways, and other endpoints in its way; `tried` and `answered` count them), the fastest few asked again (`fastest`, `fastest_ms`). One that takes at most four fifths of the time, and 20 ms less, is built; once it carries traffic it takes the place of the chain in use (`moved`), and it is remembered for the network. What was open through the tunnel is closed then. An endpoint keeps one session for a key, so the chain in use stops as the other is built: if that fails (`error`), the connection is looked at at once and made again if it carries nothing. Up to about half a minute. Code 4 for a chain of another kind, code 3 while not connected, while a speed test or another search runs, or when the connection changed meanwhile |
| `routing.import` | `xray` (an Xray configuration, whole or its routing section: JSON, or a string holding it), `outbounds` (optional: Xray outbound tags to profile IDs), `apply` (optional) | `{routing, warnings}`: the routing section Novra makes of it, and what it cannot do as Xray would (rules left out and why, balancers, names and addresses together). With `apply` it takes the place of the settings' routing, keeping `lists` and `geo`; it takes effect with the next connection. Code -32602 for what is not an Xray configuration, a profile in `outbounds` that is not there, or a `geosite:` or `geoip:` tag the lists do not have |
| `firsts.check` | `firsts` (as `settings.ways.firsts`) | `{}` where the texts are right, else `{wrong, error}`: `wrong` is `{what, beginning, packet, at, is}`, what is wrong, in which beginning and packet and at which character of its text (each from 1; left out where it is about none), and what stands there; `error` the same in words. `what` is `outside`, `open`, `part`, `hex`, `count`, `more`, `empty`, `long`, `name`, `twice`, `packets` or `many` (package `firsts`). Since core v0.98.0 |
| `routing.check` | `destinations` (names or addresses, with or without a port; 443 then; at most 256), `udp`, `protocol` (`tls`, `http`, `quic`, `bittorrent`), `routing` (optional: a routing section to check instead of the settings') | `{decisions: [{destination, network, action, outbound, why}]}`: what the rules make of each, without connecting anything, with the lists the engine reads. `why` is `rule N`, `list CC` or `default`; `outbound` is the profile whose chain a rule names. Code -32602 for rules that cannot be used or what is no destination |
| `geo.info` | none | `{files: [{kind, origin, size, tags, modified}], countries, sources}`: the geosite and geoip files the rules read (`origin` is `built in`, or the path of a downloaded file), the codes of the countries there is a list for, and where the built-in lists were taken from |
| `geo.reset` | `kind` (`geosite` or `geoip`; empty for both) | null once the downloaded file is taken away, so that the built-in one is read from the next connection on; nothing to take away is no error |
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
  "http": "127.0.0.1:10809",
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
directly, or refused. `socks5` and `http` are where the proxies listen, when
the settings ask for them. `tun` is the name of the tunnel device, when the
settings ask for one. `network` is the network the device is on, as the
engine names it to remember what worked there: by the device's address
(`192.168.1.0/24`), or on a phone, for a mobile network, by its operator
(`mobile 432-11`).

`silent` says, while the engine connects, that nobody answered in the last
round, on any way: `all`; or `outside`, where resolvers inside the country the
device is in (Iran) do, and it is the way out of it that is closed. The engine
goes on trying. Left out once anybody answers.

`steadiness` says whether the ways hold on this network: `moved`, the ways
of a kind, or every way to an address of the server, were lost seconds
after they were made, again and again, and another way carries the
session; `unsteady`, they were and nothing else carries it. Left out while
nothing is known amiss.

`stalled` says that nothing comes through the connection now, though
something was asked through it: another is being made in its place, or the
line waited for. A client is not to say that it is connected meanwhile.

`learn_off` says that the owner of the server connected to has it that how much
a network lets a connection carry is not learned (`settings.ways.learn`), where
the user set nothing of it: a client's switch for it is off then.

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
user's access ends (`expires`, left out for never); what the server's
operator does not want the app to show of what is left (`hide`, left out
for nothing: `volume` for the bytes, which are then not told either, and
`days` for the end, likewise); and when the server said so (`checked`). The engine asks once connected and every minute after,
and leaves it out for servers without accounts, links without a user key,
and other kinds of chain. `refusal` is there when the engine failed because
the server turned the user away on every way: `expired`, `used_up`,
`disabled` or `device_blocked` (and `refused` for a reason this version does not know). The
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

`http` is an HTTP proxy beside the SOCKS5 one, off unless asked for:
`listen` (an address, or `off`), and `username` and `password`, needed
when it listens where other devices can reach it, as for SOCKS5; or `open`
(true), for both, which has other devices use it without them
([ARCHITECTURE.md](ARCHITECTURE.md), §5.1). It
carries `CONNECT` for any port and plain `http://` requests, by the same
routing rules.

`tun.ipv4_only` answers every question for an IPv6 address with none and
refuses IPv6 destinations inside the device, so that applications use
IPv4; the device still takes IPv6, so that it does not go around the
tunnel. `tun.close_on_switch` closes the device when another profile is
connected while one is (`engine.connect`); by default it stays.

`ways.browser` is whether the WebRTC ways open their channels with the device's
own browser where the app has given one (the WebView's, in the Android app):
`""` (the default) where there is one, `off` never. What goes on the wire is
then the browser's. It is taken by the ways built from then on.

`ways.learn` is whether how much a network lets a connection carry before it stops
it without a word is learned, by network and kind of way, so that the next goes on over
another before that: `auto` or `off`, taken at once (since core v0.90.0). Unset it goes
as each server's owner has it (the server's `learn`; since core v0.91.0), which is `auto`
where they said nothing.

`ways.firsts` are packets of the user's own that go ahead of the ways over UDP that begin
with what is written for the network (`quic:own` and `xhttp:h3-own`), on every network and in
the place of what a server gives: at most 4 of `{name, packets}`, `packets` being one to
three texts such as `<b 0d0a0d0a><t><r 24>` (ARCHITECTURE, §9.3, "Packets written for a
network"; since core v0.98.0). What is wrong with one is an error of `settings.put`, and
`firsts.check` says where it is.

`subscriptions` is how subscriptions' pages are fetched: `user_agent`,
what the engine calls itself to them (`Novra` when unset; one line, at
most 200 bytes), and `on_open` (true unless set), for an app to fetch them all
again when it is opened, which the engine itself does not read.

`log.level` is how much the engine logs, from the moment it is put:
`debug` (everything, for finding out why), `info` (what happens; the
default, also when unset), `warn`, `error` or `none`. The log the app shows
(`events.subscribe`) follows it. At `info` the client says each way to the
server it loses, why (silent, closed, reset), how long it lived and what it
carried, and each try to make it again that failed.

`cdn.addresses` are the user's own addresses of a CDN that work on their
network (clean IPs), at most 64: an IP alone (the way's port) or with its
port. Every way through a CDN tries them first, before those its link
names and the CDN's name, the name it is for sent as before; each is given
1.2 s alone before the next is tried beside it (less when there are many:
all are under way within 6 s), and the first to answer is
remembered for the name and the network, and tried first next time. They are
taken at once, for the ways built from then on.

`cdn.names`, `cdn.ttl`, `cdn.split`, `cdn.record` and `cdn.forms` are the user's own
of how the ways over TLS begin, through a CDN and, since core v0.87.0, straight to a
server; what is left out is what the way's server gives, for the
network the device is on or for all, else what comes with Novra. `names` (at
most 32) are those a decoy shows in the place of the server's own, in the order
they are tried in; `ttl` is through how many routers it goes to the CDN, 0 for as
many as is measured, as it always is to the server itself, at most 64; `split` is after how many bytes the form of that name
cuts, 1 to 4, and `record` how many bytes the first of the two `records` has, 1 to
64, 0 for what holds without it; `forms` are the forms used, in the order they are
tried in, one that is left out not being used: `whole`, `decoy`, `oob`, `split`,
`disorder`, `records`, `ech`, `pieces` and `sni`. `cdn.now` tells what holds, and where each comes from.

`warp` are the user's own lists of where WARP is looked for, and how
([protocols/warp.md](protocols/warp.md#the-lists)); each takes the place of
the one that comes with Novra, and what is left out is that one. `names` (at most
32) are the server names a connection over HTTP/2 shows, in the order they are
tried in; `http3`, `http2` and `wireguard` are where each of WARP's tunnels is
looked for: `addresses` (at most 256: an IP address, one with its port, or a
range) and `ports` (at most 128); `api` (at most 16) is where the registration
API is asked: a name, or `name@address` for one at an address of the user's; and
`resolvers` (at most 16) are who is asked inside the tunnel, `fill` the server
that fills it, an http or https address that answers `/__down?bytes=N` as
Cloudflare's speed test does. They are taken by the ways to WARP built from then
on; no panel or server gives any. `warp.now` tells what holds, and where each
comes from.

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
with the round trip of the first probe and the service each belongs to
(`service`). `cdn_scan` for how a search
asked for with `cdn.scan` goes, in the same way: `searching` while the
CDN's addresses are tried, then `checking` while the way is carried
through the soonest (`done` of `total` of them, which grows where some do
not carry it), then `done`, `cancelled`
or `failed`; `found` are `[{address, rtt_ms, works, stopped}]`, the soonest
handshake first, and at the end only those that carried the way (`works`),
or, where none did, those at which its server answered and the network
stopped it soon after (`stopped`, since core v0.109.0).
`profile` is the ID of a profile that is not what it was: the server it is
connected to gave other ways (ARCHITECTURE.md §8.5, the ways given again),
or its page was fetched again by itself; `profiles.list` has it. A
subscriber that reads slowly
loses log records before it loses anything else. The subscription ends
with the connection.

## Errors

| Code | Meaning |
|---|---|
| -32700, -32600, -32601, -32602, -32603 | as in JSON-RPC 2.0: not JSON, not a request, no such method, bad parameters, internal error |
| 1 | no such profile |
| 2 | a profile with this ID is there already |
| 3 | the engine is in no state for this (disconnecting what is idle, measuring what is not connected) |
| 4 | not a valid profile, link or settings |
| 5 | the engine is stopping, or there is none |
| 6 | not allowed: the peer may not use this engine, or may not do this |

The `message` says what happened in words.
