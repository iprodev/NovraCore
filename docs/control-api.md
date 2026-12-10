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
| `profiles.list` | none | an array of `{id, name, chains}`; `chains` are the stage names of each chain, top down, with no options and so no keys |
| `profiles.get` | `id` | the profile, keys and all |
| `profiles.put` | `profile`, `replace` (optional) | `{id, name}` |
| `profiles.delete` | `id` | `{}`; what is connected stays connected |
| `profiles.import` | `link`, `id` (optional), `replace` (optional) | `{id, name}`: the ID it was stored under, which is the next free one (`warp-2`) if the ID is taken and `replace` is not set |
| `profiles.link` | `id` | `{link}`: the profile as a `novra://` link, keys and all |
| `warp.register` | `masque_first` (optional), `name` (optional) | `{id, name}` of a new profile: a WARP device is registered with Cloudflare and the profile that reaches the internet through it is stored. Registering accepts Cloudflare's terms of service for WARP; whoever calls this has told the user so |
| `settings.get` | none | the settings |
| `settings.put` | `settings` | `{}`; they take effect with the next connection |
| `scan.start` | `profile`, `chain` (optional), `keep` (optional) | `{}` once the search has begun; how it goes is told to subscribers (`scan`, below). It looks for resolvers that carry the DNS tunnel of the profile's chain `chain`, or of its first chain over DNS: among the chain's own resolvers, then those of the lists `discovery.lists` names. What it finds is remembered for the network the device is on, so that the chain starts from it there; with `keep`, it is also written into the profile, before the chain's own, and at most 24 resolvers stay (more only if the profile came with more): those earlier searches put in go, the oldest first, and the profile's own stay; what was remembered of the chain goes over to it as it now is. Code 4 for a profile or chain with no DNS tunnel, code 3 while another search runs |
| `scan.cancel` | none | `{}`; the search under way, if there is one, ends as `cancelled` |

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
  "blocked": 0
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

## Settings

The settings are one object, read and written whole; its sections are
described in the [architecture](ARCHITECTURE.md#12-configuration), and
`routing` in [its own section](ARCHITECTURE.md#53-router). Settings that
cannot be used are refused with code 4 and say which setting it was; a
routing list whose file cannot be read is said by `engine.connect`.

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
