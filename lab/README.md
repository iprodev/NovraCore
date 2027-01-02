# Lab

Not part of Novra, and not to be merged: programs that measure it on a network
as a filter makes it, on one Linux machine, as root. They take the client and
the server built, and nothing goes out to the internet.

`netlab` joins two network namespaces by a line of its own (round trip, rate,
loss), with a rule for what the filter lets through, runs the server in one and
the client in the other, and a user behind it who sends a message every half
second and opens a page of 211 KB in 15 pieces again and again:

    cd lab/netlab && GOWORK=off go build -o /tmp/netlab .
    /tmp/netlab -client novra -server novra-server -rule stun -count 16 -forget 15s

`-rule count` stops every connection after so many packets, both ways
together; `-rule stun` stops one over UDP that does not begin as a call does;
`-rule time`, after so long.
`-rule bytes` stops one over TCP to the CDN once it brought so many bytes, and
`-rule cut` all there are, at a time (`-cut-at`), again and again
(`-cut-every`), with nothing getting through at all for a while then
(`-cut-dark`). `-dark` is what is never answered: the CDN over TCP or UDP, or the
server itself.

`-kinds` gives the client's ways, several with commas, over one server: cdn,
xhttp, h3-stun, quic, webrtc, reality, tls, scrambled, ssh. `-upload` and
`-download` move so many MB over one connection in place of the page, and what is
told then is the share of the line they had and how long the messages beside
them took; `-events`, when the client connected, lost the connection, made it
anew or moved, and for how long nothing was answered. `-keep-server` keeps what
the server said, too.

`slow.sh` runs the scenarios a plan of December 2026 is measured by: a slow
line, a quick one, a cut, what stops soon, and one way that works alone.

`-resets` names what a filter cuts, `-reads` how much of a connection it puts together
to find a name (all of it; `first`, the same, but of a connection whose first packet
shows that it is TLS; `packet`, nothing; `record`, the stream, but the first record of
TLS alone; `only:split` and its like let one form through), and `-answers` what the
client gets: a reset, or a page of the filter's. `-way every` has one way of each kind,
in all its forms. `-subs` has a subscription's page behind the CDN fetched so often by
a client that knows nothing yet, `-dns` saying what is answered for its name, and
`-cdn-ranges` where the CDN is. `-control` is how TCP keeps to the line, `cubic` as on
most systems, and phones; `-capture` keeps what comes to the filter, for `tcpdump -r`.

`forms.sh`, `onlyform.sh` and `subs.sh` run what the forms in two pieces were measured
by; `sent.py` reads a capture of connections to port 443 on Linux, Windows or macOS,
and prints how far each packet was to go and which bytes it had, and no address.

`-client-ports` gives the client's system so few ports to connect from: the filter knows a
connection by its ports, and never forgets one (`-forget`), so that one made over a port
that another had is stopped as if it went on. With hundreds of connections in a minute that
is some of them. `-spare` lets the server's port of one kind of way alone, from `-spare-at`
on; `-dark-for` ends what `-dark` closes after a while.

`limits.sh` runs one way after another on the networks a plan of December 2026 names;
`first.sh` a client that knows nothing yet with every way on, and `first.py` says when it
connected, over what, and where it went; `again-kept.sh` has it connect again with what it
kept. `mkmem.sh` makes what a client keeps on a network, `aged.py` has it be older, and
`oldmem.sh`, `kept.sh` and `oldsrv.sh` go on from there; `dnsfew.sh` has only a way over DNS
carry; `ports.sh` uses `-client-ports`. They run in the folder that has `bin/`, with the
programs as `client-NAME` and `server-NAME`, `src/`, this branch, and `logs/`; `LAB` names
another.

`-letters` is a filter that goes by the letters of the names asked for over UDP: what asks for
more than 16 names that look like base32 of its last 32 gets nothing more, either way. A name
looks so when it has a label of 16 characters or more, and all such labels are a-z and 2-7
alone. `socket` counts by the client's port, as such a filter does; `phone`, all it asks
together. It is told how many names there were, and how many looked so. `names.sh` runs the way
over DNS by turns of two builds: straight to the server alone, the resolvers alone, and all
open; `names.py` sums up what it wrote.

`-rule begins` lets a flow over UDP go on only where its first packet is as `-begins` writes it,
in the language of Xray and AmneziaWG (`-count 0` with it: all others are dropped from the first
packet on); `-firsts` is what the server gives for a network, and `-settings` what the user has
of their own. The kinds `quic-own`, `hop-own`, `h3-own` and `web-h3-own` are the ways that begin
with what is written. `begins.sh` runs what core v0.98.0 was measured by; `begins.py` and
`firstseq.py` read a capture and say what went first, and print no address.

`phone/` is the engine as the app on a phone has it, on a TUN device, with the network's name,
its resolvers and its change as the system tells them; netlab runs it in the client's place.
`-silent D` is a network on which nobody answers for so long, a resolver inside the country
neither; `-alone` what is let through after that and nothing else (quic:stun, ssh, cdn, dns),
and `-alone-then what+what@when` what comes beside it later; `-inside` names whom a network
without a way out still lets the phone ask, and `-inside-others` what the others say (`mute`,
`servfail`). `-switch-at` has the phone come to another network then, `-net` and `-net2` being
the names of the two. `-rule count -of tcp`, `server-tcp` or `cdn-tcp` stops only those
connections, and `-rule bytes -bytes 75000-105000` each after as many as it draws. `quiet/` has
the scripts that core v0.108.0 was measured by; they run where `bin/` has the phones and servers
as `phone-NAME` and `server-NAME` (`build-phone.sh`), and write to `q/`.

`names/` and `warp/` have measurements that are tests of a package, to be put beside it without
the `.txt`: names of a decoy on a line that loses packets (`internal/decoy`, `NOVRA_LOSSY`,
`NOVRA_CONNS`), and what a tunnel to WARP is worth where each flow over UDP is stopped
(`internal/engine`, `build.sh` and `run.sh`, `NOVRA_WARP="wg 16,10s 300s 80ms"`: the tunnel, after
how many packets or how long a flow is stopped, for how long, and the round trip).

On a machine whose `net.ipv4.tcp_allowed_congestion_control` has no `cubic` netlab says that
the operation is not permitted: write `reno bbr cubic` there first.

`-cpu` says how much of the processor's time each end took, and what begins with `NOVRA_` or
`QUIC_` in the environment reaches the programs: what a build that is only tried goes by.
`bbr.py TIMES` in a folder with such builds (`bin/netlab`, `bin/client-now`, `client-bbr`,
`server-now`, `server-bbr`; branch `quic-bbr`) measures the way over QUIC as it is, by BBR, and
scrambled TCP beside them on twelve lines; `bbrtable.py` gives the medians.

For core v0.99.0 a network may do more than one thing at once: `-shown 4/24-28` stops, of the
connections to the CDN over TCP of which one packet shows its name whole, those after the first
four after 24 to 28 packets, whatever `-rule` says; `-h3-till 1.4s-2.5s` lets each flow of
HTTP/3 to the CDN be for so long, and `-h3-moved 0.85` gives no answer to that share of those
that go on with a connection begun over another port; `-pool 150/35/24` lets all connections
over TCP have 150 packets together, and 35 more a second, and stops one that finds nothing left
once 24 went on it; and `-dark-at cdn-udp@25s` closes something while the user is there, which
may be `server-udp` or `server-tcp` too. `each.py` runs the networks it was measured by, two
minutes each, several at a time, and says what share of the messages was answered in 3 s and
for how long there was no answer; `each-mem.sh` makes what a client of the release before keeps
of each, for the runs that begin with it. Its networks `s1` to `s3` are those where SSH matters:
beside other ways straight to the server, and alone.

For core v0.100.0 `cheap.py` runs both ends over networks that stop each connection after few
packets, through the CDN alone: `-chain 1800` has the CDN's certificates be as long as a real
one's, `-dark-at 203.0.113.3@30s` closes one of its addresses, and what a run says has how many
packets it took. For core v0.101.0 it has the way over TLS straight to the server too, with the
server's own certificate or, by `-own-chain 2800`, one of an authority's as long as those are.
`cheap-setup.py` counts, in a capture (`CAPTURE=1`), how many it took to make
each connection, in how many round trips, and to end it.

What core v0.102.0 was measured by, the way over QUIC and HTTP/3 by BBR: `quic.py` (a download or
an upload over fifteen lines, with messages beside it), `quic-h3.py` (HTTP/3 straight to the
server and through the CDN, on lines that lose packets and on networks that stop each
connection), `quic-user.py` (messages and pages over many ports), and `quic-cpu.py` (the
processor's time and the memory for each GB). `VARS` names the builds they run by turns.

`-rule-at 40s` has the rule begin only then, after the user is there, and count from then on: a
network that was well before. `later.py` runs core v0.103.0 and what it is held against so:
what is learned of a network that stops each connection from the beginning says nothing of one
that begins to.

What core v0.104.0 was measured by is in `down/`: downloads on a line of 40 KB a second, and what
else is asked for beside them. `-tun` has the client's tunnel device on, so that names can be
asked for as an app does: one so often (`-names-every`, each another), or so many at once as soon
as it is connected (`-names-at-once`), and a run says how soon they were answered. `-tls-every`
opens a connection over TLS so often and counts to its first byte; `-lanes` is how many
connections to the server the client has at once, `-streams` over how many the user downloads,
and with `-upload` beside `-download` there is an upload over one more; `-seconds` says what came
in each second, and `-stands 30s/6s` has the line stand still for 6 s in every 30.
`beside.py` runs one, three and eight downloads with all that beside them, on each way, with an
upload too (`-up`), or once the second connection is there (`-two`); `besidetab.py` and `bare.py`
give the medians. `lines.py` has a download or an upload over the lines of `quic.py`, one of 60
Mbit, and ports that the network stops after so many packets; `linestab.py` its medians.
`resolver.py` asks for names on a line of 2.5 s there and back, forty at once beside downloads,
on one that stands still, and on a good one; `cut.py` stops every connection for good amid a
download, and says when that was found and when it went on; `hop.sh` runs many at once of the way
over many ports, `hopavg.py` their mean. A mean over runs of a minute and a half hides what goes wrong once
in a while: `long.py` runs five minutes over two lanes (`-long`) or one, sixty-four at once if
you like, and `longsum.py` counts the half minutes in which under 95, 80 and 50 % of the messages were in time.
`trace.patch` has each end write what every connection of a session stands at ten times a second
(`NOVRA_TRACE`, which `long.py` sets; not to be released): `episodes.py BUILD` sorts the
stretches in which messages were late by what happened, the session moved to another connection,
a path taken for longer than it is, much under way, little coming through; `stretch.py TAG FROM TO`
and `raw.py TAG 1 FROM TO` show one of them by the second and by the tenth of one, and `begins.py`
how long messages take in the first seconds of downloads. `lines.py`, `cut.py` and `resolver.py`
take `+N` for so many runs more than there are, to go on by turns with another build.
`share.sh` has a download over the way beside one over plain TCP on the same line, and `share.py`
says what it got of that, `-phones 20 -half-loss 1` is what the
server's processor and memory were measured by, and `mdtab.py` puts the thin line's results into a
table. `session_sim.go.txt` is the session on a line made up
in memory, in no time (`testing/synctest`): put it into the core as
`internal/session/sim_test.go`, and `simsum.py SEEDS` gives the medians of each case; `SIMTAIL=0.05`
has so many of the lost packets wait for TCP's timer, and the cases `stands-…` stop one connection
now and then. `build.sh NAME CORE SERVER` builds both ends from the trees given.

For core v0.106.0, in which decoys go again (from v0.100.0 on none did, and nothing here told):
`onlydecoys.sh RUNS CLIENT:SERVER…` is a network that resets the CDN's own name and leaves nothing
open but TCP to it, with a link in the forms `whole`, `decoy` and `split`: how soon each is
connected, over what, and how far each address was found to be, which is 14 there (13 routers
and the server) and never 1. `updated.sh` puts a phone on it whose app is an older one, and then
updates it, with all that the older one left in its memory. `cheap.py` has the three forms as
well on networks that stop nothing or stop each connection after few packets (`l35`, `lok`, …),
and with the CDN's name stopped too (`n35`, `nok`, …); the nets that end in `s` are for how soon
the first connection is there, those that begin with `r` with all the ways of our own servers.

`minute.py CLIENT[:SERVER] TIMES [NETS]` is that network where each connection is stopped after few
packets as well: how soon the first connection is there, by how many of the words that a connection
was cut are lost (`netlab -unheard PER CENT`; 100, the filter says nothing). A connection that hangs
is what is measured: core v0.106.0 waited for one until its minute was over. `off.py` has all the
ways of a server on it, and says when the session leaves the one over DNS. (`-forms` is for the ways
through the CDN of `-way real…` too, since.)

For core v0.107.0, `sleep/` has a phone that sleeps: `netlab -sleep 28s/100s` stops the client for so
long, and its user, and nothing reaches it meanwhile but what is on its way as it falls asleep. The
clock that a program measures time by stands still while a phone sleeps, and the client's timers with
it, which stopping a program (SIGSTOP) does not do: to a client built as any it is as if it had been
late. So `sleep/build.py NAME CORE` builds one whose clock is held: Go's own runtime, changed for that
build alone, takes off it what the file says that `NOVRA_LAB_HELD` names, and netlab writes there for
how long the phone slept. (`-clock-goes-on` leaves it out, as on Windows.) `-quiet-from` is when the
user last did anything before that. `sleep/naps.py CLIENT[,CLIENT] KINDS NAPS TIMES` puts each kind of
way through each sleep, and says how soon the user was answered after, how many connections were held
against the network for it, and what the client took itself to have learned; with `-dozes` after those,
the phone is in a pocket, and wakes for a second and a half between four sleeps. `sleep/truly.py
CLIENT[,CLIENT] TIMES` has five networks that do stop connections, with a sleep in the middle and without:
what is counted there has to stay as it was. They look for `netlab`, `bin/` and `logs/` in the folder that
`LAB` names. `sleep/relay.sh CLIENT SERVER TAG` is a phone that sleeps for 20 s of each minute, for 17
minutes, on a way through the server's own TURN relay (`-kinds webrtc-relay`): up to core v0.107.0 that
fell silent ten minutes after it was made. With `-dark udp` it goes over TCP, where each sleep costs the
line some seconds by itself, as nothing reaches a phone that sleeps here.

For what goes with the next release after v0.107.0, `move/` has a machine that changes its network
while it is connected, with the program itself on the system's own tunnel device. On Linux, as root:
`move/names.py VERSION…` has a resolver of the network's that loses packets or is silent, and
`move/change.py VERSION…` goes from one network to another and back, each with a resolver of its own
that is out of reach on the other (`LATE=1`: the line comes up after the program). They look for
`bin/novra-VERSION` and `bin/tunnelserver` in the folder that `LAB` names, and leave `/etc/netns/nclient`
to be taken away. On a Mac, which GitHub has: `move/mac/other.py` for another network's resolver,
`move/mac/down.py` for an interface that goes down and comes back, and for a network service that comes
meanwhile; `move/mac/mac-try.yml` says how to run them there. `ifconfig en0 down` does what sleep and
Wi-Fi do to the routes, and the machine outlives it.
`move/windows/move.py` does both on GitHub's Windows machine, whose adapter it turns off and on
(`windows/win-try.yml`). Its pages through the device fail for want of IPv6, there and at the server
beside it, where the program that asks tries that first, as curl 8.21 does: go by those through the
proxy.
Whose resolver the system asks while the device is up is counted on the physical adapter:
`move/windows/names.py FOLDER now names` with `pktmon`, by .NET, `Resolve-DnsName`, curl and Edge, and
`move/mac/names.py` with tcpdump. `move/windows/names.yml` says how to run both on GitHub's machines.

For core v0.110.0, `six/linux.py` has the server in a network of its own (`SERVER6=has|none|docker|dead`: with
IPv6, without, as in a container, or with some that leads nowhere), the first pages after connecting (`FRESH`),
HTTP pages one after another whose site ends first (`REUSE`), and very many destinations of datagrams at once
(`FLOOD`); `six.yml` runs all that on GitHub's machines beside the version before, and `six/android.sh` a phone's
WebView, from a branch of the app. `rtc/` is the WebRTC way over a line that loses packets: `build.sh NAME CORE`
makes `bin/rtclab-NAME`, which has real Chrome or the core's own client take so many bytes over a line made up in
it (`-client chrome|core -rate 1250 -rtt 100ms -loss 5 -relay`), through a data channel alone, or with `-mode way`
through the whole way with words beside; `lines.sh` goes through many lines with two builds by turns, `used.py`
says what the processor did. `rtc/android.sh` is the app on an emulator, its WebView's own WebRTC, with servers of
two versions behind such a line (`line.go.txt`); `android.yml` is the workflow that ran it on a branch of the app.
`WAYS=webrtc,webrtc-relay down/beside.py` has the thin line with messages, names and TLS beside downloads.

`blackout/` is a network on which resolvers alone are reached, as Iran's was from 2 January 2027 on, and a user
who chats there as Telegram's application does: a message every 20 seconds, a file of 20 KB, four programs that
connect over TLS every 15, and beside them two downloads without an end, or a photo in parts of 128 KB (`netlab
-chat downloads|photo|alone`). A connection in which nothing came for 12 seconds, 8 on the next port, or 25 where a
file goes, is closed and everything on it begun again; only what comes counts for that, as in Telegram's own
source. `-dns-line` is what the line lets through to all of port 53 together: `65` a second, `20-100/6s`, another
number in every six seconds, `20,10s`, nothing at all for ten seconds once it was more than 20, or
`soft:43,0.55`, of what is over 43 a second about half, so that each step asks for more and loses more;
`-resolver-limit` what one resolver answers in a second, `-resolver-only a` the only type of record they answer,
`-dns-silences 30s/16s,90s/30s` when none of them says anything and for how long, and `-dns-loss` what is lost by
chance. `runs.sh OUT TIMES "NETS" CLIENT:SERVER…` goes through such networks many at once (`P`, 12 on two
processors; `FOR` a run), an older client or server at either end if you like, and `itself.sh` the same where the
server itself is asked; `table.py OUT.jsonl` says what came of it. With `-tun` the user goes through the client's
tunnel device, as on a phone. `-no-new 40s` lets nothing begin from then on, connection or flow, and what there is
go on: for the ways over QUIC that change their ports.

**To know:** Chrome's own SCTP sends its request again after a second where that was lost: at 3 % one download in
thirty begins so late, whatever the server does. On an emulator of Android 11 `nc` leaves the last kilobytes out
once it has said all it has to say itself. And some WebViews can open no data channel, or none through a relay, if
nobody updated them (Android 7, 8, 9 and 11): `rtc/webview.sh APK SERVER` goes through it on the emulator of one
Android, and `webview.yml` on those of all from 7.0 to 16, from a branch of the app, in some 25 minutes. Their
`navigator.onLine` is no help: from Chrome 74 on it stays as it was when the page was loaded, and from Android 12
on it is always true. A browser of today is as blind without a network: in a network namespace with nothing but
`lo` Chrome gathers for ever and says nothing.

