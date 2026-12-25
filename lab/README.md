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
