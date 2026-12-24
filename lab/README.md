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
