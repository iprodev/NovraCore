# quic-go, the core's own copy

Version: v0.67.0

This is [quic-go](https://github.com/quic-go/quic-go) as it was released, with a
few changes of Novra's. All of the core uses this one copy. It is under the MIT
licence, which stands in `LICENSE` here; what was changed is Novra's.

It is here because quic-go does not let the way it sends be changed from
outside: the way over QUIC goes by a congestion control of Novra's
(`internal/bbr`), and WARP by quic-go's own.

Its tests, tools and examples are left out, and its import path is the core's.
Nothing else is different from the version named above but what is in
`changes.patch`:

(nothing yet)

`scripts/quic-go.sh` keeps it: `take v0.68.0` puts a newer version in its place,
makes the changes in it and runs quic-go's own tests and the core's; `changes`
writes `changes.patch` anew after work on the copy; `same` says whether the two
agree. As go.mod does not name quic-go any more, no tool tells of a newer
version or of a security advisory: **`scripts/quic-go.sh news` is to be run
before every release of the core.**
