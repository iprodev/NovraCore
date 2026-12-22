#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Looks for what must not be in a public repository: the address of a real
machine, a link of a real server's, and the names in $OUR_NAMES (space, comma
or newline between), which come from the repository's secret of that name.

It reads every file, and what the commits of --range added and say, as a
name that a later commit takes out is public all the same; and $TEXT, for a
pull request's title and description. It says where it found something and
never what: the logs are public too.

Addresses for examples (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32) and private ones may stand anywhere. Those of public services
are listed in .github/public-addresses.txt, one address or network a line.

  check-names.py addresses [--range A..B]
  check-names.py names [--range A..B]
  check-names.py self-test
"""
import ipaddress
import os
import re
import subprocess
import sys
import tempfile

ALLOWED = ".github/public-addresses.txt"
V4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
V6 = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Za-z:-]|\.\d)")
LINK = re.compile(r"novra://[A-Za-z0-9+/=_%-]{80,}")


def git(*args):
    r = subprocess.run(["git", *args], capture_output=True)
    if r.returncode:
        sys.exit(f"git {args[0]}: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout.decode("utf-8", "replace")


def lines(span):
    """Every line to look at, with the file and line, or the commit, it is of."""
    for path in git("ls-files", "-z").split("\0"):
        if not path or path == ALLOWED:
            continue
        yield path, 0, path
        try:
            with open(path, "rb") as f:
                text = f.read()
        except OSError:  # a submodule, or a link to nothing
            continue
        if b"\0" in text[:8000]:
            continue
        for n, line in enumerate(text.decode("utf-8", "replace").split("\n"), 1):
            yield path, n, line
    if span:
        commit, path, message = "", "", False
        for line in git("log", "-p", "-U0", "--no-color", "--no-ext-diff", "--format=%x01%h%n%B%x02", span).split("\n"):
            if line.startswith("\x01"):
                commit, message = line[1:], True
            elif message:
                yield f"the message of commit {commit}", 0, line
                message = "\x02" not in line
            elif line.startswith("+++ "):
                path = line[6:]
            elif line.startswith("+") and path != ALLOWED:
                yield f"commit {commit}, {path}", 0, line[1:]
    for line in os.environ.get("TEXT", "").split("\n"):
        yield "the pull request's title or description", 0, line


def allowed():
    nets = []
    if os.path.exists(ALLOWED):
        with open(ALLOWED) as f:
            for line in f:
                nets += [ipaddress.ip_network(a) for a in line.split("#")[0].split()]
    return nets


def addresses(where, line, nets):
    if LINK.search(line):
        yield "a link of a server's, which holds its address and a user's key"
    if where.endswith(".svg"):
        return  # its paths are numbers with points between
    for found in [*V4.finditer(line), *V6.finditer(line)]:
        try:
            a = ipaddress.ip_address(found[0])
        except ValueError:
            continue
        # x.0.0.0 is a program's version or a network, no machine.
        if not a.is_global or a.is_multicast or a.version == 4 and int(a) & 0xFFFFFF == 0:
            continue
        if not any(a in n for n in nets if n.version == a.version):
            yield f"a public address (one for examples is to stand here, or, if it is a public service's, a line in {ALLOWED})"


def names(line, ours):
    line = line.lower()
    for n, name in enumerate(ours, 1):
        if name in line:
            yield f"name {n} of OUR_NAMES"


def check(what, span):
    ours = sorted(set(re.split(r"[\s,;]+", os.environ.get("OUR_NAMES", "").lower())) - {""})
    if what == "names" and not ours:
        print("::error::The repository has no secret OUR_NAMES: nothing was looked for")
        return 1
    if what == "names":
        print(f"{len(ours)} names looked for")
    nets, said = allowed(), set()
    for where, n, line in lines(span):
        for found in names(line, ours) if what == "names" else addresses(where, line, nets):
            for i, name in enumerate(ours, 1):
                where = re.sub(re.escape(name), f"(name {i})", where, flags=re.I)
            if (where, n, found) in said:
                continue
            said.add((where, n, found))
            at = f" file={where},line={n}" if n else ""
            print(f"::error{at}::{where}{f':{n}' if n else ''}: {found}")
    if said:
        print(f"{len(said)} found")
        return 1
    print("nothing found")
    return 0


def self_test():
    """Plants what is to be found in a repository of its own."""
    me = os.path.abspath(__file__)
    # Put together here, as this file is looked at too.
    real, six, name = ".".join(["45", "9", "8", "7"]), ":".join(["2a00", "1", "", "7"]), "a-server.example"
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d)

        def commit(message, **files):
            for f, text in files.items():
                with open(f, "w") as out:
                    out.write(text)
            git("add", "-A")
            git("-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-q", "--allow-empty", "-m", message)

        def run(what, span="", **env):
            r = subprocess.run([sys.executable, "-I", me, what, *(["--range", span] if span else [])], capture_output=True, text=True, env={**os.environ, "TEXT": "", "OUR_NAMES": name + ", other.example", **env})
            if real in r.stdout or six in r.stdout or name in r.stdout.lower():
                sys.exit("self-test: what was found is printed")
            return r.returncode, r.stdout

        def want(what, code, has, got):
            if got[0] != code or has not in got[1]:
                sys.exit(f"self-test: {what}: exit {got[0]}, {got[1]!r}")

        git("init", "-q", ".")
        commit("clean", a="203.0.113.7 10.0.0.1 2001:db8::1 1.3.6.1.5 Chrome/131.0.0.0 std::add 12:30:45\n")
        want("a clean repository", 0, "nothing", run("addresses"))
        want("a clean repository", 0, "nothing", run("names"))
        want("no secret", 1, "no secret", run("names", OUR_NAMES=" "))
        commit("planted", b=f"\nat {real}:443\n", c=f"\n\nhttps://CDN.{name.upper()}/\n", d=f"[{six}]:53, and {six}.\n", e="novra://" + "A" * 90)
        for has in ("b:2: a public address", "d:1: a public address", "e:1: a link"):
            want(has, 1, has, run("addresses"))
        want("a name", 1, "c:3: name 1", run("names"))
        commit("taken out again", b="", c="", d="", e="")
        want("the files after", 0, "nothing", run("addresses"))
        want("an address in a commit", 1, ", b: a public address", run("addresses", "HEAD~2..HEAD"))
        want("a name in a commit", 1, ", c: name 1", run("names", "HEAD~2..HEAD"))
        commit(f"for {name}")
        want("a name in a message", 1, "the message of commit", run("names", "HEAD~1..HEAD"))
        want("a name in a description", 1, "the pull request's", run("names", TEXT=f"now\nat {name}"))
        os.mkdir(".github")
        commit("a service's", b=f"{real}\n", **{ALLOWED: f"{real}/32  # a public service\n"})
        want("an address that is listed", 0, "nothing", run("addresses"))
    print("self-test: all found, nothing printed")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["self-test"]:
        sys.exit(self_test())
    if len(args) not in (1, 3) or args[0] not in ("addresses", "names") or len(args) == 3 and args[1] != "--range":
        sys.exit(__doc__)
    sys.exit(check(args[0], args[2] if len(args) == 3 else ""))
