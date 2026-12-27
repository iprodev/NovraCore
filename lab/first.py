"""A line for one run of first.sh: when it connected and over what, where the session went after, and how the messages fared."""
import datetime
import re
import sys

name, client, run, time, base = sys.argv[1:]
began, said, tried, short = None, [], 0, None


def at(line):
    m = re.match(r"time=(\S+) level=\S+ msg=(\"(?:[^\"\\]|\\.)*\"|\S+)(.*)", line)
    if not m:
        return None, "", ""
    return datetime.datetime.fromisoformat(m[1].replace("Z", "+00:00")).timestamp(), m[2].strip('"'), m[3]


def way(rest, key="chain"):
    m = re.search(key + r'="relay > ([^" ]+)', rest) or re.search(key + r'="?([^" ]+)', rest)
    return m[1] if m else "?"


try:
    for line in open(base + ".log", encoding="utf-8", errors="replace"):
        t, msg, rest = at(line)
        if t is None:
            continue
        if msg.startswith("trying a chain"):
            began = began or t
            tried += 1
        if began is None:
            continue
        if msg == "connected":
            said.append(f"{t - began:.1f} {way(rest)}")
        elif msg.startswith("moved to another"):
            said.append(f"{t - began:.1f} moved to {way(rest)}")
        elif "over short connections" in msg and "level=DEBUG" not in line:
            said.append(f"{t - began:.1f} short")
except OSError:
    said.append("no log")
out = ""
try:
    text = open(base + ".txt").read()
    for pattern in (r"messages *[\d.]+ %", r"mid [\d.]+ s, 90 %", r"not connected in \S+", r"\(([\d.]+ s in all)\)"):
        if m := re.search(pattern, text):
            out += " | " + (m[1] + " without an answer" if m.groups() else m[0].replace(", 90 %", " a page"))
except OSError:
    pass
print(f"{name:14s} {client:11s} {run}.{time}: " + ", ".join(said) + out)
