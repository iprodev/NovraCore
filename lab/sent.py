# What the system sent of each connection of forms.log's: when, how far it was to go
# (TTL), where in the stream, and how much. No address is printed.
import re, struct, sys

def pcap(b):
    magic = struct.unpack("<I", b[:4])[0]
    if magic == 0x0A0D0D0A:  # pcapng
        at, links, out, res = 0, [], [], []
        while at + 12 <= len(b):
            kind, size = struct.unpack("<II", b[at:at + 8])
            body = b[at + 8:at + size - 4]
            if kind == 1:
                links.append(struct.unpack("<H", body[:2])[0])
                r = 6
                o = 8
                while o + 4 <= len(body):
                    code, n = struct.unpack("<HH", body[o:o + 4])
                    if code == 9: r = body[o + 4]
                    if code == 0: break
                    o += 4 + (n + 3) // 4 * 4
                res.append(r)
            elif kind == 6:
                i, hi, lo, cap, orig = struct.unpack("<IIIII", body[:20])
                scale = 10.0 ** -(res[i] if i < len(res) else 6)
                out.append((((hi << 32) | lo) * scale, links[i], body[20:20 + cap], orig))
            at += size
        return out
    nano = magic == 0xA1B23C4D
    link = struct.unpack("<I", b[20:24])[0]
    at, out = 24, []
    while at + 16 <= len(b):
        s, f, cap, orig = struct.unpack("<IIII", b[at:at + 16])
        out.append((s + f / (1e9 if nano else 1e6), link, b[at + 16:at + 16 + cap], orig))
        at += 16 + cap
    return out

def ip(link, p):
    if link == 1:  # Ethernet
        kind = struct.unpack(">H", p[12:14])[0]
        return p[14:] if kind in (0x0800, 0x86DD) else (p[18:] if kind == 0x8100 else None)
    if link == 113: return p[16:]
    if link == 276: return p[20:]
    if link in (0, 108): return p[4:]
    if link in (12, 101): return p
    if link in (149, 258): # PKTAP, as macOS has it
        n = struct.unpack("<I", p[:4])[0]
        dlt = struct.unpack("<I", p[8:12])[0]
        return ip(dlt, p[n:])
    return None

plain = ip
def ip(link, p):
    q = plain(link, p)
    good = lambda q: q and len(q) >= 40 and ((q[0] == 0x45 and q[9] == 6) or (q[0] >> 4 == 6 and q[6] == 6)) and 443 in struct.unpack(">HH", q[20:24] if q[0] >> 4 == 4 else q[40:44])
    if good(q): return q
    for off in range(0, min(len(p) - 39, 220)): # wherever it is
        if p[off] == 0x45 and good(p[off:]): return p[off:]
    return q

ports = {}
for line in open(sys.argv[2], encoding="utf-8", errors="replace"):
    m = re.search(r"port (\d+), host (\d+), (\w+)", line)
    if m: ports[int(m[1])] = f"host {m[2]}, {m[3]}"
flows, seen, links = {}, set(), {}
packets = pcap(open(sys.argv[1], "rb").read())
print(len(packets), "packets,", len(ports), "connections")
for when, link, p, orig in packets:
    links[link] = links.get(link, 0) + 1
    q = ip(link, p)
    if not q: continue
    long = orig - (len(p) - len(q)) # what the card is to cut has no length of its own
    if q[0] >> 4 == 4:
        ttl, h, total = q[8], (q[0] & 15) * 4, struct.unpack(">H", q[2:4])[0] or long
        if q[9] != 6: continue
    else:
        ttl, h, total = q[7], 40, 40 + struct.unpack(">H", q[4:6])[0] if q[4:6] != b"\0\0" else long
        if q[6] != 6: continue
    t = q[h:]
    if len(t) < 14: continue
    sport, dport, seq, ack = struct.unpack(">HHII", t[:12])
    n = total - h - (t[12] >> 4) * 4 if total else 0
    flags = t[13]
    up = dport == 443
    port = sport if up else dport
    if port not in ports: continue
    f = flows.setdefault(port, {"syn": None, "at": None, "out": []})
    if up and flags & 2:
        f["syn"], f["at"] = seq, when
        continue
    if f["syn"] is None: continue
    key = (port, up, seq, n, ttl, round(when * 2000))
    if key in seen: continue
    seen.add(key)
    ms = (when - f["at"]) * 1000
    if up and n > 0:
        f["out"].append((ms, f"{ms:7.1f} ms  sent, TTL {ttl:3d}, bytes {(seq - f['syn'] - 1) & 0xffffffff} to {(seq - f['syn'] - 1 + n) & 0xffffffff}"))
    elif not up:
        f["out"].append((ms, f"{ms:7.1f} ms      came: has {(ack - f['syn'] - 1) & 0xffffffff}, {n} bytes" + (", RST" if flags & 4 else "")))
print("link types", links, "flows", len(flows), "begun", sum(1 for f in flows.values() if f["syn"] is not None))
for when, link, p, orig in packets[:4]: # what is ahead of a packet, no address in it
    q = ip(link, p) or b""
    print("  a packet of", len(p), "of", orig, "begins", p[:0].hex(), "with", len(p) - len(q), "ahead; protocol", q[9] if len(q) > 9 else None)
for port, what in ports.items():
    if "whole" in what: continue
    print("--", what)
    out = [l for _, l in sorted(flows.get(port, {"out": []})["out"])]
    for l in out[:9]: print("  ", l)
    if "disorder" in what:
        # The place it was cut at, and whether any packet has both sides of it.
        m = [re.search(r"TTL +(\d+), bytes (\d+) to (\d+)", l) for l in out]
        m = [(int(x[1]), int(x[2]), int(x[3])) for x in m if x]
        low = [x for x in m if x[0] == 1]
        if low:
            cut = max(x[2] for x in low)
            over = [x for x in m if x[1] < cut - 4 and x[2] > cut + 4]
            print("   cut at", cut, "; sent with both sides of the cut in one packet:", over[:3] or "none")
