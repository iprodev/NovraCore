# flow.py FILE [N]: the first N packets over TCP to port 443 in a capture of the lab's.
import struct, sys
b = open(sys.argv[1], "rb").read(); most = int(sys.argv[2]) if len(sys.argv) > 2 else 24
start = float(sys.argv[3]) if len(sys.argv) > 3 else None
at, t0, isn, back, n = 24, None, {}, {}, 0
while at + 16 <= len(b) and n < most:
    s, us, cap, _ = struct.unpack("<IIII", b[at:at+16]); p = b[at+16:at+16+cap]; at += 16 + cap
    if p[9] != 6: continue
    h = (p[0] & 15) * 4; sp, dp, seq, ack = struct.unpack(">HHII", p[h:h+12]); fl = p[h+13]; off = (p[h+12] >> 4) * 4
    up = dp == 443
    if not up and sp != 443: continue
    port = sp if up else dp; ln = len(p) - h - off
    when = s + us / 1e6; t0 = t0 or start or when
    if fl & 2: (isn if up else back)[port] = seq
    base, other = (isn, back) if up else (back, isn)
    o = p[h+20:h+off]; sack = ""
    while o:
        if o[0] in (0,): break
        if o[0] == 1: o = o[1:]; continue
        if o[0] == 5:
            sack = " sack " + ",".join("%d-%d" % tuple((x - other.get(port, 0) - 1) & 0xffffffff for x in struct.unpack(">II", o[i:i+8])) for i in range(2, o[1], 8))
        o = o[o[1]:]
    print("%7.1f ms %5d %s ttl %3d  %5d +%-5d ack %-6d%s%s" % ((when - t0) * 1000, port, ">" if up else "    <", p[8], (seq - base.get(port, 0) - 1) & 0xffffffff if not fl & 2 else 0, ln, (ack - other.get(port, 0) - 1) & 0xffffffff, sack, " SYN" if fl & 2 else " FIN" if fl & 1 else " RST" if fl & 4 else ""))
    n += 1
