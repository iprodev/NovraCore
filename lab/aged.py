"""aged.py MEMORY.json SECONDS: has all of it be so much older."""
import datetime
import json
import re
import sys

path, by = sys.argv[1], float(sys.argv[2])


def old(x):
    if isinstance(x, dict):
        return {k: old(v) for k, v in x.items()}
    if isinstance(x, list):
        return [old(v) for v in x]
    if isinstance(x, str):
        m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z", x)
        if m and not x.startswith("0001"):
            t = datetime.datetime.fromisoformat(m[1]) - datetime.timedelta(seconds=by)
            return t.isoformat() + (m[2] or "") + "Z"
        m = re.fullmatch(r"(.*@)(1\d{9})", x)
        if m:
            return m[1] + str(int(int(m[2]) - by))
    return x


d = old(json.load(open(path)))
json.dump(d, open(path, "w"))
