#!/usr/bin/env python3
"""C2 Beacon Hunter - find malware "calling home" on a regular timer in connection logs.

Input: Zeek conn.log (TSV) or CSV with timestamp,src_ip,dst_ip,dst_port,bytes_out.
"""
import argparse
import csv
import ipaddress
import statistics
from collections import defaultdict


def load(path):
    """Yield (time, src, dst, port, bytes sent)."""
    with open(path, newline="") as f:
        first = f.readline()
        f.seek(0)
        if first.startswith("#separator"):
            fields = []
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                elif line and not line.startswith("#"):
                    r = dict(zip(fields, line.split("\t")))
                    size = r.get("orig_bytes", "-")
                    yield float(r["ts"]), r["id.orig_h"], r["id.resp_h"], r["id.resp_p"], int(size) if size.isdigit() else 0
        else:
            for r in csv.DictReader(f):
                yield float(r["timestamp"]), r["src_ip"], r["dst_ip"], r["dst_port"], int(r["bytes_out"] or 0)


def regularity(values):
    """1.0 = always the same, 0.0 = very irregular. Uses the median, so a few outliers do not hide a beacon."""
    middle = statistics.median(values)
    if middle <= 0:
        return 0.0
    spread = statistics.median(abs(v - middle) for v in values)
    return max(0.0, 1 - spread / middle)


def hunt(rows, min_connections=10, min_interval=5, include_internal=False, allow=()):
    groups = defaultdict(list)
    for time, src, dst, port, size in rows:
        if dst not in allow and (include_internal or not is_internal(dst)):
            groups[src, dst, port].append((time, size))
    out = []
    for (src, dst, port), events in groups.items():
        if len(events) < min_connections:
            continue
        times = sorted(t for t, _ in events)
        gaps = [b - a for a, b in zip(times, times[1:])]
        interval = statistics.median(gaps)
        if interval < min_interval:
            continue
        timing, size = regularity(gaps), regularity([s for _, s in events])
        score = round(100 * (0.7 * timing + 0.3 * size))
        out.append({"src": src, "dst": dst, "port": port, "connections": len(events), "interval": round(interval, 1),
                    "timing": round(timing, 2), "size": round(size, 2), "score": score})
    return sorted(out, key=lambda r: -r["score"])


INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10")]


def is_internal(ip):
    address = ipaddress.ip_address(ip)
    return any(address in n for n in INTERNAL)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("log")
    p.add_argument("--min-score", type=int, default=80)
    p.add_argument("--min-connections", type=int, default=10)
    p.add_argument("--include-internal", action="store_true", help="also check internal destinations")
    p.add_argument("--allow", action="append", default=[], metavar="IP", help="known good destination (repeatable)")
    a = p.parse_args()
    hits = [r for r in hunt(load(a.log), a.min_connections, include_internal=a.include_internal, allow=a.allow)
            if r["score"] >= a.min_score]
    for r in hits:
        print(f"[SCORE {r['score']}] {r['src']} -> {r['dst']}:{r['port']}  {r['connections']} connections, "
              f"about every {r['interval']}s (timing {r['timing']}, size {r['size']})")
    print(f"{len(hits)} possible beacon(s)")


if __name__ == "__main__":
    main()
