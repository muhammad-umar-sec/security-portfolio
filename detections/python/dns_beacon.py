#!/usr/bin/env python3
"""DNS beacon finder (T1071.004).

Input CSV columns: ts (ISO 8601), src_ip, query
For each (source, domain) pair with enough queries, measures the gaps between queries and
alerts when most gaps are within a tolerance of the median gap (metronome-like timing).
Approved pollers can be excluded with an allowlist file of "src_ip,domain" lines.

Usage: python3 dns_beacon.py dns.csv [--allowlist allow.txt] [--min-queries 10]
Limitations: jittered beacons look irregular; allowlists can go stale.
"""
import argparse, csv, statistics
from collections import defaultdict
from datetime import datetime

def load(path):
    groups = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            t = datetime.fromisoformat(row["ts"].replace("Z", "+00:00"))
            groups[(row["src_ip"], row["query"].lower().rstrip("."))].append(t)
    return groups

def find_beacons(groups, allow, min_queries=10, tolerance=2.0, min_regularity=0.8):
    alerts = []
    for (ip, domain), times in groups.items():
        if len(times) < min_queries or (ip, domain) in allow:
            continue
        times.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        median = statistics.median(gaps)
        if median <= 0:
            continue
        regular = sum(abs(g - median) <= tolerance for g in gaps) / len(gaps)
        if regular >= min_regularity:
            alerts.append((ip, domain, len(times), median, regular))
    return alerts

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("csvfile")
    ap.add_argument("--allowlist")
    ap.add_argument("--min-queries", type=int, default=10)
    a = ap.parse_args()
    allow = set()
    if a.allowlist:
        with open(a.allowlist) as f:
            allow = {tuple(x.strip().lower().split(",", 1)) for x in f if "," in x}
    for ip, d, n, med, reg in find_beacons(load(a.csvfile), allow, a.min_queries):
        print(f"ALERT {ip} -> {d}: {n} queries, median gap {med:.1f}s, {reg:.0%} regular")
