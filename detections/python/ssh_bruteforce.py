#!/usr/bin/env python3
"""SSH brute-force detector for Linux auth.log (T1110).

Counts FAILED logins per source IP inside a sliding window and reports sources that reach
the threshold. Successful logins are ignored, which avoids alerting on routine access.

Usage: python3 ssh_bruteforce.py /var/log/auth.log [--threshold 10] [--window 300]
Limitation: slow or distributed attacks stay under a fixed threshold.
"""
import argparse, re
from collections import defaultdict
from datetime import datetime

PATTERN = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")

def parse(path, year):
    events = defaultdict(list)
    with open(path, errors="replace") as f:
        for line in f:
            m = PATTERN.match(line)
            if m:
                t = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
                events[m["ip"]].append((t, m["user"]))
    return events

def detect(events, threshold, window):
    alerts = []
    for ip, rows in events.items():
        rows.sort()
        left, best = 0, (0, 0)
        for right in range(len(rows)):
            while (rows[right][0] - rows[left][0]).total_seconds() > window:
                left += 1
            if right - left + 1 > best[0]:
                best = (right - left + 1, left)
        count, start = best
        if count >= threshold:
            users = {u for _, u in rows[start:start + count]}
            alerts.append((ip, count, len(users), rows[start][0]))
    return sorted(alerts, key=lambda a: -a[1])

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=10)
    ap.add_argument("--window", type=int, default=300, help="seconds")
    ap.add_argument("--year", type=int, default=datetime.now().year)
    a = ap.parse_args()
    for ip, n, users, t in detect(parse(a.logfile, a.year), a.threshold, a.window):
        print(f"ALERT {ip}: {n} failed logins in {a.window}s across {users} usernames (from {t})")
