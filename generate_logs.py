#!/usr/bin/env python3
"""
Synthetic SIEM log generator for the placement-ztcg-internship lab.

Generates deterministic, realistic authentication / API security logs so
detection rules can be practised without touching real user data.

Traffic mix (by design, so a SIEM analyst has something to find):
  * Normal baseline traffic  (~80%) - successful logins + API reads
  * Auth failures            (~12%) - wrong passwords, incl. one
                                      brute-force burst from a single IP
  * IDOR probes              (~8%)  - sequential /api/users/<id> requests
                                      returning 403 (broken access control
                                      probing)

Deterministic: the same --seed always produces byte-identical output,
which makes the sample file reproducible and diff-able in reviews.

Usage:
  python3 generate_logs.py --seed 42 --count 500 \
      --output logs/sample_auth_logs.jsonl
  python3 generate_logs.py --seed 7 --count 1000 --format csv \
      --output logs/sample_auth_logs.csv

No real credentials, users, or IP addresses are used. All values are
synthetic (documentation IP ranges: 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24 per RFC 5737).
"""

import argparse
import csv
import io
import json
import random
import sys
from datetime import datetime, timedelta, timezone

# ----------------------------------------------------------------------
# Synthetic reference data
# ----------------------------------------------------------------------

USERS = [
    "a.ahmed", "s.fatima", "m.aryan", "z.khan", "h.ali",
    "f.noor", "b.tariq", "r.shah", "n.iqbal", "k.raza",
    "admin", "svc-backup", "guest",
]

# RFC 5737 documentation ranges - safe, never real hosts.
BASELINE_IPS = [f"192.0.2.{n}" for n in range(10, 60)]
ATTACKER_IP = "203.0.113.77"      # brute-force source
IDOR_IP = "198.51.100.23"         # IDOR probing source

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/127.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5) Safari/605.1",
    "okhttp/4.12.0 (Android)",
]
ATTACKER_UA = "python-requests/2.32.3"
IDOR_UA = "curl/8.7.1"

API_ENDPOINTS = [
    "/api/profile", "/api/orders", "/api/notifications",
    "/api/settings", "/api/reports/summary",
]

START_TIME = datetime(2026, 12, 21, 8, 0, 0, tzinfo=timezone.utc)


def iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(rng, ts, event_type, user, ip, endpoint, status, ua, detail):
    return {
        "timestamp": iso(ts),
        "event_type": event_type,
        "user": user,
        "src_ip": ip,
        "endpoint": endpoint,
        "http_status": status,
        "user_agent": ua,
        "detail": detail,
    }


def generate(seed: int, count: int):
    """Return a list of synthetic log events (deterministic per seed)."""
    rng = random.Random(seed)
    events = []
    ts = START_TIME

    # Reserve slots for the two attack patterns so they always appear.
    brute_force_n = max(10, count // 25)          # ~4% of traffic
    idor_n = max(8, count // 12)                  # ~8% of traffic
    baseline_n = count - brute_force_n - idor_n

    # --- Normal baseline: logins + API reads, spread over the day ---
    for _ in range(baseline_n):
        ts += timedelta(seconds=rng.randint(5, 90))
        user = rng.choice(USERS[:-3])  # regular users only
        ip = rng.choice(BASELINE_IPS)
        ua = rng.choice(USER_AGENTS)
        roll = rng.random()
        if roll < 0.35:
            events.append(make_event(
                rng, ts, "auth_success", user, ip,
                "/auth/login", 200, ua, "login ok, mfa passed"))
        elif roll < 0.45:
            # Occasional honest typo - single failure, then success later.
            events.append(make_event(
                rng, ts, "auth_failure", user, ip,
                "/auth/login", 401, ua, "invalid password (1st attempt)"))
        else:
            events.append(make_event(
                rng, ts, "api_request", user, ip,
                rng.choice(API_ENDPOINTS), 200, ua, "authorized read"))

    # --- Brute-force burst: one IP, many passwords, one account ---
    burst_start = START_TIME + timedelta(hours=3, minutes=17)
    for i in range(brute_force_n):
        bts = burst_start + timedelta(seconds=i * rng.randint(2, 6))
        events.append(make_event(
            rng, bts, "auth_failure", "admin", ATTACKER_IP,
            "/auth/login", 401, ATTACKER_UA,
            f"invalid password (attempt {i + 1})"))

    # --- IDOR probes: sequential user IDs, mostly 403 ---
    idor_start = START_TIME + timedelta(hours=5, minutes=42)
    start_id = rng.randint(1000, 1050)
    for i in range(idor_n):
        its = idor_start + timedelta(seconds=i * rng.randint(3, 9))
        target_id = start_id + i
        status = 403 if rng.random() < 0.85 else 404
        events.append(make_event(
            rng, its, "idor_probe", "guest", IDOR_IP,
            f"/api/users/{target_id}", status, IDOR_UA,
            "object access denied: not owner"))

    events.sort(key=lambda e: e["timestamp"])
    return events


def write_jsonl(events, fh):
    for e in events:
        fh.write(json.dumps(e, separators=(",", ":")) + "\n")


def write_csv(events, fh):
    writer = csv.DictWriter(fh, fieldnames=list(events[0].keys()))
    writer.writeheader()
    writer.writerows(events)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Deterministic synthetic auth/API SIEM log generator")
    parser.add_argument("--seed", type=int, default=42,
                        help="random seed (default: 42, deterministic)")
    parser.add_argument("--count", type=int, default=500,
                        help="number of log events to generate (default: 500)")
    parser.add_argument("--format", choices=["jsonl", "csv"], default="jsonl",
                        help="output format (default: jsonl)")
    parser.add_argument("--output", default="-",
                        help="output file path, or - for stdout (default: -)")
    args = parser.parse_args(argv)

    if args.count < 50:
        parser.error("--count must be at least 50 so attack patterns fit")

    events = generate(args.seed, args.count)

    if args.output == "-":
        out = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8",
                               newline="\n")
        close = False
    else:
        out = open(args.output, "w", encoding="utf-8", newline="\n")
        close = True

    try:
        if args.format == "jsonl":
            write_jsonl(events, out)
        else:
            write_csv(events, out)
    finally:
        if close:
            out.close()

    # Summary goes to stderr so stdout stays pure log data.
    counts = {}
    for e in events:
        counts[e["event_type"]] = counts.get(e["event_type"], 0) + 1
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"generated {len(events)} events (seed={args.seed}): {summary}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
