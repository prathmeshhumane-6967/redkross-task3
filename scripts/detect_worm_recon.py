#!/usr/bin/env python3
"""
detect_worm_recon.py  --  DEFENSIVE log-analysis demo (Milestone Task 3)
Author: Prathmesh Humane (Intern 2414) - RedKross Research Foundation

What it does
------------
Reads a firewall/connection log (CSV) and flags any single source host that
tries to reach an unusually large number of DISTINCT internal destinations
inside a short time window. That fan-out pattern is the reconnaissance stage
common to all four worm variants in this research (and, with a wider window,
catches the slow Latency-Adaptive variant).

This is a DETECTION tool. It only reads a log file and prints findings.
It sends no packets, scans nothing, and propagates nothing.

Input CSV columns (header required): timestamp,src_ip,dst_ip,action
  - timestamp : ISO-8601 (e.g. 2026-12-05T10:00:01) or epoch seconds
  - action    : e.g. "denied" / "allowed"  (we focus on denied by default)

Usage
-----
  python3 detect_worm_recon.py sample_firewall_log.csv
  python3 detect_worm_recon.py mylog.csv --threshold 50 --window 300 --action denied
"""
import argparse
import csv
import sys
from datetime import datetime


def parse_ts(value):
    value = value.strip()
    # try epoch seconds first
    try:
        return float(value)
    except ValueError:
        pass
    # then a few common ISO-ish formats
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(value, fmt).timestamp()
        except ValueError:
            continue
    raise ValueError("Unrecognised timestamp: %r" % value)


def load_rows(path, action_filter):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        required = {"timestamp", "src_ip", "dst_ip", "action"}
        if not required.issubset({c.strip() for c in (reader.fieldnames or [])}):
            sys.exit("ERROR: CSV must have columns: timestamp,src_ip,dst_ip,action")
        for r in reader:
            if action_filter and r["action"].strip().lower() != action_filter:
                continue
            try:
                ts = parse_ts(r["timestamp"])
            except ValueError as e:
                print("  (skipping row, %s)" % e, file=sys.stderr)
                continue
            rows.append((ts, r["src_ip"].strip(), r["dst_ip"].strip()))
    rows.sort(key=lambda x: x[0])
    return rows


def scan(rows, threshold, window):
    """Sliding window per source: flag src reaching > threshold distinct dsts in <= window seconds."""
    by_src = {}
    for ts, src, dst in rows:
        by_src.setdefault(src, []).append((ts, dst))

    findings = []
    for src, events in by_src.items():
        start = 0
        seen_window = []  # list of (ts, dst) within current window
        peak = 0
        peak_span = None
        for ts, dst in events:
            seen_window.append((ts, dst))
            # drop events older than `window` from the left
            while seen_window and ts - seen_window[0][0] > window:
                seen_window.pop(0)
            distinct = len({d for _, d in seen_window})
            if distinct > peak:
                peak = distinct
                peak_span = (seen_window[0][0], ts)
        if peak > threshold:
            findings.append((src, peak, peak_span))
    findings.sort(key=lambda x: x[1], reverse=True)
    return findings


def main():
    ap = argparse.ArgumentParser(description="Flag worm-style recon fan-out in a connection log.")
    ap.add_argument("logfile", help="CSV log: timestamp,src_ip,dst_ip,action")
    ap.add_argument("--threshold", type=int, default=50,
                    help="distinct destinations per source before alerting (default 50)")
    ap.add_argument("--window", type=int, default=300,
                    help="time window in seconds (default 300; widen to catch slow worms)")
    ap.add_argument("--action", default="denied",
                    help="only count rows with this action; use 'any' for all (default denied)")
    args = ap.parse_args()

    action_filter = None if args.action.lower() == "any" else args.action.lower()
    rows = load_rows(args.logfile, action_filter)
    print("Loaded %d matching connection rows." % len(rows))
    findings = scan(rows, args.threshold, args.window)

    if not findings:
        print("No sources exceeded %d distinct destinations within %ds." % (args.threshold, args.window))
        return

    print("\n=== POSSIBLE WORM RECON (review, not proof) ===")
    for src, peak, span in findings:
        span_txt = ""
        if span:
            dur = int(span[1] - span[0])
            span_txt = " over ~%ds" % dur
        print("  [!] %-18s reached %d distinct destinations%s" % (src, peak, span_txt))
    print("\nNote: legitimate scanners and discovery tools can trigger this. Verify before acting.")


if __name__ == "__main__":
    main()
