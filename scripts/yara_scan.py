#!/usr/bin/env python3
"""
yara_scan.py  --  DEFENSIVE file-scanning demo (Milestone Task 3)
Author: Prathmesh Humane (Intern 2414) - RedKross Research Foundation

What it does
------------
Applies the YARA detection rules in ../detection-rules/conceptual_worm.yar to
every file in a target directory (read-only) and prints which files matched
which rule. This demonstrates how the conceptual detection rules would be used
by a defender to triage suspicious files.

This is a DETECTION tool. It opens files read-only and reports matches.
It executes nothing it scans and modifies nothing.

Requirements
------------
  pip install yara-python

Usage
-----
  python3 yara_scan.py /path/to/scan
  python3 yara_scan.py /path/to/scan --rules ../detection-rules/conceptual_worm.yar
"""
import argparse
import os
import sys

try:
    import yara
except ImportError:
    sys.exit("This demo needs yara-python. Install it with:  pip install yara-python")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    default_rules = os.path.join(here, "..", "detection-rules", "conceptual_worm.yar")

    ap = argparse.ArgumentParser(description="Scan a folder with the conceptual worm YARA rules.")
    ap.add_argument("target", help="directory to scan (read-only)")
    ap.add_argument("--rules", default=default_rules, help="path to the .yar rule file")
    ap.add_argument("--max-bytes", type=int, default=5_000_000,
                    help="skip files larger than this (default 5 MB)")
    args = ap.parse_args()

    if not os.path.isfile(args.rules):
        sys.exit("Rule file not found: %s" % args.rules)
    if not os.path.isdir(args.target):
        sys.exit("Target is not a directory: %s" % args.target)

    try:
        rules = yara.compile(filepath=args.rules)
    except yara.Error as e:
        sys.exit("Failed to compile rules: %s" % e)

    scanned = 0
    hits = 0
    print("Scanning %s with rules from %s\n" % (args.target, os.path.basename(args.rules)))
    for root, _dirs, files in os.walk(args.target):
        for name in files:
            path = os.path.join(root, name)
            try:
                if os.path.getsize(path) > args.max_bytes:
                    continue
                scanned += 1
                matches = rules.match(filepath=path)
            except (OSError, yara.Error):
                continue
            if matches:
                hits += 1
                rule_names = ", ".join(m.rule for m in matches)
                print("  [MATCH] %s  ->  %s" % (path, rule_names))

    print("\nScanned %d files, %d matched." % (scanned, hits))
    if hits:
        print("Reminder: these rules are heuristic/conceptual and WILL false-positive "
              "on legitimate admin and networking tools. Treat matches as leads to review.")


if __name__ == "__main__":
    main()
