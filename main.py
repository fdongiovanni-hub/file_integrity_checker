#!/usr/bin/env python3
"""main.py - command line entry point of the File Integrity Checker.

Usage:
  python main.py snapshot --root DIR --db FILE --label NAME --key SECRET
  python main.py compare  --db FILE --from NAME --to NAME --key SECRET
"""
import argparse
import sys

from fic import comparer, storage
from fic.collector import scan_directory


def cmd_snapshot(args):
    records = scan_directory(args.root, args.exclude, args.max_depth)
    storage.save_snapshot(args.db, args.label, args.root, records, args.key)
    print(f"Snapshot '{args.label}' saved: {len(records)} files.")


def cmd_compare(args):
    try:
        old = storage.load_snapshot(args.db, args.from_label, args.key)
        new = storage.load_snapshot(args.db, args.to_label, args.key)
    except storage.TamperError as e:
        print("!! TAMPERING DETECTED:", e)
        sys.exit(2)

    changes = comparer.compare(old, new)
    if not changes:
        print("No changes.")
    for c in changes:
        extra = ""
        if c["type"] == "renamed":
            extra = f"  (from {c['old_path']})"
        elif c["distance"] is not None:
            extra = f"  (TLSH distance {c['distance']})"
        print(f"{c['type'].upper():17} {c['path']}{extra}")

#set up the allowed terminal commands and options
def build_parser():
    p = argparse.ArgumentParser(description="File Integrity Checker")
    sub = p.add_subparsers(dest="command", required=True)

    # Options for the 'snapshot' command
    s = sub.add_parser("snapshot", help="record the current state of a directory")
    s.add_argument("--root", required=True, help="directory to monitor")
    s.add_argument("--db", required=True, help="snapshot database file")
    s.add_argument("--label", required=True, help="snapshot name, e.g. baseline")
    s.add_argument("--key", required=True, help="secret key used to sign")
    s.add_argument("--exclude", nargs="*", default=[], help="patterns to ignore")
    s.add_argument("--max-depth", type=int, default=None)
    s.set_defaults(func=cmd_snapshot)  # Link this command to the cmd_snapshot function

    # Options for the 'compare' command
    c = sub.add_parser("compare", help="compare two snapshots")
    c.add_argument("--db", required=True)
    c.add_argument("--from", dest="from_label", required=True)  #'from' is already used by Python
    c.add_argument("--to", dest="to_label", required=True)
    c.add_argument("--key", required=True)
    c.set_defaults(func=cmd_compare)  # Link this command to the cmd_compare function
    return p


if __name__ == "__main__":
    parser = build_parser()
    #read what the user typed in the terminal and check if the options are valid
    args = parser.parse_args()
    #run the function (cmd_snapshot or cmd_compare)
    args.func(args)

