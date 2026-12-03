#!/usr/bin/env python3
""" main.py
Command-line entry point of the File Integrity Checker.

The application provides two main commands:

    snapshot: Collect file hashes and metadata and save a signed snapshot.
    compare: Compare two snapshots, detect anomalies, calculate severity
             scores and generate a PDF forensic report.

The command-line interface is implemented using argparse.
"""

import argparse
import sys
import os

from fic import comparer, storage
from fic.collector import scan_directory
from fic.anomaly import detect_anomalies
from fic.severity import load_rules
from fic.reporter import generate_report


# Determine the project directory so the default configuration
# file can be located regardless of the current working directory.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def cmd_snapshot(args):
    """Create and store a signed snapshot of the monitored directory.

    Args:
        args: Parsed command-line arguments containing the directory,
              database, snapshot label, signing key and scan options.

    The directory is scanned and its file records are passed to the
    storage module, which saves them in SQLite and calculates an HMAC
    signature to protect the snapshot against undetected modification.
    """

    if not os.path.isdir(args.root):
        print(f"Error: --root '{args.root}' is not an existing directory.")
        sys.exit(1)

    # Collect hashes and metadata from the monitored directory.
    records = scan_directory(
        args.root,
        args.exclude,
        args.max_depth
    )

    # Store the collected records as a signed snapshot.
    storage.save_snapshot(
        args.db,
        args.label,
        args.root,
        records,
        args.key
    )

    print(f"Snapshot '{args.label}' saved: {len(records)} files.")


def cmd_compare(args):
    """Compare two snapshots and generate a forensic investigation report.

    Args:
        args: Parsed command-line arguments containing the database,
              snapshot labels, signing key, severity rules and PDF path.

    The function verifies both snapshot signatures before comparison.
    It then identifies file changes, detects metadata anomalies,
    calculates severity scores and generates a PDF report.
    """

    # Load both snapshots and verify their HMAC signatures.
    # Comparison is refused if either signature is invalid.
    try:
        old = storage.load_snapshot(
            args.db,
            args.from_label,
            args.key
        )

        new = storage.load_snapshot(
            args.db,
            args.to_label,
            args.key
        )

    except storage.TamperError as e:
        print("!! TAMPERING DETECTED:", e)
        sys.exit(2)

    except KeyError as e:
        print("Snapshot error:", e)
        sys.exit(1)

    # Identify added, deleted, renamed, modified and metadata-changed files.
    changes = comparer.compare(old, new)

    # Analyse detected changes for suspicious metadata modifications.
    anomalies = detect_anomalies(
        changes,
        future_tolerance=args.future_tolerance
    )

    # Load severity rules from the external YAML configuration.
    rules = load_rules(args.rules)

    # Display the comparison results in the terminal.
    print("\nFILE INTEGRITY ANALYSIS")
    print("=" * 55)

    for change in changes:
        print(f"{change['type'].upper():20} {change['path']}")

    if not changes:
        print("No changes detected.")

    # Display detected metadata anomalies.
    print("\nMETADATA ANOMALIES")
    print("=" * 55)

    for anomaly in anomalies:
        print(f"{anomaly['type']:25} {anomaly['path']}")

    if not anomalies:
        print("No anomalies detected.")

    # Generate the visual PDF report containing the investigation results.
    if args.pdf:
        output = generate_report(
            changes,
            anomalies,
            rules,
            args.pdf,
            args.from_label,
            args.to_label,
            "See snapshot database"
        )

        print("\nPDF REPORT GENERATED:")
        print(output)



def build_parser():
    """Create and configure the command-line argument parser.

    Returns:
        An argparse.ArgumentParser containing the snapshot and compare
        commands and their respective arguments.

    Each subcommand is connected to its corresponding function through
    set_defaults(func=...), allowing the application to execute the
    appropriate operation after parsing the arguments.
    """

    parser = argparse.ArgumentParser(
        description="Severity-aware File Integrity Checker"
    )

    # Create separate command groups for snapshot and comparison operations.
    sub = parser.add_subparsers(
        dest="command",
        required=True
    )

    # ---------------------------------------------------------
    # SNAPSHOT COMMAND
    # ---------------------------------------------------------

    snapshot = sub.add_parser(
        "snapshot",
        help="Create a signed directory snapshot"
    )

    snapshot.add_argument(
        "--root",
        required=True,
        help="Directory to monitor"
    )

    snapshot.add_argument(
        "--db",
        required=True,
        help="SQLite snapshot database"
    )

    snapshot.add_argument(
        "--label",
        required=True,
        help="Unique name identifying the snapshot"
    )

    snapshot.add_argument(
        "--key",
        required=True,
        help="Secret key used to sign the snapshot"
    )

    snapshot.add_argument(
        "--exclude",
        nargs="*",
        default=[],
        help="File patterns to exclude from scanning"
    )

    snapshot.add_argument(
        "--max-depth",
        type=int,
        default=None,
        help="Maximum directory scanning depth"
    )

    # Connect the snapshot command to its implementation.
    snapshot.set_defaults(func=cmd_snapshot)

    # ---------------------------------------------------------
    # COMPARE COMMAND
    # ---------------------------------------------------------

    compare = sub.add_parser(
        "compare",
        help="Compare two signed snapshots"
    )

    compare.add_argument(
        "--db",
        required=True,
        help="SQLite snapshot database"
    )

    compare.add_argument(
        "--from",
        dest="from_label",
        required=True,
        help="Name of the older snapshot"
    )

    compare.add_argument(
        "--to",
        dest="to_label",
        required=True,
        help="Name of the newer snapshot"
    )

    compare.add_argument(
        "--key",
        required=True,
        help="Secret key used to verify snapshot signatures"
    )

    compare.add_argument(
        "--rules",
        default=os.path.join(
            BASE_DIR,
            "config",
            "severity_rules.yaml"
        ),
        help="Path to the YAML severity configuration file"
    )

    compare.add_argument(
        "--pdf",
        default="forensic_report.pdf",
        help="Destination path for the generated PDF report"
    )

    compare.add_argument(
        "--future-tolerance",
        type=int,
        default=300,
        help="Allowed future timestamp deviation in seconds"
    )

    # Connect the compare command to its implementation.
    compare.set_defaults(func=cmd_compare)

    return parser


if __name__ == "__main__":

    # Parse the arguments supplied by the user.
    parser = build_parser()
    args = parser.parse_args()

    # Execute the function associated with the selected command.
    args.func(args)
