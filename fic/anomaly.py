""" anomaly.py 
Identifies suspicious metadata changes in monitored files.

The module analyses the results produced by the snapshot
comparer and identifies potentially suspicious events, such as
newly introduced SUID/SGID permissions, ownership changes and
timestamp inconsistencies.

These indicators do not prove malicious activity, but help
investigators identify files that require further examination.
"""

import stat
import time


def detect_anomalies(changes, future_tolerance=300):
    """Analyse detected file changes and identify metadata anomalies.

    Args:
        changes: List of file changes returned by the comparer.
        future_tolerance: Maximum allowed deviation into the future
                        for a file modification timestamp, in seconds.

    Returns:
        A list of dictionaries describing detected anomalies.
        Each anomaly contains the file path, anomaly type and
        corresponding change type.
    """
    anomalies = []

    for change in changes:
        old = change.get("old")
        new = change.get("new")
        path = change["path"]

        # Deleted files have no current metadata to analyse.
        if new is None:
            continue

        flags = []

        if old:
            # Check whether the SUID permission bit was newly introduced.
            old_suid = bool(old["mode"] & stat.S_ISUID)
            new_suid = bool(new["mode"] & stat.S_ISUID)

            if new_suid and not old_suid:
                flags.append("SUID_ADDED")

            # Check whether the SGID permission bit was newly introduced.
            old_sgid = bool(old["mode"] & stat.S_ISGID)
            new_sgid = bool(new["mode"] & stat.S_ISGID)

            if new_sgid and not old_sgid:
                flags.append("SGID_ADDED")

            # Ownership changes may indicate an unexpected modification
            # of the file's user or group ownership.
            if old["uid"] != new["uid"] or old["gid"] != new["gid"]:
                flags.append("OWNERSHIP_CHANGED")

            # A changed inode may indicate that the original file
            # was replaced rather than directly modified.
            if old["inode"] != new["inode"]:
                flags.append("INODE_CHANGED")

            # Normal writes only move mtime forward, so an mtime older
            # than in the earlier snapshot suggests it was set back.
            if new["mtime"] < old["mtime"]:
                flags.append("TIMESTAMP_ROLLBACK")

            # A normal write always updates mtime, so changed content with
            # an identical mtime suggests the original mtime was restored.
            if change["type"] == "modified" and new["mtime"] == old["mtime"]:
                flags.append("MTIME_UNCHANGED_ON_MODIFY")

        # A modification timestamp significantly ahead of the current
        # system time may indicate an incorrectly set or manipulated time.
        if new["mtime"] > time.time() + future_tolerance:
            flags.append("FUTURE_TIMESTAMP")

        # Store each detected anomaly separately so that the severity
        # engine can apply individual modifiers to different anomaly types.
        for flag in flags:
            anomalies.append({
                "path": path,
                "type": flag,
                "change_type": change["type"]
            })

    return anomalies
