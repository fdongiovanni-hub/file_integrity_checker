"""storage.py - saves snapshots in SQLite (light and built into Python) and signs them with HMAC.
Why sign? If an attacker edits the baseline in the database to hide their changes, the signature will no longer match and we refuse to use it.
"""
import hmac
import hashlib
import json
import sqlite3
import time

# The 10 columns we store for every file (same names as in the collector).
FIELDS = ["path", "sha256", "tlsh", "size", "mode", "uid", "gid",
          "inode", "mtime", "ctime"]


class TamperError(Exception):
    """Raised when a stored snapshot does not match its signature."""


def _connect(db_path):
    """Open the database and create the tables if they do not exist yet."""
    conn = sqlite3.connect(db_path)
    conn.execute("""CREATE TABLE IF NOT EXISTS snapshots (
        id INTEGER PRIMARY KEY, label TEXT UNIQUE, created REAL,
        root TEXT, hmac TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS files (
        snapshot_id INTEGER, path TEXT, sha256 TEXT, tlsh TEXT, size INTEGER,
        mode INTEGER, uid INTEGER, gid INTEGER, inode INTEGER,
        mtime REAL, ctime REAL)""")
    return conn


def _sign(records, key):
    """Compute the HMAC-SHA256 of all records.

    We turn the records into a JSON text in a fixed order (sorted by path) so
    the same data always produces exactly the same bytes, then sign it.
    """
    ordered = [[r[f] for f in FIELDS] for _, r in sorted(records.items())]
    payload = json.dumps(ordered).encode() #converted into bytes to make the function work
    return hmac.new(key.encode(), payload, hashlib.sha256).hexdigest()


def save_snapshot(db_path, label, root, records, key):
    conn = _connect(db_path)
    cur = conn.execute(
        "INSERT INTO snapshots (label, created, root, hmac) VALUES (?,?,?,?)",
        (label, time.time(), root, _sign(records, key)))
    snap_id = cur.lastrowid
    conn.executemany(
        "INSERT INTO files VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        [(snap_id, *[r[f] for f in FIELDS]) for r in records.values()])
    conn.commit()
    conn.close()


def load_snapshot(db_path, label, key):
    """Load a snapshot and verify its signature. Returns {path: record}."""
    conn = _connect(db_path)
    row = conn.execute("SELECT id, hmac FROM snapshots WHERE label=?",
                       (label,)).fetchone()
    if row is None:
        raise KeyError(f"snapshot '{label}' not found")
    snap_id, stored_hmac = row

    rows = conn.execute("SELECT " + ",".join(FIELDS) +
                        " FROM files WHERE snapshot_id=?", (snap_id,))
    records = {r[0]: dict(zip(FIELDS, r)) for r in rows}
    conn.close()

    # compare_digest avoids timing leaks when comparing signatures.
    if not hmac.compare_digest(_sign(records, key), stored_hmac):
        raise TamperError(f"snapshot '{label}' FAILED signature check "
                          "(wrong key or database modified)")
    return records
