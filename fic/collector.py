"""collector.py - walks a directory and collects facts about every file.

For each file we record: SHA-256, TLSH digest, size, permissions, owner,
inode and timestamps. Nothing is compared here: only observe.
"""
import fnmatch
import hashlib
import os
import stat

# TLSH is optional: if the library is missing we still work with SHA-256 only.
try:
    import tlsh
except ImportError:
    tlsh = None


def sha256_of(path):
    """Return the SHA-256 of a file as a hex string.

    We read in 64 KB chunks so a huge file never has to fit in memory.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tlsh_of(path):
    """Return the TLSH fuzzy digest, or "" if it cannot be computed.

    TLSH needs a minimum amount of data (about 50 bytes) with enough variety.
    Very small or very repetitive files give no digest: in that case we return
    "" and the comparer will fall back to SHA-256 only.
    """
    if tlsh is None:
        return ""
    with open(path, "rb") as f:
        data = f.read()
    try:
        digest = tlsh.hash(data)
    except ValueError:
        return ""
    return "" if digest in ("", "TNULL") else digest


def is_excluded(rel_path, patterns):
    """True if the relative path matches any of the --exclude patterns."""
    return any(fnmatch.fnmatch(rel_path, p) for p in patterns)


def scan_directory(root, excludes=(), max_depth=None):
    """
    Scan `root` and return a dict {relative_path: record}.
    `max_depth` limits how deep we go (None = unlimited).
    """
    root = os.path.abspath(root)
    records = {}

    for dirpath, dirnames, filenames in os.walk(root):
        # Depth of the current directory relative to root (root itself = 0).
        rel_dir = os.path.relpath(dirpath, root)
        depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1

        # Stop descending if we reached the maximum depth.
        if max_depth is not None and depth >= max_depth:
            dirnames[:] = []

        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if is_excluded(rel, excludes):
                continue

            # lstat() does NOT follow symlinks, so we describe the link
            # itself and never read a file outside the monitored directory.
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode):
                continue  # skip symlinks, sockets, devices...

            records[rel] = {
                "path": rel,
                "sha256": sha256_of(full),
                "tlsh": tlsh_of(full),
                "size": st.st_size,
                "mode": st.st_mode,    # permission bits, incl. SUID/SGID
                "uid": st.st_uid,      # owner id
                "gid": st.st_gid,      # group id
                "inode": st.st_ino,    # changes when a file is replaced
                "mtime": st.st_mtime,  # last content modification (forgeable)
                "ctime": st.st_ctime,  # last inode change (set by kernel; harder to forge)
                # atime is skipped on purpose: it changes on every read,
                # so it would create noise.
            }
    return records
