""" comparer.py
Compares two snapshots and lists what changed.

Change types:
    - added
    - deleted
    - renamed
    - modified
    - metadata_changed

For modified files, TLSH distance is calculated when possible:
0 = identical, a small value = similar content,
a large value = significantly different content.
"""

# TLSH is optional. If the library is unavailable, comparison
# still works using SHA-256.
try:
    import tlsh
except ImportError:
    tlsh = None


def tlsh_distance(old_digest, new_digest):
    """Calculate the TLSH distance between two file digests.

    Args:
        old_digest: TLSH digest from the older snapshot.
        new_digest: TLSH digest from the newer snapshot.

    Returns:
        An integer representing the TLSH distance, or None
        if TLSH is unavailable or either digest is missing.
    """
    if tlsh is None or not old_digest or not new_digest:
        return None

    return tlsh.diff(old_digest, new_digest)


def compare(old, new):
    """Compare two snapshots and identify file changes.

    Args:
        old: Dictionary containing records from the older snapshot.
        new: Dictionary containing records from the newer snapshot.

    Returns:
        A list of dictionaries describing detected changes.

    Files are classified as modified when their SHA-256 hashes differ.
    Metadata changes are detected when the content is identical but
    permissions, ownership, inode or timestamps have changed.

    Renames are identified by matching SHA-256 hashes between
    deleted and added files.
    """
    changes = []

    old_paths = set(old)
    new_paths = set(new)

    # Metadata attributes monitored for changes between snapshots.
    tracked_fields = ("mode", "uid", "gid", "inode", "mtime", "ctime")

    # Compare files that exist in both snapshots.
    for path in sorted(old_paths & new_paths):
        o = old[path]
        n = new[path]

        # Different SHA-256 hashes indicate a content modification.
        if o["sha256"] != n["sha256"]:
            changes.append({
                "type": "modified",
                "path": path,
                "distance": tlsh_distance(o["tlsh"], n["tlsh"]),
                "old": o,
                "new": n
            })

        # If content is identical, check for metadata modifications.
        elif any(
            o[field] != n[field]
            for field in tracked_fields
        ):
            changes.append({
                "type": "metadata_changed",
                "path": path,
                "distance": None,
                "old": o,
                "new": n
            })

    # Identify files that disappeared or appeared between snapshots.
    deleted = {
        p: old[p] for p in old_paths - new_paths
    }

    added = {
        p: new[p] for p in new_paths - old_paths
    }

    # A file with an identical SHA-256 hash in both groups is
    # considered a rename rather than a separate deletion and addition.
    # Multiple candidates are stored to avoid overwriting identical hashes.
    deleted_by_hash = {}

    for path, record in deleted.items():
        deleted_by_hash.setdefault(record["sha256"], []).append(path)

    for path in sorted(list(added)):
        digest = added[path]["sha256"]
        candidates = deleted_by_hash.get(digest, [])

        match = next(
            (p for p in candidates if p in deleted),
            None
        )

        if match is not None:
            changes.append({
                "type": "renamed",
                "path": path,
                "old_path": match,
                "distance": 0,
                "old": deleted.pop(match),
                "new": added.pop(path)
            })

    # Remaining deleted files are reported separately.
    for path, record in sorted(deleted.items()):
        changes.append({
            "type": "deleted",
            "path": path,
            "distance": None,
            "old": record,
            "new": None
        })

    # Remaining added files are reported separately.
    for path, record in sorted(added.items()):
        changes.append({
            "type": "added",
            "path": path,
            "distance": None,
            "old": None,
            "new": record
        })

    return changes
