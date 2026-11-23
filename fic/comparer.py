"""comparer.py - compares two snapshots and lists what changed.

Change types: added, deleted, renamed, modified, metadata_changed

For 'modified' files we also compute the TLSH distance: 0 = identical,
a small number = small edit, a big number = very different content.
"""
try:
    import tlsh
except ImportError:
    tlsh = None


def tlsh_distance(old_digest, new_digest):
    """TLSH distance between two digests, or None if one is missing."""
    if tlsh is None or not old_digest or not new_digest:
        return None
    return tlsh.diff(old_digest, new_digest)


def compare(old, new):
    """Compare two snapshots (dicts {path: record}). Returns a list of dicts."""
    changes = []
    old_paths, new_paths = set(old), set(new)

    #paths that exist in both snapshots: modified or only metadata changed?
    for path in sorted(old_paths & new_paths):
        o, n = old[path], new[path]
        if o["sha256"] != n["sha256"]:
            changes.append({
                "type": "modified", "path": path,
                "distance": tlsh_distance(o["tlsh"], n["tlsh"]),
                "old": o, "new": n})
        elif (o["mode"], o["uid"], o["gid"]) != (n["mode"], n["uid"], n["gid"]):
            # Same content, but permissions or owner changed.
            changes.append({"type": "metadata_changed", "path": path,
                            "distance": None, "old": o, "new": n})

    # Paths only on one side are candidates for added/deleted/renamed.
    deleted = {p: old[p] for p in old_paths - new_paths}
    added = {p: new[p] for p in new_paths - old_paths}

    # Rename = a deleted file and an added file with identical content.
    deleted_by_hash = {r["sha256"]: p for p, r in deleted.items()}
    for path in sorted(list(added)):
        match = deleted_by_hash.get(added[path]["sha256"])
        if match is not None and match in deleted:
            changes.append({"type": "renamed", "path": path,
                            "old_path": match, "distance": 0,
                            "old": deleted.pop(match), "new": added.pop(path)})

    for path, r in sorted(deleted.items()):
        changes.append({"type": "deleted", "path": path, "distance": None,
                        "old": r, "new": None})
    for path, r in sorted(added.items()):
        changes.append({"type": "added", "path": path, "distance": None,
                        "old": None, "new": r})
    return changes
