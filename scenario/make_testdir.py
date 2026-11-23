#!/usr/bin/env python3
"""make_testdir.py - builds a fake Linux-like directory with sanitized configs.

Usage: python scenario/make_testdir.py testdir
All values are fictional. Files are padded with extra lines so they are
big and varied enough for TLSH to produce a digest.
"""
import os
import random
import sys

WORDS = ["cache", "timeout", "retry", "buffer", "listen", "worker", "limit",
         "log", "path", "mode", "level", "pool", "queue", "host", "port"]


def filler(seed, lines=40):
    """Deterministic pseudo-random config lines (same seed = same text)."""
    rng = random.Random(seed)
    return "".join(
        f"# {rng.choice(WORDS)}_{rng.randint(1, 99)} = "
        f"{rng.choice(WORDS)}:{rng.randint(100, 9999)}\n" for _ in range(lines))


FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
                  "alice:x:1000:1000:Alice Test:/home/alice:/bin/bash\n"
                  "bob:x:1001:1001:Bob Test:/home/bob:/bin/bash\n" + filler(1),
    "etc/ssh/sshd_config": "Port 22\nPermitRootLogin no\n"
                           "PasswordAuthentication no\n" + filler(2),
    "etc/sudoers": "root ALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n" + filler(3),
    "etc/cron.d/backup": "0 2 * * * root /usr/local/bin/backup.sh\n" + filler(4),
    "etc/hosts": "127.0.0.1 localhost\n10.0.0.5 server.example.test\n" + filler(5),
    "var/www/html/index.html": "<html><body><h1>Test site</h1></body></html>\n"
                               + filler(6),
    "home/alice/.bashrc": "alias ll='ls -l'\nexport EDITOR=nano\n" + filler(7),
}

if __name__ == "__main__":
    root = sys.argv[1] if len(sys.argv) > 1 else "testdir"
    for rel, content in FILES.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(content)
    print(f"Test directory created in '{root}' ({len(FILES)} files).")
