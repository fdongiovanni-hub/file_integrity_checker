#!/usr/bin/env python3
"""simulate_attack.py - applies known changes to the test directory.

Because WE make every change, we know the expected result: this is the
"ground truth" we will compare the tool against later.
Usage: python scenario/simulate_attack.py testdir
"""
import os
import sys

root = sys.argv[1] if len(sys.argv) > 1 else "testdir"


def p(rel):
    """Build the full path of a file inside the test directory."""
    return os.path.join(root, rel)


# 1. MODIFIED (malicious): append a backdoor line to a cron file.
with open(p("etc/cron.d/backup"), "a") as f:
    f.write("* * * * * root /tmp/.hidden/backdoor.sh\n")

# 2. MODIFIED (normal): small admin edit in /etc/hosts.
with open(p("etc/hosts"), "a") as f:
    f.write("10.0.0.9 newserver.example.test\n")

# 3. ADDED (malicious): a new sudoers drop-in file.
os.makedirs(p("etc/sudoers.d"), exist_ok=True)
with open(p("etc/sudoers.d/evil"), "w") as f:
    f.write("mallory ALL=(ALL) NOPASSWD:ALL\n")

# 4. RENAMED: move .bashrc to a new name (same content).
os.rename(p("home/alice/.bashrc"), p("home/alice/.bashrc.old"))

# 5. DELETED: remove the web page.
os.remove(p("var/www/html/index.html"))

# 6. METADATA: give a file the SUID bit (permission 4755).
os.chmod(p("etc/ssh/sshd_config"), 0o4755)

print("Attack simulated.")
