""" severity.py
Assigns severity scores to detected file changes.

The module loads severity rules from an external YAML configuration file.
Each file receives a base severity according to its path. The score is
then adjusted using modifiers associated with the detected change type
and metadata anomalies.

This allows investigators to customise severity rules without modifying
the Python source code.
"""

import fnmatch
import yaml


# Default rules are used when the configuration file does not specify
# particular sections.
DEFAULT_RULES = {
    "severity_levels": {
        "critical": 10,
        "high": 8,
        "medium": 5,
        "low": 2,
        "informational": 1
    },

    "path_rules": [
        {"pattern": "etc/shadow", "severity": "critical"},
        {"pattern": "etc/sudoers*", "severity": "critical"},
        {"pattern": "etc/ssh/*", "severity": "high"},
        {"pattern": "etc/hosts", "severity": "medium"}
    ],

    "change_modifiers": {
        "modified": 2,
        "added": 2,
        "deleted": 2,
        "renamed": 1,
        "metadata_changed": 2,

        "SUID_ADDED": 5,
        "SGID_ADDED": 4,
        "OWNERSHIP_CHANGED": 3,
        "INODE_CHANGED": 2,
        "TIMESTAMP_ROLLBACK": 3,
        "MTIME_UNCHANGED_ON_MODIFY": 3,
        "FUTURE_TIMESTAMP": 2
    }
}


def load_rules(path):
    """Load severity rules from an external YAML configuration file.

    Args:
        path: Path to the YAML configuration file.

    Returns:
        A dictionary containing severity levels, path rules
        and change modifiers.

    If the configuration file is missing or some sections are omitted,
    the corresponding default rules are used.
    """
    try:
        with open(path, "r") as f:
            rules = yaml.safe_load(f) or {}

    except FileNotFoundError:
        rules = {}

    # Fill in missing configuration sections with default values.
    for key, value in DEFAULT_RULES.items():
        rules.setdefault(key, value)

    return rules


def calculate_severity(change, anomalies, rules):
    """Calculate the severity score of a detected file change.

    Args:
        change: Dictionary describing a detected file change.
        anomalies: List of metadata anomalies detected for the file.
        rules: Configuration dictionary loaded from the YAML file.

    Returns:
        A dictionary containing the final numerical score and
        its corresponding severity category.

    The score is calculated by adding the file's base severity
    to the modifiers associated with its change type and anomalies.
    The final score is limited to the range 1-10.
    """
    levels = rules["severity_levels"]
    modifiers = rules["change_modifiers"]

    path = change["path"]

    # Files without a matching path rule receive low base severity.
    base = levels.get("low", 2)

    # Find the first matching path rule and assign its base severity.
    for rule in rules["path_rules"]:
        if fnmatch.fnmatch(path, rule["pattern"]):
            base = levels.get(rule["severity"], base)
            break

    score = base

    # Increase severity according to the type of detected change.
    score += modifiers.get(change["type"], 0)

    # Apply additional modifiers for detected metadata anomalies.
    for anomaly in anomalies:
        if anomaly["path"] == path:
            score += modifiers.get(anomaly["type"], 0)

    # Keep the final score within the defined 1-10 range.
    score = min(10, max(1, score))

    # Convert the numerical score into a readable severity category.
    if score >= 9:
        category = "CRITICAL"
    elif score >= 7:
        category = "HIGH"
    elif score >= 4:
        category = "MEDIUM"
    else:
        category = "LOW"

    return {
        "score": score,
        "category": category
    }
