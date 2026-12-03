# FILE INTEGRITY CHECKER
### Digital Forensic Analysis – Topic 13

A Python-based digital forensics tool designed to monitor Linux directories and identify potentially suspicious filesystem changes.

The application creates filesystem snapshots containing cryptographic hashes and metadata. By comparing two snapshots, investigators can identify files that have been added, deleted, renamed, modified, or had their metadata changed.

The tool also performs metadata anomaly detection, assigns severity scores using configurable YAML rules, and generates a visual PDF forensic investigation report.

Snapshots are stored in an SQLite database and protected using HMAC-SHA256 signatures to detect unauthorized modifications to stored file records.

---

## 1. FEATURES

### 1.1 Filesystem Snapshot Collection

The collector scans a specified Linux directory and records the following information for each regular file:

- SHA-256 cryptographic hash.
- TLSH fuzzy hash.
- File size.
- Permissions and file mode.
- User ID (UID).
- Group ID (GID).
- Inode number.
- Modification timestamp (mtime).
- Change timestamp (ctime).

Symbolic links, sockets, devices, and other non-regular files are excluded.

SHA-256 is calculated in chunks to avoid loading entire files into memory.

TLSH is optional and provides approximate content similarity measurements between modified files.

### 1.2 Secure Snapshot Storage

Snapshots are stored in an SQLite database.

Each snapshot receives an HMAC-SHA256 signature calculated from its collected file records.

Before a snapshot is used for comparison, its signature is verified.

If verification fails because of an incorrect key or modified file records, the comparison is refused.

### 1.3 File Change Detection

The comparison engine identifies five types of filesystem changes:

| Change | Description |
|---|---|
| ADDED | A new file appears in the monitored directory. |
| DELETED | A previously recorded file disappears. |
| RENAMED | A file appears under a different path with an identical SHA-256 hash. |
| MODIFIED | The SHA-256 hash of an existing file changes. |
| METADATA_CHANGED | File metadata changes while its content remains identical. |

For modified files, TLSH distance is calculated when both fuzzy hashes are available.

A distance of zero indicates identical TLSH digests. Larger distances generally indicate greater content differences.

### 1.4 Metadata Anomaly Detection

The anomaly detection module examines detected changes for potentially suspicious metadata conditions.

Supported indicators include:

| Anomaly | Description |
|---|---|
| SUID_ADDED | A new SUID permission bit is introduced. |
| SGID_ADDED | A new SGID permission bit is introduced. |
| OWNERSHIP_CHANGED | File ownership or group ownership changes. |
| INODE_CHANGED | The inode number changes. |
| TIMESTAMP_ROLLBACK | Modification time is older than in the earlier snapshot. |
| MTIME_UNCHANGED_ON_MODIFY | File content changed but the modification time stayed identical, suggesting the original mtime was restored (timestomping). |
| FUTURE_TIMESTAMP | Modification time exceeds the current system time by the configured tolerance. |

These indicators do not independently prove malicious activity. They identify events that may require further investigation.

### 1.5 Severity Assessment

The severity engine assigns numerical scores to detected file changes.

Severity is calculated using:

- Base severity associated with the file path.
- A modifier associated with the detected change type.
- Additional modifiers associated with metadata anomalies.

The final score is restricted to a range of 1–10.

| Score | Classification |
|---|---|
| 1–3 | LOW |
| 4–6 | MEDIUM |
| 7–8 | HIGH |
| 9–10 | CRITICAL |

Severity rules are loaded from an external YAML configuration file, allowing investigators to customize the assessment without modifying the Python source code.

### 1.6 PDF Forensic Reporting

The application generates a structured PDF investigation report using ReportLab and Matplotlib.

The report contains:

- Investigation date and snapshot information.
- Investigation summary.
- Total number of detected changes.
- Number of detected metadata anomalies.
- Distribution of severity classifications.
- File change distribution chart.
- Severity distribution chart.
- Detailed file analysis table.
- TLSH distances where available.
- Metadata anomaly descriptions.
- Interpretation notes and methodological limitations.

The generated PDF provides an overview of the investigation and helps investigators prioritize files requiring further examination.

---

## 2. REQUIREMENTS

- Linux operating system (tested on Ubuntu).
- Python 3.8 or newer.
- pip and Python virtual environment support.
- Required Python libraries listed in `requirements.txt`.

The following system packages may be required to build the TLSH dependency:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential cmake
```

**Important:** Avoid monitoring Windows-mounted directories such as `/mnt/c` under WSL when testing Linux-specific permissions and SUID/SGID functionality.

---

## 3. INSTALLATION

Navigate to the project directory.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 -c "import tlsh, yaml, matplotlib, reportlab; print('Installation successful')" # optional
```
The virtual environment must be activated again whenever a new terminal session is opened.

TLSH is optional. If unavailable, the application continues working with SHA-256, but fuzzy similarity distances will not be available.

---

## 4. QUICK DEMONSTRATION

The project includes scripts for generating a synthetic Linux-like filesystem and simulating known file changes.

### Step 1: Generate test data

```bash
python scenario/make_testdir.py testdir
```
This creates a fictional directory structure containing configuration files and other sample data.

### Step 2: Create the baseline snapshot

```bash
python main.py snapshot \
    --root testdir \
    --db s.db \
    --label baseline \
    --key SECRET
```
### Step 3: Simulate filesystem changes

```bash
python scenario/simulate_attack.py testdir
```
### Step 4: Create a second snapshot

```bash
python main.py snapshot \
    --root testdir \
    --db s.db \
    --label day1 \
    --key SECRET
```
### Step 5: Compare snapshots and generate the report

```bash
python main.py compare \
    --db s.db \
    --from baseline \
    --to day1 \
    --key SECRET \
    --pdf forensic_report.pdf
```
The application displays detected changes and metadata anomalies in the terminal.

The PDF report is generated at the specified destination.

To repeat the demonstration from scratch:

```bash
rm -rf testdir s.db forensic_report.pdf
```
Snapshot labels must be unique within the same database.

---

## 5. COMMAND-LINE PARAMETERS

The application provides two commands: `snapshot` and `compare`.

### 5.1 Snapshot Command

```bash
python main.py snapshot \
    --root DIR \
    --db FILE \
    --label NAME \
    --key SECRET \
    [--exclude PATTERN [PATTERN ...]] \
    [--max-depth N]
```
| Parameter | Required | Description |
|---|---|---|
| `--root` | Yes | Directory to monitor. |
| `--db` | Yes | SQLite snapshot database. |
| `--label` | Yes | Unique snapshot identifier. |
| `--key` | Yes | HMAC signing key. |
| `--exclude` | No | File patterns to exclude from scanning. |
| `--max-depth` | No | Maximum directory scanning depth. |

### 5.2 Compare Command

```bash
python main.py compare \
    --db FILE \
    --from NAME \
    --to NAME \
    --key SECRET \
    [--rules FILE] \
    [--pdf FILE] \
    [--future-tolerance SECONDS]
```
| Parameter | Required | Description |
|---|---|---|
| `--db` | Yes | SQLite snapshot database. |
| `--from` | Yes | Older snapshot identifier. |
| `--to` | Yes | Newer snapshot identifier. |
| `--key` | Yes | HMAC verification key. |
| `--rules` | No | Path to YAML severity configuration. |
| `--pdf` | No | Destination of generated PDF report. |
| `--future-tolerance` | No | Allowed future timestamp deviation in seconds. |

Default values:

- `--rules`: `config/severity_rules.yaml`
- `--pdf`: `forensic_report.pdf`
- `--future-tolerance`: `300`

If snapshot signature verification fails, the application displays a tampering warning and exits with code 2.

If a requested snapshot does not exist, the application exits with code 1.

---

## 6. SEVERITY CONFIGURATION

Severity rules are stored in:

`config/severity_rules.yaml`

The configuration contains three main sections:

- `severity_levels`: Numerical values assigned to severity classifications.
- `path_rules`: Patterns defining the base severity of particular files.
- `change_modifiers`: Additional score adjustments for detected changes and anomalies.

The application also contains default rules in `fic/severity.py`.

If the configuration file is missing, the default rules are used.

This design allows investigators to adapt severity assessments to different investigation environments without changing the underlying implementation.

---

## 7. TEST DATA AND SCENARIO

The test dataset is generated by:

`scenario/make_testdir.py`

It creates a synthetic Linux-like filesystem containing directories such as:

```tree
FILE-INTEGRITY-CHECKER/
│
├── main.py
├── requirements.txt
├── README.md
│
├── config/
│   └── severity_rules.yaml
│
├── fic/
│   ├── __init__.py
│   ├── collector.py
│   ├── storage.py
│   ├── comparer.py
│   ├── anomaly.py
│   ├── severity.py
│   └── reporter.py
│
└── scenario/
    ├── make_testdir.py
    └── simulate_attack.py
```
The generated configuration files contain fictional information.

The test data is deterministic, using fixed random seeds. However, filesystem timestamps and inode numbers can differ between executions.

The attack simulation is implemented in:

`scenario/simulate_attack.py`

It applies six predefined changes:

| No. | Simulated event | Expected detection |
|---|---|---|
| 1 | Modification of `etc/cron.d/backup` | MODIFIED |
| 2 | Normal modification of `etc/hosts` | MODIFIED |
| 3 | Creation of `etc/sudoers.d/evil` | ADDED |
| 4 | Rename of `home/alice/.bashrc` | RENAMED |
| 5 | Deletion of `var/www/html/index.html` | DELETED |
| 6 | Introduction of SUID permission on `etc/ssh/sshd_config` | METADATA_CHANGED and SUID_ADDED |

The scenario provides known changes that can be used to evaluate the comparison and anomaly detection functionality.

To modify the test environment, edit the `FILES` dictionary in `make_testdir.py` or the simulation steps in `simulate_attack.py`.

---

## 8. PROJECT ARCHITECTURE

The application consists of the following modules:

| Module | Responsibility |
|---|---|
| `main.py` | Command-line interface and application workflow. |
| `fic/collector.py` | Filesystem scanning, hashing, and metadata collection. |
| `fic/storage.py` | SQLite storage and HMAC signature verification. |
| `fic/comparer.py` | Snapshot comparison and file change identification. |
| `fic/anomaly.py` | Detection of suspicious metadata conditions. |
| `fic/severity.py` | YAML rule loading and severity calculation. |
| `fic/reporter.py` | Generation of visual PDF forensic reports. |

### Processing Workflow

```
                 ┌──────────────────────┐
                 │  MONITORED DIRECTORY │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │   FILE COLLECTOR     │
                 │     collector.py     │
                 └──────────┬───────────┘
                            │
                 Hashes + Metadata
                            │
                            ▼
                 ┌──────────────────────┐
                 │   SNAPSHOT STORAGE   │
                 │      storage.py      │
                 │                      │
                 │       SQLite         │
                 │     HMAC-SHA256      │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │  SIGNATURE CHECK     │
                 │                      │
                 │ Verify snapshots     │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │  SNAPSHOT COMPARER   │
                 │     comparer.py      │
                 │                      │
                 │ Added / Deleted      │
                 │ Renamed / Modified   │
                 │ Metadata Changed     │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │   ANOMALY DETECTOR   │
                 │      anomaly.py      │
                 │                      │
                 │ SUID / SGID          │
                 │ Ownership            │
                 │ Timestamp anomalies  │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │   SEVERITY ENGINE    │
                 │      severity.py     │
                 │                      │
                 │ YAML Rules           │
                 │ Severity Scores      │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │    PDF REPORTER      │
                 │      reporter.py     │
                 │                      │
                 │ Tables and Charts    │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │  FORENSIC PDF REPORT │
                 └──────────────────────┘
```
---

## 9. KNOWN LIMITATIONS

- The tool monitors regular files and does not analyse symbolic links, sockets, devices, or other special filesystem objects.
- Ownership changes may require root privileges to reproduce during testing.
- A renamed and modified file is generally classified as a deletion and an addition because rename identification requires an identical SHA-256 hash.
- TLSH may not produce a digest for very small or repetitive files.
- TLSH processing currently reads the entire file into memory.
- TLSH similarity does not establish whether a modification is malicious.
- Metadata anomaly indicators are heuristic and may generate false positives.
- Newly added files do not have previous metadata for comparison, so some anomalies cannot be established from a baseline.
- HMAC verification protects the stored file records but does not authenticate all snapshot database metadata or prevent complete replacement of the database.
- The secret key is supplied through the command line and may be exposed through shell history or process listings.
- The tool depends on the integrity of the environment in which snapshots are collected. An attacker with sufficient privileges may interfere with the collection process.

The application is intended as an investigative aid rather than a replacement for a complete digital forensic acquisition and analysis framework.

---

## 10. PROJECT DELIVERABLES

The project contains:

- Python source code.
- Synthetic test dataset generator.
- Filesystem change simulation script.
- SQLite snapshot storage.
- YAML severity configuration.
- PDF forensic report generation.

The prototype is designed to run in a Linux environment and provide investigators with a structured approach to filesystem integrity monitoring and change analysis.

---

**Digital Forensic Analysis – Topic 13**  
**Project: File Integrity Checker**
