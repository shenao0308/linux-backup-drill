# linux-backup-drill

**English** | [简体中文](README.zh-CN.md)

![CI](https://github.com/shenao0308/linux-backup-drill/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12%20stdlib%20only-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Zero-private-key-in-cloud 3-2-1 encrypted Linux backup and isolated automated restore-drill toolkit.**

A production-tested toolkit that upgrades brittle single-host cron tarballs into an encrypted, multi-cloud 3-2-1 backup pipeline with least-privilege `rrsync` transport, decoupled cross-cloud retry/observability, and an isolated Docker restore drill that measures real **RTO / RPO** against disposable PostgreSQL and SQLite databases.

> All hostnames, IP addresses, paths, and identifiers in this repository are sanitized (RFC 5737 documentation ranges). Zero secrets, keys, or personal data are stored in Git history.

---

## Why Build This? (5 Real Production Risks Fixed)

| # | Legacy Anti-Pattern | Failure Mode | Fix in This Repo |
| :---: | :--- | :--- | :--- |
| 1 | `tar ... 2>/dev/null \|\| true` | Silent truncation still reports success and overwrites valid archives | `tar_strict()` accepts GNU `tar` `0`/`1`, fails fast on `>= 2` |
| 2 | Copying live SQLite files with `tar` | Torn WAL snapshots and silent database corruption | Online `sqlite3.Connection.backup()` + `PRAGMA integrity_check` and `pg_dump -Fc` + `pg_restore --list` |
| 3 | Plaintext archives with `.env` & keys | Disk/host compromise exposes all secrets | GPG asymmetric encryption using **public key only** on all cloud nodes |
| 4 | Single-host / same-region backup | Host or region disaster wipes primary and backups together | Same-cloud cross-AZ replica + cross-cloud cross-region replica + offline cold copy |
| 5 | No monitoring or restore proof | "Schrödinger's backup" discovered only during an outage | Atomic Prometheus textfile metrics + isolated Docker restore drill with live DB import |

---

## 3-2-1 Architecture

```mermaid
flowchart LR
    subgraph Primary["Primary Node (Cloud A, Region 1, AZ-1)"]
        DB["Consistent Hot Backups\nPostgreSQL (pg_dump -Fc)\nSQLite backup() API\nCritical Volumes & Configs"]
        MAN["manifest.json\n(size + SHA256 per file)"]
        GPG["GPG Public-Key Encrypt\n(no private key on host)"]
        PROM["Atomic textfile metrics\nbackup.prom"]
        DB --> MAN --> GPG --> PROM
    end

    subgraph Replica2["Replica 2 (Cloud A, Region 1, AZ-2)"]
        WO2["backup-rx: rrsync -wo -no-del\nAutonomous 14-day prune cron"]
    end

    subgraph Replica3["Replica 3 (Cloud B, Cross-Region)"]
        WO3["backup-rx: rrsync -wo -no-del\nAutonomous 14-day prune cron"]
    end

    subgraph Offline["Isolated Drill Host (Offline Physical Media)"]
        KEY["GPG Private Key\n(offline ACL only)"]
        COLD["Offline Cold Copies\n(keep latest N archives)"]
        DRILL["Isolated Docker Drill\nSHA256 -> GPG decrypt -> manifest\nSQLite check + disposable PG import"]
        RPT["JSON / Markdown Report\n(real RTO / RPO + cleanup proof)"]
        KEY --> DRILL
        COLD --> DRILL --> RPT
    end

    GPG -->|"rsync over SSH\n(pinned host key, required)"| WO2
    GPG -->|"rsync over SSH\n(decoupled timeout/retry)"| WO3
    WO3 -->|"Dedicated RO key\n(rrsync -ro)"| COLD
```

---

## Isolated Restore Drill Workflow

```mermaid
flowchart TD
    A["Pull latest ciphertext via rrsync -ro\n(or load local archive / --mock)"] --> B["Verify outer .sha256"]
    B --> C["Decrypt in tmp 0700 workspace\nwith offline GPG private key"]
    C --> D["Safe tar extract\n(blocks .., absolute paths, symlinks)"]
    D --> E["Verify manifest.json\n(every file byte size + SHA256)"]
    E --> F["SQLite PRAGMA integrity_check\n+ table/row counts"]
    E --> G["Disposable Postgres container\n(--internal network) pg_restore + table counts"]
    F --> H["Record RTO / RPO\nand render JSON + Markdown report"]
    G --> H
    H --> I["finally: wipe temp plaintext,\nremove temp PG container & network"]
```

---

## Key Design Decisions

- **Zero private keys in the cloud**: Primary, cross-AZ, and cross-cloud servers never hold the GPG private key. Compromising any (or all) cloud hosts cannot decrypt historical archives.
- **Separated write-only & read-only SSH keys**: Push keys use `restrict,command="/usr/bin/rrsync -wo -no-del <DIR>"` (append-only, no read, no delete, no shell). Drill pull keys use a completely separate keypair with `restrict,command="/usr/bin/rrsync -ro <DIR>"` (read-only, no write, no delete, no shell).
- **Autonomous receiver-side retention**: Because pushers cannot delete remote files, each receiver runs its own `backup-rx` cron job to prune archives older than 14 days.
- **Decoupled cross-cloud transport**: Cross-continent links fluctuate; replica 3 runs with independent timeout, retries (`--partial`), and Prometheus metrics (`backup_cross_cloud_push_success`, `backup_cross_cloud_last_success_timestamp_seconds`) so transient WAN jitter never blocks the required cross-AZ replica.
- **Pure Python 3 stdlib verifier**: `scripts/restore_drill.py` has zero third-party runtime dependencies, making audits and minimal Alpine container builds effortless.
- **Safe extraction & guaranteed cleanup**: Rejects `..`, absolute paths, symlinks, hardlinks, and device nodes in tar archives and `manifest.json`; wipes all decrypted plaintext in a `finally` block regardless of success or failure.

---

## Measured Production Results (Sanitized)

Measured on a real `~183.5 MiB` (`192,464,743` bytes) encrypted archive containing 1 PostgreSQL custom dump, 2 SQLite hot backups, critical Docker state volumes, and host/service configs:

| Stage / Metric | Measured Result |
| :--- | :--- |
| Local dump + hot backup + manifest + GPG encrypt | **19 s** (`192,464,743` bytes) |
| Replica 2 push (same-cloud cross-AZ) | **8 s** (`22.6 MB/s`) |
| Replica 3 push (cross-cloud, trans-Pacific) | **185 s** (`1.04 MB/s`) |
| Full `backup.sh` wall-clock runtime | **212 s** (`exit_code=0`, staging dir empty) |
| Domestic read-only pull (Replica 3 -> offline drill host) | **559 s** (`344 KB/s`, ~6x faster than direct overseas pull at ~60 KB/s) |
| **Drill RTO (decrypt + verify + live PG/SQLite restore)** | **`7.72 s`** (end-to-end incl. domestic pull: **`~9m 27s`**) |
| **Drill RPO (age of verified snapshot)** | **`1,243 s` (`0.35 h`)**; daily cron worst-case RPO: **`24 h`** |
| Outer SHA256 & inner `manifest.json` | `OK` (`7/7` files verified) |
| PostgreSQL live import (disposable PG 15 container) | `ok` (`889` TOC entries, `93` public tables, `35` non-empty) |
| SQLite #1 `PRAGMA integrity_check` | `ok` (`25` tables, `20.8 MiB`) |
| SQLite #2 `PRAGMA integrity_check` | `ok` (`9` tables, `784 KiB`) |
| Plaintext & disposable container cleanup | Verified (`plaintext_cleaned: true`, temp PG/network removed) |

---

## 12-Cell Security Negative-Test Matrix

Every restricted credential was actively attacked in validation tests:

| Target & Credential | Shell (`ssh id`) | Read / Pull | Write / Push | Delete (`rsync` prune flag) |
| :--- | :---: | :---: | :---: | :---: |
| Cross-AZ receiver — push key (`-wo -no-del`) | Rejected (`rc=1`) | Rejected (`rc=12`) | Allowed | Rejected (`rc=12`) |
| Cross-AZ receiver — drill key (`-ro`) | Rejected (`rc=1`) | Allowed | Rejected (`rc=12`) | Rejected (`rc=12`) |
| Cross-cloud receiver — push key (`-wo -no-del`) | Rejected (`rc=1`) | Rejected (`rc=12`) | Allowed | Rejected (`rc=12`) |
| Cross-cloud receiver — drill key (`-ro`) | Rejected (`rc=1`) | Allowed | Rejected (`rc=12`) | Rejected (`rc=12`) |

Additionally, **all 3 cloud nodes were verified to hold zero GPG private keys** (decryption fails on Primary & Cross-AZ; `gpg` is not even installed on Cross-Cloud).

---

## Repository Layout

```text
linux-backup-drill/
├── .github/workflows/ci.yml      # bash -n, shellcheck, unit tests, mock restore drill
├── config/
│   ├── backup.conf.example       # non-secret runtime config template
│   ├── backup-rx-prune.cron      # autonomous 14-day receiver pruning cron
│   └── prometheus-alerts.yml     # cross-AZ (26h) & cross-cloud (50h) alert rules
├── docker/
│   └── Dockerfile.drill          # minimal Alpine verifier image (gnupg, rsync, pg15-client, sqlite)
├── scripts/
│   ├── backup.sh                 # v2.1 3-2-1 encrypted backup + Prometheus metrics + optional S3/R2 hook
│   ├── setup-receiver.sh         # idempotent backup-rx setup (rrsync -wo -no-del + optional -ro)
│   ├── restore_drill.py          # stdlib-only verifier & RTO/RPO reporter (--mock / --archive / --pull-ro)
│   └── restore-drill.sh          # isolated Docker wrapper with disposable Postgres container
└── tests/
    ├── test_restore_drill.py     # integrity, tamper, traversal, RPO, cold-retention, mock E2E tests
    └── test_backup_metrics.py    # script safety contracts, bash -n, alerts coverage, secret guard
```

---

## Quick Start

### 1. Run Unit Tests & Secret-Free Mock Drill (Local or CI)

```bash
python -m unittest discover -s tests -v
python scripts/restore_drill.py --mock \
  --report-json /tmp/mock-report.json \
  --report-md /tmp/mock-report.md
```

### 2. Provision a Restricted Receiver Node

```bash
sudo bash scripts/setup-receiver.sh \
  --user backup-rx \
  --dir /srv/backups/primary-node \
  --push-pubkey /path/to/push.pub \
  --ro-pubkey /path/to/drill-ro.pub \
  --retain-days 14
```

### 3. Configure & Run Primary 3-2-1 Backup

```bash
sudo cp config/backup.conf.example /etc/server-backup/backup.conf
# Edit endpoints, key paths, DB container/paths, and pinned known_hosts
sudo bash scripts/backup.sh
```

### 4. Run an Isolated Restore Drill with Disposable PostgreSQL

```bash
bash scripts/restore-drill.sh --archive \
  /path/to/cold-backups/primary-node-YYYYMMDDTHHMMSSZ.tar.gpg \
  /path/to/offline/backup-gpg-private.asc \
  --report-json /path/to/report.json \
  --report-md /path/to/report.md
```

### 5. Prometheus Metrics Exported (`backup.prom`)

- `backup_last_run_timestamp_seconds` / `backup_last_success_timestamp_seconds`
- `backup_last_duration_seconds` / `backup_last_size_bytes` / `backup_exit_code`
- `backup_offsite_push_success` / `backup_offsite_duration_seconds`
- `backup_cross_cloud_push_success` / `backup_cross_cloud_duration_seconds` / `backup_cross_cloud_last_success_timestamp_seconds`

See [config/prometheus-alerts.yml](config/prometheus-alerts.yml) for ready-to-use alert rules (cross-AZ > 26h `critical`, cross-cloud > 50h `warning`).

---

## Real Troubleshooting Lessons

1. **`/usr/sbin/nologin` blocks `authorized_keys` forced commands**: `sshd` invokes `command="..."` via the user's login shell. Solution: set shell to `/bin/sh` while enforcing `restrict,command="/usr/bin/rrsync ..."` and locking the password (`passwd -l`).
2. **`rrsync` rejects `--protect-args` (`-s`) by default**: On Ubuntu 22.04+ and Debian 13, `-s` is disabled server-side. Solution: use strict ASCII archive names and omit `-s`.
3. **`ssh` / `rsync` inside `bash -s` consumes stdin**: Without `-n` or `</dev/null`, nested SSH calls swallow the remaining piped script. Solution: always pass `-n` or `</dev/null` in non-interactive scripts.
4. **Process substitution `--pwfile=<(...)` fails under `su-exec`**: Dropping root privileges prevents reading parent fd pipes. Solution: write a `400` file owned by `postgres`, pass it to `initdb`, and remove it immediately.
5. **Windows bind-mounted SSH keys appear as `0777`**: OpenSSH refuses world-readable private keys. Solution: copy mounted read-only keys to `/tmp` with `chmod 600` inside the ephemeral drill container.
6. **Overseas direct pull vs domestic replica**: Pulling `183.5 MiB` directly from an overseas backup node averaged ~60 KB/s (~53 min), whereas pulling from the domestic cross-cloud replica averaged ~344 KB/s (~9.3 min).

---

## Honest Limitations & Next Steps

- **Passphrase on offline GPG private key**: Currently protected by local OS ACL; adding a strong passphrase and storing an extra offline backup (USB / password manager) is recommended.
- **Object storage immutability (optional)**: `scripts/backup.sh` includes an optional `rclone` hook (`S3_ENABLED=1`) for S3 / Cloudflare R2 buckets with object lock.
- **Host firewall hardening on replica nodes**: Receiver host baseline hardening (UFW / kernel patching) is tracked separately in the companion Ansible baseline project.

---

## License

[MIT](LICENSE)
