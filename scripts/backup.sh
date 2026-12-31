#!/usr/bin/env bash
# Encrypted 3-2-1 backup script template (v2.1, sanitized)
# - Consistent online backups: PostgreSQL (pg_dump -Fc + pg_restore --list),
#   SQLite (sqlite3 online backup() API + PRAGMA integrity_check).
# - GPG asymmetric encryption with public key ONLY (no private key on cloud nodes).
# - Dual restricted write-only rrsync pushes:
#     1) Same-cloud cross-AZ replica (required)
#     2) Cross-cloud cross-region replica (decoupled timeout/retry/metrics)
# - Optional S3/R2 compatible upload via rclone (when S3_ENABLED=1).
# - Atomically writes Prometheus node_exporter textfile metrics.

set -euo pipefail
umask 077

CONF_FILE="${BACKUP_CONF:-/etc/server-backup/backup.conf}"
HOST_LABEL="primary-node"
BACKUP_DIR="/var/backups/daily"
STAGING_BASE="/var/backups/staging"
GPG_HOME="/etc/server-backup/gpg-home"
GPG_FPR_FILE="/etc/server-backup/gpg-recipient.fpr"

OFFSITE_ENABLED="1"
OFFSITE_TARGET="backup-rx@198.51.100.10:/"
OFFSITE_SSH_KEY="/etc/server-backup/id_ed25519_backup"
OFFSITE_KNOWN_HOSTS="/etc/server-backup/known_hosts"
OFFSITE_TIMEOUT_SEC="180"
OFFSITE_RETRIES="2"

CROSS_CLOUD_ENABLED="1"
CROSS_CLOUD_TARGET="backup-rx@203.0.113.20:/"
CROSS_CLOUD_SSH_KEY="/etc/server-backup/id_ed25519_backup_cc"
CROSS_CLOUD_KNOWN_HOSTS="/etc/server-backup/known_hosts_cc"
CROSS_CLOUD_TIMEOUT_SEC="600"
CROSS_CLOUD_RETRIES="2"
CROSS_CLOUD_STRICT="0"

S3_ENABLED="0"
S3_REMOTE=""

LOCAL_RETENTION_DAYS="7"
TEXTFILE_DIR="/var/lib/node_exporter/textfile_collector"
PROM_FILE="${TEXTFILE_DIR}/backup.prom"

PG_CONTAINER=""
PG_USER="postgres"
PG_DB="postgres"
SQLITE_PATHS=()
EXTRA_VOLUME_DIRS=()
BACKUP_PATHS=()

if [[ -f "${CONF_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${CONF_FILE}"
fi

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
START_EPOCH="$(date -u +%s)"
STAGING_DIR="${STAGING_BASE}/${RUN_ID}"
ARCHIVE_NAME="${HOST_LABEL}-${RUN_ID}.tar.gpg"
ARCHIVE_PATH="${BACKUP_DIR}/${ARCHIVE_NAME}"
SHA_PATH="${ARCHIVE_PATH}.sha256"

EXIT_CODE=0
OFFSITE_OK=0
OFFSITE_DURATION=0
CROSS_CLOUD_OK=0
CROSS_CLOUD_DURATION=0
ARCHIVE_SIZE=0

read_prev_metric() {
  local key="$1"
  local val="0"
  if [[ -f "${PROM_FILE}" ]]; then
    val="$(awk -v k="$key" '$1 == k {print $2; exit}' "${PROM_FILE}" 2>/dev/null || echo 0)"
  fi
  echo "${val:-0}"
}

PREV_LAST_SUCCESS="$(read_prev_metric backup_last_success_timestamp_seconds)"
PREV_CROSS_LAST_SUCCESS="$(read_prev_metric backup_cross_cloud_last_success_timestamp_seconds)"

log() {
  echo "[$(date -u +'%Y-%m-%d %H:%M:%S UTC')] $*"
}

write_metrics() {
  local end_epoch duration last_success cross_last_success tmp_prom
  end_epoch="$(date -u +%s)"
  duration=$(( end_epoch - START_EPOCH ))
  if [[ "${EXIT_CODE}" -eq 0 && "${OFFSITE_OK}" -eq 1 && ( "${CROSS_CLOUD_STRICT}" != "1" || "${CROSS_CLOUD_OK}" -eq 1 ) ]]; then
    last_success="${end_epoch}"
  else
    last_success="${PREV_LAST_SUCCESS}"
  fi
  if [[ "${CROSS_CLOUD_OK}" -eq 1 ]]; then
    cross_last_success="${end_epoch}"
  else
    cross_last_success="${PREV_CROSS_LAST_SUCCESS}"
  fi
  mkdir -p "${TEXTFILE_DIR}"
  tmp_prom="${PROM_FILE}.tmp.$$"
  cat > "${tmp_prom}" <<EOF
# HELP backup_last_run_timestamp_seconds Unix timestamp of last backup run completion.
# TYPE backup_last_run_timestamp_seconds gauge
backup_last_run_timestamp_seconds ${end_epoch}
# HELP backup_last_success_timestamp_seconds Unix timestamp of last successful core backup (incl. cross-AZ push).
# TYPE backup_last_success_timestamp_seconds gauge
backup_last_success_timestamp_seconds ${last_success}
# HELP backup_last_duration_seconds Wall-clock duration of last backup run in seconds.
# TYPE backup_last_duration_seconds gauge
backup_last_duration_seconds ${duration}
# HELP backup_last_size_bytes Size in bytes of last encrypted backup archive.
# TYPE backup_last_size_bytes gauge
backup_last_size_bytes ${ARCHIVE_SIZE}
# HELP backup_offsite_push_success Whether last same-cloud cross-AZ push succeeded (1=yes, 0=no).
# TYPE backup_offsite_push_success gauge
backup_offsite_push_success ${OFFSITE_OK}
# HELP backup_offsite_duration_seconds Wall-clock duration of cross-AZ push in seconds.
# TYPE backup_offsite_duration_seconds gauge
backup_offsite_duration_seconds ${OFFSITE_DURATION}
# HELP backup_cross_cloud_push_success Whether last cross-cloud push succeeded (1=yes, 0=no).
# TYPE backup_cross_cloud_push_success gauge
backup_cross_cloud_push_success ${CROSS_CLOUD_OK}
# HELP backup_cross_cloud_duration_seconds Wall-clock duration of cross-cloud push in seconds.
# TYPE backup_cross_cloud_duration_seconds gauge
backup_cross_cloud_duration_seconds ${CROSS_CLOUD_DURATION}
# HELP backup_cross_cloud_last_success_timestamp_seconds Unix timestamp of last successful cross-cloud push.
# TYPE backup_cross_cloud_last_success_timestamp_seconds gauge
backup_cross_cloud_last_success_timestamp_seconds ${cross_last_success}
# HELP backup_exit_code Exit code of last backup run (0=success).
# TYPE backup_exit_code gauge
backup_exit_code ${EXIT_CODE}
EOF
  chmod 644 "${tmp_prom}"
  mv -f "${tmp_prom}" "${PROM_FILE}"
}

cleanup() {
  local rc=$?
  EXIT_CODE="${rc}"
  if [[ -n "${STAGING_DIR:-}" && -d "${STAGING_DIR}" ]]; then
    rm -rf "${STAGING_DIR}"
  fi
  write_metrics || true
  if [[ "${rc}" -ne 0 ]]; then
    log "ERROR: Backup failed with exit code ${rc}"
  fi
}
trap cleanup EXIT

# GNU tar returns 0 (ok) or 1 (live file changed during read); >=2 is fatal.
tar_strict() {
  local rc=0
  tar "$@" || rc=$?
  if [[ "${rc}" -gt 1 ]]; then
    log "ERROR: tar failed with fatal exit code ${rc}"
    return "${rc}"
  elif [[ "${rc}" -eq 1 ]]; then
    log "WARN: tar reported live file changed during read (exit 1, accepted)"
  fi
  return 0
}

sqlite_hot_backup() {
  local src="$1"
  local dst="$2"
  python3 - "$src" "$dst" <<'PY'
import sqlite3, sys
src_path, dst_path = sys.argv[1], sys.argv[2]
src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=30)
dst = sqlite3.connect(dst_path)
try:
    src.backup(dst)
    res = dst.execute("PRAGMA integrity_check;").fetchone()[0]
    if res != "ok":
        raise RuntimeError(f"integrity_check failed: {res}")
finally:
    dst.close()
    src.close()
PY
}

# Restricted write-only rrsync push (avoids disabled flags such as protect-args)
push_with_retry() {
  local label="$1"
  local target="$2"
  local ssh_key="$3"
  local known_hosts="$4"
  local timeout_sec="$5"
  local retries="$6"
  local archive="$7"
  local sha="$8"

  local attempt=1
  local ssh_cmd="ssh -i ${ssh_key} -o UserKnownHostsFile=${known_hosts} -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=3"
  while [[ "${attempt}" -le "${retries}" ]]; do
    log "    [${label}] Attempt ${attempt}/${retries} -> ${target}"
    if timeout "${timeout_sec}" rsync -rtpv --partial --timeout=60 -e "${ssh_cmd}" "${archive}" "${sha}" "${target}" </dev/null; then
      return 0
    fi
    local rc=$?
    log "    WARN: [${label}] Attempt ${attempt} failed (rc=${rc})"
    if [[ "${attempt}" -lt "${retries}" ]]; then
      local sleep_s=$(( attempt * 15 ))
      log "    [${label}] Retrying in ${sleep_s}s..."
      sleep "${sleep_s}"
    fi
    attempt=$(( attempt + 1 ))
  done
  return 1
}

mkdir -p "${BACKUP_DIR}" "${STAGING_DIR}"
chmod 700 "${STAGING_DIR}"

log "Starting encrypted 3-2-1 backup run ${RUN_ID}..."

if [[ ! -s "${GPG_FPR_FILE}" || ! -d "${GPG_HOME}" ]]; then
  log "ERROR: GPG keyring or recipient fingerprint missing (${GPG_HOME}, ${GPG_FPR_FILE})"
  exit 2
fi
GPG_FPR="$(tr -d '[:space:]' < "${GPG_FPR_FILE}")"

# 1. PostgreSQL online dump + TOC readability check
if [[ -n "${PG_CONTAINER}" ]]; then
  log "1/7 Dumping PostgreSQL (${PG_CONTAINER})..."
  docker exec "${PG_CONTAINER}" pg_dump -U "${PG_USER}" -Fc "${PG_DB}" > "${STAGING_DIR}/${PG_DB}-db.dump"
  docker exec -i "${PG_CONTAINER}" pg_restore --list < "${STAGING_DIR}/${PG_DB}-db.dump" >/dev/null
fi

# 2. SQLite online consistent backups + integrity check
if [[ "${#SQLITE_PATHS[@]}" -gt 0 ]]; then
  log "2/7 Hot-backing up ${#SQLITE_PATHS[@]} SQLite database(s)..."
  idx=0
  for db in "${SQLITE_PATHS[@]}"; do
    idx=$(( idx + 1 ))
    if [[ -f "${db}" ]]; then
      sqlite_hot_backup "${db}" "${STAGING_DIR}/sqlite-${idx}.db"
    else
      log "WARN: SQLite path missing, skipped: ${db}"
    fi
  done
fi

# 3. Optional extra volume snapshots
if [[ "${#EXTRA_VOLUME_DIRS[@]}" -gt 0 ]]; then
  log "3/7 Snapshotting extra volume directories..."
  idx=0
  for vdir in "${EXTRA_VOLUME_DIRS[@]}"; do
    idx=$(( idx + 1 ))
    if [[ -d "${vdir}" ]]; then
      tar_strict -czf "${STAGING_DIR}/volume-${idx}.tar.gz" -C "${vdir}" .
    fi
  done
fi

# 4. Host & service config archive
if [[ "${#BACKUP_PATHS[@]}" -gt 0 ]]; then
  log "4/7 Archiving host & service configs..."
  EXISTING_PATHS=()
  for p in "${BACKUP_PATHS[@]}"; do
    if [[ -e "${p}" ]]; then
      EXISTING_PATHS+=("${p}")
    else
      log "WARN: optional path missing: ${p}"
    fi
  done
  if [[ "${#EXISTING_PATHS[@]}" -gt 0 ]]; then
    tar_strict -czf "${STAGING_DIR}/server-assets.tar.gz" \
      --exclude='*/node_modules' \
      --exclude='*/.cache' \
      --exclude='*/__pycache__' \
      --exclude='*.pyc' \
      "${EXISTING_PATHS[@]}"
    tar -tzf "${STAGING_DIR}/server-assets.tar.gz" >/dev/null
  fi
fi

# 5. Inner manifest + GPG public-key-only encryption
log "5/7 Generating inner manifest & encrypting with GPG (${GPG_FPR: -8})..."
python3 - "${STAGING_DIR}" "${RUN_ID}" "${HOST_LABEL}" <<'PY'
import hashlib, json, os, sys
staging, run_id, host_label = sys.argv[1], sys.argv[2], sys.argv[3]
files = {}
for name in sorted(os.listdir(staging)):
    path = os.path.join(staging, name)
    if not os.path.isfile(path):
        continue
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    files[name] = {"bytes": os.path.getsize(path), "sha256": h.hexdigest()}
manifest = {"version": "2.1", "run_id": run_id, "host": host_label, "files": files}
with open(os.path.join(staging, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
PY

tar -cf - -C "${STAGING_DIR}" . | \
  gpg --homedir "${GPG_HOME}" --batch --yes --trust-model always \
      --compress-algo none --encrypt --recipient "${GPG_FPR}" \
      -o "${ARCHIVE_PATH}.tmp"

mv -f "${ARCHIVE_PATH}.tmp" "${ARCHIVE_PATH}"
chmod 600 "${ARCHIVE_PATH}"
(cd "${BACKUP_DIR}" && sha256sum "${ARCHIVE_NAME}" > "${SHA_PATH}.tmp")
mv -f "${SHA_PATH}.tmp" "${SHA_PATH}"
chmod 600 "${SHA_PATH}"
ARCHIVE_SIZE="$(stat -c '%s' "${ARCHIVE_PATH}")"

# 6. Replica 2: same-cloud cross-AZ push (required)
if [[ "${OFFSITE_ENABLED}" == "1" ]]; then
  log "6/7 Pushing to cross-AZ target ${OFFSITE_TARGET}..."
  t0="$(date -u +%s)"
  push_with_retry "cross-az" "${OFFSITE_TARGET}" "${OFFSITE_SSH_KEY}" "${OFFSITE_KNOWN_HOSTS}" \
    "${OFFSITE_TIMEOUT_SEC}" "${OFFSITE_RETRIES}" "${ARCHIVE_PATH}" "${SHA_PATH}"
  OFFSITE_DURATION=$(( $(date -u +%s) - t0 ))
  OFFSITE_OK=1
else
  OFFSITE_OK=1
fi

# 7. Replica 3: cross-cloud cross-region push (decoupled timeout/retry/metrics)
if [[ "${CROSS_CLOUD_ENABLED}" == "1" ]]; then
  log "7/7 Pushing to cross-cloud target ${CROSS_CLOUD_TARGET}..."
  t0="$(date -u +%s)"
  if push_with_retry "cross-cloud" "${CROSS_CLOUD_TARGET}" "${CROSS_CLOUD_SSH_KEY}" "${CROSS_CLOUD_KNOWN_HOSTS}" \
    "${CROSS_CLOUD_TIMEOUT_SEC}" "${CROSS_CLOUD_RETRIES}" "${ARCHIVE_PATH}" "${SHA_PATH}"; then
    CROSS_CLOUD_DURATION=$(( $(date -u +%s) - t0 ))
    CROSS_CLOUD_OK=1
  else
    CROSS_CLOUD_DURATION=$(( $(date -u +%s) - t0 ))
    CROSS_CLOUD_OK=0
    log "WARN: Cross-cloud push failed after ${CROSS_CLOUD_DURATION}s (cross-AZ copy intact)."
    [[ "${CROSS_CLOUD_STRICT}" == "1" ]] && exit 3
  fi
else
  CROSS_CLOUD_OK=1
fi

# Optional S3/R2 compatible upload via rclone
if [[ "${S3_ENABLED}" == "1" && -n "${S3_REMOTE}" ]]; then
  log "Uploading encrypted archive to S3-compatible remote ${S3_REMOTE}..."
  rclone copyto "${ARCHIVE_PATH}" "${S3_REMOTE}/${ARCHIVE_NAME}"
  rclone copyto "${SHA_PATH}" "${S3_REMOTE}/${ARCHIVE_NAME}.sha256"
fi

# Local retention pruning
find "${BACKUP_DIR}" -maxdepth 1 -type f \
  \( -name "${HOST_LABEL}-*.tar.gpg" -o -name "${HOST_LABEL}-*.tar.gpg.sha256" \) \
  -mtime "+${LOCAL_RETENTION_DAYS}" -exec rm -f {} +

log "Backup run ${RUN_ID} finished (cross_az=${OFFSITE_OK}/${OFFSITE_DURATION}s, cross_cloud=${CROSS_CLOUD_OK}/${CROSS_CLOUD_DURATION}s)."
