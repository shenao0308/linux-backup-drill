#!/usr/bin/env bash
# Idempotent setup for restricted backup receiver account using rrsync.
# Usage:
#   sudo bash setup-receiver.sh --user backup-rx --dir /srv/backups/primary-node \
#     --push-pubkey /path/to/push.pub [--ro-pubkey /path/to/ro.pub] [--retain-days 14]

set -euo pipefail

RX_USER="backup-rx"
RX_HOME="/srv/backups"
TARGET_DIR="/srv/backups/primary-node"
PUSH_PUBKEY=""
RO_PUBKEY=""
RETAIN_DAYS="14"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) RX_USER="$2"; shift 2 ;;
    --dir) TARGET_DIR="$2"; shift 2 ;;
    --push-pubkey) PUSH_PUBKEY="$2"; shift 2 ;;
    --ro-pubkey) RO_PUBKEY="$2"; shift 2 ;;
    --retain-days) RETAIN_DAYS="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${PUSH_PUBKEY}" || ! -f "${PUSH_PUBKEY}" ]]; then
  echo "ERROR: --push-pubkey file is required" >&2
  exit 2
fi

if [[ ! -x /usr/bin/rrsync ]]; then
  echo "ERROR: /usr/bin/rrsync not found (install rsync package first)" >&2
  exit 2
fi

# Note: sshd executes forced authorized_keys commands via the user's login shell,
# so /usr/sbin/nologin blocks rrsync. Security is enforced by restrict,command= + locked password.
if ! id "${RX_USER}" >/dev/null 2>&1; then
  useradd -r -m -d "${RX_HOME}" -s /bin/sh "${RX_USER}"
  passwd -l "${RX_USER}" >/dev/null 2>&1 || true
else
  usermod -s /bin/sh "${RX_USER}"
fi

mkdir -p "${TARGET_DIR}" "${RX_HOME}/.ssh"
chmod 700 "${RX_HOME}" "${TARGET_DIR}" "${RX_HOME}/.ssh"
chown "${RX_USER}:${RX_USER}" "${RX_HOME}" "${TARGET_DIR}" "${RX_HOME}/.ssh"

AUTH_KEYS="${RX_HOME}/.ssh/authorized_keys"
TMP_KEYS="$(mktemp)"
trap 'rm -f "${TMP_KEYS}"' EXIT

PUSH_LINE="restrict,command=\"/usr/bin/rrsync -wo -no-del ${TARGET_DIR}\" $(cat "${PUSH_PUBKEY}")"
printf '%s\n' "${PUSH_LINE}" > "${TMP_KEYS}"

if [[ -n "${RO_PUBKEY}" && -f "${RO_PUBKEY}" ]]; then
  RO_LINE="restrict,command=\"/usr/bin/rrsync -ro ${TARGET_DIR}\" $(cat "${RO_PUBKEY}")"
  printf '%s\n' "${RO_LINE}" >> "${TMP_KEYS}"
fi

install -m 600 -o "${RX_USER}" -g "${RX_USER}" "${TMP_KEYS}" "${AUTH_KEYS}"

cat > /etc/cron.d/backup-rx-prune <<EOF
# Autonomous retention pruning (write-only sender cannot remove history)
30 21 * * * ${RX_USER} /usr/bin/find ${TARGET_DIR} -type f \( -name '*.tar.gpg' -o -name '*.sha256' \) -mtime +${RETAIN_DAYS} -exec rm -f {} +
EOF
chmod 644 /etc/cron.d/backup-rx-prune

echo "Receiver configured: user=${RX_USER}, dir=${TARGET_DIR}, retain=${RETAIN_DAYS}d"
