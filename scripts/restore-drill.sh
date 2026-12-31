#!/usr/bin/env bash
# Wrapper to run restore_drill.py inside an isolated Docker container,
# optionally spawning a disposable postgres:15-alpine container on a private
# Docker network to validate real pg_restore table/row counts.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_TAG="linux-backup-drill:local"
PG_IMAGE="${DRILL_PG_IMAGE:-postgres:15-alpine}"
MODE="${1:---mock}"
shift || true

docker build -q -t "${IMAGE_TAG}" -f "${REPO_ROOT}/docker/Dockerfile.drill" "${REPO_ROOT}" >/dev/null

if [[ "${MODE}" == "--mock" ]]; then
  exec docker run --rm "${IMAGE_TAG}" --mock "$@"
fi

if [[ "${MODE}" == "--archive" ]]; then
  ARCHIVE_HOST_PATH="${1:?archive path required}"
  KEY_HOST_PATH="${2:?gpg private key path required}"
  shift 2 || true

  ARCHIVE_DIR="$(cd "$(dirname "${ARCHIVE_HOST_PATH}")" && pwd)"
  ARCHIVE_BASE="$(basename "${ARCHIVE_HOST_PATH}")"
  KEY_DIR="$(cd "$(dirname "${KEY_HOST_PATH}")" && pwd)"
  KEY_BASE="$(basename "${KEY_HOST_PATH}")"

  NET_NAME="drill-net-$$"
  PG_NAME="drill-pg-$$"
  PG_PASS="drill-ephemeral-$(date +%s)"

  cleanup() {
    docker rm -f "${PG_NAME}" >/dev/null 2>&1 || true
    docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
  }
  trap cleanup EXIT

  docker network create --internal "${NET_NAME}" >/dev/null
  docker run -d --rm --name "${PG_NAME}" --network "${NET_NAME}" \
    -e "POSTGRES_PASSWORD=${PG_PASS}" \
    -e "POSTGRES_DB=drill_db" \
    "${PG_IMAGE}" >/dev/null

  for _ in $(seq 1 30); do
    if docker exec "${PG_NAME}" pg_isready -U postgres -d drill_db >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done

  docker run --rm --network "${NET_NAME}" \
    -v "${ARCHIVE_DIR}:/backup:ro" \
    -v "${KEY_DIR}:/keys:ro" \
    "${IMAGE_TAG}" \
    --archive "/backup/${ARCHIVE_BASE}" \
    --gpg-private-key "/keys/${KEY_BASE}" \
    --pg-dsn "postgresql://postgres:${PG_PASS}@${PG_NAME}:5432/drill_db" \
    "$@"
else
  exec docker run --rm "${IMAGE_TAG}" "${MODE}" "$@"
fi
