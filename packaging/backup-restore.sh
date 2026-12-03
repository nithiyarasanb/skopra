#!/usr/bin/env bash
set -euo pipefail

# Skopra Backup & Restore Utility
# Usage:
#   ./backup-restore.sh backup <dest-dir>
#   ./backup-restore.sh restore <backup-dir>

DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/skopra"
CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/skopra"
DB_PATH="${DATA_DIR}/skopra.db"
CFG_PATH="${CFG_DIR}/config.toml"

cmd="${1:-}"
target="${2:-}"

if [[ -z "${cmd}" || -z "${target}" ]]; then
  echo "Usage: $0 <backup|restore> <directory>" >&2
  exit 2
fi

case "${cmd}" in
  backup)
    mkdir -p "${target}"
    chmod 700 "${target}"
    if [[ -f "${DB_PATH}" ]]; then
      if command -v sqlite3 >/dev/null 2>&1; then
        sqlite3 "${DB_PATH}" ".backup '${target}/skopra.db'"
      else
        cp "${DB_PATH}" "${target}/skopra.db"
      fi
      chmod 600 "${target}/skopra.db"
    fi
    if [[ -f "${CFG_PATH}" ]]; then
      cp "${CFG_PATH}" "${target}/config.toml"
      chmod 600 "${target}/config.toml"
    fi
    echo "[backup] Saved Skopra snapshot to ${target}"
    ;;
  restore)
    if [[ ! -d "${target}" ]]; then
      echo "Error: backup directory does not exist: ${target}" >&2
      exit 1
    fi
    if [[ -f "${target}/skopra.db" ]]; then
      if command -v sqlite3 >/dev/null 2>&1; then
        CHECK=$(sqlite3 "${target}/skopra.db" "PRAGMA integrity_check;")
        if [[ "${CHECK}" != "ok" ]]; then
          echo "Error: SQLite integrity check failed: ${CHECK}" >&2
          exit 1
        fi
      fi
      mkdir -p "${DATA_DIR}"
      chmod 700 "${DATA_DIR}"
      pkill -x skopra || true
      cp "${target}/skopra.db" "${DB_PATH}"
      rm -f "${DB_PATH}-wal" "${DB_PATH}-shm"
      chmod 600 "${DB_PATH}"
    fi
    if [[ -f "${target}/config.toml" ]]; then
      mkdir -p "${CFG_DIR}"
      chmod 700 "${CFG_DIR}"
      cp "${target}/config.toml" "${CFG_PATH}"
      chmod 600 "${CFG_PATH}"
    fi
    echo "[restore] Restored Skopra backup from ${target}"
    ;;
  *)
    echo "Unknown command: ${cmd}. Use backup or restore." >&2
    exit 2
    ;;
esac
