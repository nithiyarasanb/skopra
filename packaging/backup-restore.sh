#!/usr/bin/env bash
set -euo pipefail

# Ubuntu Sentinel Backup & Restore Utility
# Usage:
#   ./backup-restore.sh backup <dest-dir>
#   ./backup-restore.sh restore <backup-dir>

DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/ubuntu-sentinel"
CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/ubuntu-sentinel"
DB_PATH="${DATA_DIR}/sentinel.db"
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
        sqlite3 "${DB_PATH}" ".backup '${target}/sentinel.db'"
      else
        cp "${DB_PATH}" "${target}/sentinel.db"
      fi
      chmod 600 "${target}/sentinel.db"
    fi
    if [[ -f "${CFG_PATH}" ]]; then
      cp "${CFG_PATH}" "${target}/config.toml"
      chmod 600 "${target}/config.toml"
    fi
    echo "[backup] Saved Ubuntu Sentinel snapshot to ${target}"
    ;;
  restore)
    if [[ ! -d "${target}" ]]; then
      echo "Error: backup directory does not exist: ${target}" >&2
      exit 1
    fi
    if [[ -f "${target}/sentinel.db" ]]; then
      if command -v sqlite3 >/dev/null 2>&1; then
        CHECK=$(sqlite3 "${target}/sentinel.db" "PRAGMA integrity_check;")
        if [[ "${CHECK}" != "ok" ]]; then
          echo "Error: SQLite integrity check failed: ${CHECK}" >&2
          exit 1
        fi
      fi
      mkdir -p "${DATA_DIR}"
      chmod 700 "${DATA_DIR}"
      pkill -x ubuntu-sentinel || true
      cp "${target}/sentinel.db" "${DB_PATH}"
      rm -f "${DB_PATH}-wal" "${DB_PATH}-shm"
      chmod 600 "${DB_PATH}"
    fi
    if [[ -f "${target}/config.toml" ]]; then
      mkdir -p "${CFG_DIR}"
      chmod 700 "${CFG_DIR}"
      cp "${target}/config.toml" "${CFG_PATH}"
      chmod 600 "${CFG_PATH}"
    fi
    echo "[restore] Restored Ubuntu Sentinel backup from ${target}"
    ;;
  *)
    echo "Unknown command: ${cmd}. Use backup or restore." >&2
    exit 2
    ;;
esac
