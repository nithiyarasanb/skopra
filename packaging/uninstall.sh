#!/usr/bin/env bash
set -euo pipefail

# Skopra Safe Uninstall Script
# Preserves user telemetry database and configuration unless --purge-data is passed.

PURGE_DATA=false
if [[ "${1:-}" == "--purge-data" ]]; then
  PURGE_DATA=true
fi

echo "[uninstall] Stopping running Skopra instance..."
pkill -x skopra || true

AUTOSTART_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/skopra.desktop"
if [[ -f "${AUTOSTART_FILE}" ]]; then
  rm -f "${AUTOSTART_FILE}"
  echo "[uninstall] Removed autostart entry ${AUTOSTART_FILE}"
fi

if dpkg -s skopra >/dev/null 2>&1; then
  if [[ "${EUID}" -eq 0 ]]; then
    apt-get remove -y skopra
  else
    sudo apt-get remove -y skopra
  fi
fi

if [[ "${PURGE_DATA}" == "true" ]]; then
  read -r -p "Are you sure you want to permanently delete Skopra config and SQLite history? [yes/NO] " reply
  if [[ "${reply}" == "yes" ]]; then
    rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/skopra"
    rm -rf "${XDG_CONFIG_HOME:-$HOME/.config}/skopra"
    echo "[uninstall] User configuration, local auth, and database purged."
  else
    echo "[uninstall] Purge cancelled; user data preserved."
  fi
else
  AUTH_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/skopra/auth.toml"
  if [[ -f "${AUTH_FILE}" ]]; then
    read -r -p "Also remove Skopra local password file (${AUTH_FILE}) while keeping config/DB? [y/N] " auth_reply
    if [[ "${auth_reply}" =~ ^[Yy]$ ]]; then
      rm -f "${AUTH_FILE}"
      echo "[uninstall] Removed ${AUTH_FILE}."
    fi
  fi
  echo "[uninstall] User data preserved in:"
  echo "  Config: ${XDG_CONFIG_HOME:-$HOME/.config}/skopra"
  echo "  Data:   ${XDG_DATA_HOME:-$HOME/.local/share}/skopra"
fi
