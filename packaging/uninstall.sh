#!/usr/bin/env bash
set -euo pipefail

# Ubuntu Sentinel Safe Uninstall Script
# Preserves user telemetry database and configuration unless --purge-data is passed.

PURGE_DATA=false
if [[ "${1:-}" == "--purge-data" ]]; then
  PURGE_DATA=true
fi

echo "[uninstall] Stopping running Ubuntu Sentinel instance..."
pkill -x ubuntu-sentinel || true

AUTOSTART_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/ubuntu-sentinel.desktop"
if [[ -f "${AUTOSTART_FILE}" ]]; then
  rm -f "${AUTOSTART_FILE}"
  echo "[uninstall] Removed autostart entry ${AUTOSTART_FILE}"
fi

if dpkg -s ubuntu-sentinel >/dev/null 2>&1; then
  if [[ "${EUID}" -eq 0 ]]; then
    apt-get remove -y ubuntu-sentinel
  else
    sudo apt-get remove -y ubuntu-sentinel
  fi
fi

if [[ "${PURGE_DATA}" == "true" ]]; then
  read -r -p "Are you sure you want to permanently delete Ubuntu Sentinel config and SQLite history? [yes/NO] " reply
  if [[ "${reply}" == "yes" ]]; then
    rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/ubuntu-sentinel"
    rm -rf "${XDG_CONFIG_HOME:-$HOME/.config}/ubuntu-sentinel"
    echo "[uninstall] User configuration, local auth, and database purged."
  else
    echo "[uninstall] Purge cancelled; user data preserved."
  fi
else
  AUTH_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/ubuntu-sentinel/auth.toml"
  if [[ -f "${AUTH_FILE}" ]]; then
    read -r -p "Also remove Strix local password file (${AUTH_FILE}) while keeping config/DB? [y/N] " auth_reply
    if [[ "${auth_reply}" =~ ^[Yy]$ ]]; then
      rm -f "${AUTH_FILE}"
      echo "[uninstall] Removed ${AUTH_FILE}."
    fi
  fi
  echo "[uninstall] User data preserved in:"
  echo "  Config: ${XDG_CONFIG_HOME:-$HOME/.config}/ubuntu-sentinel"
  echo "  Data:   ${XDG_DATA_HOME:-$HOME/.local/share}/ubuntu-sentinel"
fi
