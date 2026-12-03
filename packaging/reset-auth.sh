#!/usr/bin/env bash
set -euo pipefail

# Strix (Ubuntu Sentinel) Local Auth Recovery Script
# Removes local auth.toml so you can set a new local password on next launch.

AUTH_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/ubuntu-sentinel/auth.toml"

if [[ ! -f "${AUTH_FILE}" ]]; then
  echo "[strix-reset-auth] No local auth file found at ${AUTH_FILE}."
  exit 0
fi

read -r -p "Reset Strix local password by removing ${AUTH_FILE}? You will be prompted to set a new password on next launch. [y/N] " reply
if [[ "${reply}" =~ ^[Yy]$ ]]; then
  rm -f "${AUTH_FILE}"
  echo "[strix-reset-auth] Local auth reset. Restart Strix to set a new password."
else
  echo "[strix-reset-auth] Cancelled; auth.toml left intact."
fi
