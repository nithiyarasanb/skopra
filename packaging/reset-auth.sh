#!/usr/bin/env bash
set -euo pipefail

# Skopra (Skopra) Local Auth Recovery Script
# Removes local auth.toml so you can set a new local password on next launch.

AUTH_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/skopra/auth.toml"

if [[ ! -f "${AUTH_FILE}" ]]; then
  echo "[skopra-reset-auth] No local auth file found at ${AUTH_FILE}."
  exit 0
fi

read -r -p "Reset Skopra local password by removing ${AUTH_FILE}? You will be prompted to set a new password on next launch. [y/N] " reply
if [[ "${reply}" =~ ^[Yy]$ ]]; then
  rm -f "${AUTH_FILE}"
  echo "[skopra-reset-auth] Local auth reset. Restart Skopra to set a new password."
else
  echo "[skopra-reset-auth] Cancelled; auth.toml left intact."
fi
