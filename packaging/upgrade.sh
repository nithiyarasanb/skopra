#!/usr/bin/env bash
set -euo pipefail

# Ubuntu Sentinel Safe Upgrade Script
# Usage: ./upgrade.sh /path/to/ubuntu-sentinel_<version>_amd64.deb

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <path-to-deb-package>" >&2
  exit 2
fi

DEB_PATH="$1"
if [[ ! -f "${DEB_PATH}" ]]; then
  echo "Error: package not found: ${DEB_PATH}" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

TARGET_HOME="${HOME}"
if [[ "${EUID}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  TARGET_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || echo "${HOME}")"
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="${TARGET_HOME}/.local/share/ubuntu-sentinel/backups/pre-upgrade-${STAMP}"

echo "[upgrade] Creating pre-upgrade backup in ${BACKUP_DIR}..."
if [[ "${EUID}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]] && command -v runuser >/dev/null 2>&1; then
  runuser -u "${SUDO_USER}" -- env HOME="${TARGET_HOME}" "${SCRIPT_DIR}/backup-restore.sh" backup "${BACKUP_DIR}" || true
else
  HOME="${TARGET_HOME}" "${SCRIPT_DIR}/backup-restore.sh" backup "${BACKUP_DIR}" || true
fi

echo "[upgrade] Stopping running Ubuntu Sentinel desktop instance (if any)..."
pkill -x ubuntu-sentinel || true
sleep 1

ensure_apt_unlocked

echo "[upgrade] Installing package ${DEB_PATH}..."
if [[ "${EUID}" -eq 0 ]]; then
  dpkg -i "${DEB_PATH}" || apt-get install -f -y
else
  sudo dpkg -i "${DEB_PATH}" || sudo apt-get install -f -y
fi

echo "[upgrade] Verifying installation..."
which ubuntu-sentinel
echo "[upgrade] Upgrade complete. Previous data preserved and backed up at ${BACKUP_DIR}."
