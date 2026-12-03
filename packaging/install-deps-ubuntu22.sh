#!/usr/bin/env bash
set -euo pipefail

# Ubuntu Sentinel Dependency Installer for Ubuntu 22.04 LTS, 24.04 LTS & 26.04 LTS
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

if [[ "${EUID}" -eq 0 ]]; then
  SUDO=""
else
  SUDO="sudo"
fi

. /etc/os-release
echo "[ubuntu-sentinel] Detected OS: ${PRETTY_NAME:-Linux}"

ensure_apt_unlocked
${SUDO} apt-get update

# Runtime + Tauri 2 build dependencies compatible with Ubuntu 22.04, 24.04, and 26.04 LTS
PKGS=(
  build-essential
  pkg-config
  curl
  file
  libgtk-3-dev
  libayatana-appindicator3-dev
  librsvg2-dev
  libssl-dev
  libsqlite3-dev
  patchelf
  iproute2
  iw
  systemd
  sqlite3
)

if apt-cache show libwebkit2gtk-4.1-dev >/dev/null 2>&1; then
  PKGS+=(libwebkit2gtk-4.1-dev libjavascriptcoregtk-4.1-dev libsoup-3.0-dev)
else
  PKGS+=(libwebkit2gtk-4.0-dev libjavascriptcoregtk-4.0-dev libsoup2.4-dev)
fi

ensure_apt_unlocked
${SUDO} apt-get install -y --no-install-recommends "${PKGS[@]}"

echo "[ubuntu-sentinel] Optional non-root log access:"
echo "  To read /var/log/ufw.log and full systemd-journald logs without root:"
echo "    sudo usermod -aG adm,systemd-journal \"\$USER\""
echo "  Log out and back in for group changes to apply."
echo "[ubuntu-sentinel] Dependency installation complete."

BUILD_USER="${SUDO_USER:-${USER:-root}}"
echo "[ubuntu-sentinel] Next build steps (run as your regular user, NEVER in a root shell):"
if [[ "${EUID}" -eq 0 && "${BUILD_USER}" == "root" ]]; then
  echo "  exit   # leave root shell so cargo/npm remain in PATH and outputs stay user-owned"
fi
echo "  npm run build && npm test && cargo test --workspace && npx tauri build --bundles deb"
