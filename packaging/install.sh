#!/usr/bin/env bash
set -euo pipefail

# Skopra Release Installer (Ubuntu / Debian amd64)
# Supports:
#   ./packaging/install.sh [path/to/Skopra_0.1.0_amd64.deb]
#   curl -fsSL https://raw.githubusercontent.com/nithiyarasanb/skopra/master/packaging/install.sh | bash

REPO_SLUG="${SKOPRA_REPO:-nithiyarasanb/skopra}"
RELEASE_VERSION="${SKOPRA_VERSION:-}"
EXPLICIT_DEB=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      RELEASE_VERSION="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--version vX.Y.Z] [path/to/Skopra_<version>_amd64.deb]"
      exit 0
      ;;
    *)
      EXPLICIT_DEB="$1"
      shift
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || true)"

ensure_apt_ready() {
  if [[ -f "${SCRIPT_DIR}/common.sh" ]]; then
    # shellcheck source=common.sh
    source "${SCRIPT_DIR}/common.sh"
    ensure_apt_unlocked
    return
  fi
  if pgrep -x 'apt|apt-get|aptitude|dpkg' >/dev/null 2>&1; then
    echo "[skopra] Error: Another apt/dpkg process is active. Wait for it to finish and retry." >&2
    exit 1
  fi
}

run_priv() {
  if [[ "${EUID}" -eq 0 ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

TMP_DIR=""
cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

DEB_PATH=""
SUMS_PATH=""

if [[ -n "${EXPLICIT_DEB}" ]]; then
  DEB_PATH="${EXPLICIT_DEB}"
  DEB_DIR="$(cd "$(dirname "${EXPLICIT_DEB}")" && pwd)"
  if [[ -f "${DEB_DIR}/SHA256SUMS.txt" ]]; then
    SUMS_PATH="${DEB_DIR}/SHA256SUMS.txt"
  fi
elif [[ -n "${REPO_ROOT}" ]]; then
  LOCAL_DEB="$(find "${REPO_ROOT}/target/release/bundle/deb" -maxdepth 1 -type f -name 'Skopra_*_amd64.deb' 2>/dev/null | sort -V | tail -n 1 || true)"
  if [[ -n "${LOCAL_DEB}" ]]; then
    DEB_PATH="${LOCAL_DEB}"
    if [[ -f "${REPO_ROOT}/target/release/bundle/SHA256SUMS.txt" ]]; then
      SUMS_PATH="${REPO_ROOT}/target/release/bundle/SHA256SUMS.txt"
    fi
  fi
fi

if [[ -z "${DEB_PATH}" ]]; then
  TMP_DIR="$(mktemp -d)"
  ARCH="$(dpkg --print-architecture)"
  if [[ "${ARCH}" != "amd64" ]]; then
    echo "[skopra] Error: prebuilt .deb releases currently target amd64 (detected: ${ARCH}). Build from source with: npx tauri build --bundles deb" >&2
    exit 1
  fi

  if [[ -n "${RELEASE_VERSION}" ]]; then
    TAG="${RELEASE_VERSION#v}"
    VER="${TAG}"
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/v${VER}"
  else
    API_URL="https://api.github.com/repos/${REPO_SLUG}/releases/latest"
    echo "[skopra] Resolving latest release from ${REPO_SLUG}..."
    LATEST_TAG="$(curl -fsSL "${API_URL}" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [[ -z "${LATEST_TAG}" ]]; then
      echo "[skopra] Error: unable to discover latest GitHub release tag for ${REPO_SLUG}." >&2
      echo "  Pass a local .deb path explicitly: $0 target/release/bundle/deb/Skopra_0.1.0_amd64.deb" >&2
      exit 1
    fi
    VER="${LATEST_TAG#v}"
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${LATEST_TAG}"
  fi

  DEB_NAME="Skopra_${VER}_amd64.deb"
  DEB_PATH="${TMP_DIR}/${DEB_NAME}"
  SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"
  echo "[skopra] Downloading ${DEB_NAME}..."
  curl -fL --progress-bar "${BASE_URL}/${DEB_NAME}" -o "${DEB_PATH}"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${SUMS_PATH}" || rm -f "${SUMS_PATH}"
fi

if [[ ! -f "${DEB_PATH}" ]]; then
  echo "[skopra] Error: package file not found: ${DEB_PATH}" >&2
  exit 1
fi

if [[ -n "${SUMS_PATH}" && -f "${SUMS_PATH}" ]]; then
  DEB_BASE="$(basename "${DEB_PATH}")"
  if grep -q " ${DEB_BASE}\$" "${SUMS_PATH}"; then
    echo "[skopra] Verifying SHA-256 checksum for ${DEB_BASE}..."
    (cd "$(dirname "${DEB_PATH}")" && grep " ${DEB_BASE}\$" "${SUMS_PATH}" | sha256sum -c -)
  fi
fi

if pgrep -x skopra >/dev/null 2>&1; then
  echo "[skopra] Stopping running Skopra instance before package upgrade..."
  pkill -x skopra || true
  sleep 1
fi

ensure_apt_ready
echo "[skopra] Installing ${DEB_PATH}..."
run_priv dpkg -i "${DEB_PATH}" || run_priv apt-get install -f -y

if command -v update-desktop-database >/dev/null 2>&1; then
  run_priv update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi

echo "[skopra] Installed binary: $(command -v skopra || echo '/usr/bin/skopra')"
echo "[skopra] Launch from your application menu (Skopra) or run: skopra"
