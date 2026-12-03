#!/usr/bin/env bash
# Shared pre-flight guards for Ubuntu Sentinel packaging scripts.

ensure_apt_unlocked() {
  if pgrep -f '/ubuntu-release-upgrader|/do-release-upgrade|/usr/bin/unattended-upgrade([[:space:]]|$)' >/dev/null 2>&1; then
    echo "[ubuntu-sentinel] Error: An Ubuntu release upgrade or unattended-upgrade run is active." >&2
    echo "  Wait for it to finish (do NOT remove apt/dpkg lock files), then retry." >&2
    return 1
  fi

  if pgrep -x 'apt|apt-get|aptitude|dpkg' >/dev/null 2>&1; then
    echo "[ubuntu-sentinel] Error: Another apt/dpkg process is active." >&2
    echo "  Wait for the active package operation to complete, then retry." >&2
    return 1
  fi

  if [[ "${EUID:-$(id -u)}" -eq 0 ]] && command -v fuser >/dev/null 2>&1; then
    local lock
    for lock in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock; do
      if fuser "${lock}" >/dev/null 2>&1; then
        echo "[ubuntu-sentinel] Error: Package manager lock held on ${lock}." >&2
        echo "  Wait for the lock holder to finish (do NOT delete ${lock}), then retry." >&2
        return 1
      fi
    done
  fi
}
