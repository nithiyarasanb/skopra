# Security Model

Skopra (packaged as `skopra`) is designed around least-privilege desktop observability:

1. **Non-Root Execution**: Runs under the desktop user account. Frontend WebKit runs strictly unprivileged with `withGlobalTauri: false` and a restrictive CSP (`script-src 'self'`) in `src-tauri/tauri.conf.json`.
2. **Least-Privilege Group Access**: Reading `/var/log/ufw.log`, full system `journalctl` logs, or Docker's socket requires standard Linux group membership (`adm` / `systemd-journal` / `docker`) or rootless sockets rather than running Skopra as root. Clear remediation hints are surfaced if access is denied; Skopra never modifies groups or socket ownership automatically.
3. **No Public APIs & Restricted IPC**: No Axum/HTTP server is opened. Only explicitly typed Tauri commands in `COMMAND_GUARDS` are exposed, enforced by `require_session` and `require_feature`.
4. **Local App Login & Lock**:
   - Important scope boundary: Skopra's local password is an **application lock** protecting the desktop UI and IPC surface against casual desktop access (it is **not** OS-level disk/user security).
   - Verifiers use **Argon2id** (`m=65536 KiB, t=3, p=1`, random 16-byte salt) stored in `~/.config/skopra/auth.toml` (`0600`), verified in constant time.
   - Failed logins trigger persisted exponential backoff after 5 attempts (`2s .. 300s`).
   - Session state lives exclusively in a RAM `Zeroizing<[u8; 32]>` token, never on disk; idle inactivity (10 min default) and `PrepareForSleep` sleep events lock the console automatically.
   - Locked state blocks all non-bootstrap IPC commands, tears down active Docker log streams, and clears transient in-memory OAuth2 links and log buffers.
   - Recovery: run `packaging/reset-auth.sh` interactively from a shell to reset `auth.toml`.
5. **Strict Argument Validation**: Hostnames, IP addresses, systemd unit names, interface names, OpenVPN3 paths/URLs, Docker container refs/socket paths/regex filters (<=200 chars), and export paths are validated in `skopra-core/src/validation.rs`. Subprocesses invoke binaries directly (`Command::new(...).args(...)`) with zero shell interpolation.
6. **Read-Only Docker Socket Client**: Uses `hyper` over the validated Unix socket restricted at compile time and via unit tests to a tight allow-list of GET endpoints only (`/version`, `/info`, `/containers/json`, `/containers/{id}/json`, `/containers/{id}/stats`, `/containers/{id}/logs`, `/events`). Never issues POST/PUT/DELETE requests; container logs are never persisted in SQLite.
7. **Best-Effort Log Secret Masking**: Docker log display and confirmed `0600` exports mask common Bearer/JWT/AWS/`key=secret` tokens heuristically by default (`redactSecrets = true`), clearly documented as best-effort.
8. **Notification Privacy**: Desktop popups are plain-text escaped and redacted to generic notices while locked unless `showDetailsWhenLocked = true`.
9. **VPN Credential Safety**: OpenVPN3 connect/disconnect/cancel runs via user session D-Bus; transient OAuth2 browser URLs stay in RAM only and are never logged or written to SQLite (`vpn_events` logs lifecycle action/outcome only).
10. **File Permissions**: Config directory (`~/.config/skopra`) and data directory (`~/.local/share/skopra`) use mode `0700`; `config.toml`, `auth.toml`, `skopra.db`, quarantined malware artifacts (`quarantine/`), backups, and exports use mode `0600` (`0400` inside quarantine).
11. **License & Provenance**: Registered under **Apache License, Version 2.0** (`Copyright 2026 Nithiyarasan`, repository `https://github.com/nithiyarasanb/skopra`).
