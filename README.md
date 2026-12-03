# Strix (Ubuntu Sentinel)

Native Linux observability & security console built with **Rust**, **Tauri 2**, **Tokio**, **SQLx + SQLite**, **React**, **TypeScript**, **Tailwind CSS**, **shadcn/ui**, **Apache ECharts**, and **TanStack Table / Virtual**.

## Modules Implemented

1. **Local Login & App Lock** (`sentinel-core/src/auth.rs`): Argon2id local password lock (`auth.toml`, `0600`), idle & sleep auto-lock, persisted exponential backoff, `require_session` IPC guard, and `packaging/reset-auth.sh`.
2. **Modular Feature Toggles** (`sentinel-core/src/features.rs`, `src-tauri/src/supervisor.rs`): Declarative toggle registry where disabled features stay completely idle (`firewallMonitor`, `dnsDiagnostics`, `journalViewer` default **on**; `vpnManager`, `serviceMonitoring`, `dashboards`, `dockerLogs` default **off**).
3. **System, CPU/Memory, Disk & Real-Time Service Map** (`sentinel-collectors`, `NetworkFlowDiagram.tsx`): Live CPU/temp/RAM/load, `statvfs` + `/proc/diskstats`, `rtnetlink` interfaces/IPv4 routes, sysfs bridge/master graph, `/proc/net/{tcp,udp}` listener counts, ping latency, real-time Service Map topology (`wlo1`/uplink -> host bridges `br-*` -> live systemd services & Docker containers), Wi-Fi RSSI/bitrate, battery, and `PrepareForSleep` baseline reset.
4. **OpenVPN3 Connect, Disconnect, asym Compression & OAuth2 Manager** (`networking/vpn.rs`, `networking/vpn_session.rs`): Upload `.ovpn` profiles with automatic `allow-compression = "asym"`, confirmed Connect/Disconnect, Cancel mid-auth, transient RAM-only OAuth2 browser handoff, live `StatusChange` session stats, and `vpn_events` audit trail.
5. **Segregated Services & Grafana-Style Dashboards** (`services/systemd.rs`, `metric_catalog.rs`, `dashboards.rs`): Systemd unit + cgroup v2 CPU/memory/PID/IO tracking, multi-series `query_metrics`, template variables, 7 panel types (`time-series`, `stat`, `gauge`, `bar`, `table`, `state-timeline`, `heatmap`), and built-in/custom dashboards.
6. **Read-Only Docker Logs & Container Monitoring** (`services/docker.rs`, `services/docker_stream.rs`, `redact.rs`): Strict GET-only Unix socket client, Compose grouping, 3-tab virtualized live log viewer (`5,000`-line ring), ANSI token rendering, heuristic secret masking, confirmed `0600` export, and container lifecycle alerts.
7. **Firewall, DNS & User-Based Journal Logs**: Read-only UFW log tailing + IP burst alerts and RFC 1035 DNS diagnostics (grouped inside **Networking** sub-modules), plus cursor-based `journalctl` log streaming supporting `All`, `User (--user)`, and `System` scopes with UID/username resolution.
8. **System Notification-Bar Popups & Themes**: `org.freedesktop.Notifications` integration with interactive actions, locked-state redaction, quiet hours, rate limit, toast fallback, and mandatory `blue` (default), `orange`, and `matrix` CSS-variable themes.

## Quick Start (Non-Root User)

Run the dependency installer once (uses `sudo` internally for `apt`), then run builds and tests as your regular user (`npm`/`cargo` must not run in a `root` shell):

```bash
./packaging/install-deps-ubuntu22.sh
npm install
npm run build && npm test
cargo test --workspace
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for `.deb` packaging, upgrades, backup/restore, `packaging/reset-auth.sh`, and uninstall procedures.
