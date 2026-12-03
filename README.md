# Skopra — *See everything. Miss nothing.*

Native Linux observability, firewall intelligence, and security console built with **Rust**, **Tauri 2**, **Tokio**, **SQLx + SQLite**, **React**, **TypeScript**, **Tailwind CSS**, **shadcn/ui**, **Apache ECharts**, and **TanStack Table / Virtual**.

**Author:** Nithiyarasan (`nithiyarasan@tible.com` · [github.com/nithiyarasanb](https://github.com/nithiyarasanb))  
**License:** Registered [Apache-2.0](LICENSE) (`Copyright 2026 Nithiyarasan`)

## Modules Implemented

1. **Local Login & App Lock** (`skopra-core/src/auth.rs`): Argon2id local password lock (`auth.toml`, `0600`), idle & sleep auto-lock, persisted exponential backoff, `require_session` IPC guard, and `packaging/reset-auth.sh`.
2. **Modular Feature Toggles** (`skopra-core/src/features.rs`, `src-tauri/src/supervisor.rs`): Declarative toggle registry where disabled features stay completely idle (`firewallMonitor`, `dnsDiagnostics`, `journalViewer`, **`serviceMonitoring`** [important server daemons auto-seeded], and **`securityScanner`** [Antivirus + CVE audits] default **on**; `vpnManager`, `dashboards`, `dockerLogs` default **off**).
3. **System, CPU/Memory, Disk & Real-Time Service Map** (`skopra-collectors`, `NetworkFlowDiagram.tsx`): Live CPU/temp/RAM/load, `statvfs` + `/proc/diskstats`, `rtnetlink` interfaces/IPv4 routes, sysfs bridge/master graph, `/proc/net/{tcp,udp}` listener counts, ping latency, real-time Service Map topology (`wlo1`/uplink -> host bridges `br-*` -> live systemd services & Docker containers), Wi-Fi RSSI/bitrate, battery, and `PrepareForSleep` baseline reset.
4. **OpenVPN3 Connect, Disconnect, asym Compression & OAuth2 Manager** (`networking/vpn.rs`, `networking/vpn_session.rs`): Upload `.ovpn` profiles with automatic `allow-compression = "asym"`, confirmed Connect/Disconnect, Cancel mid-auth, transient RAM-only OAuth2 browser handoff, live `StatusChange` session stats, and `vpn_events` audit trail.
5. **Segregated Services & Grafana-Style Dashboards** (`services/systemd.rs`, `metric_catalog.rs`, `dashboards.rs`): Systemd unit + cgroup v2 CPU/memory/PID/IO tracking, multi-series `query_metrics`, template variables, 7 panel types (`time-series`, `stat`, `gauge`, `bar`, `table`, `state-timeline`, `heatmap`), and built-in/custom dashboards.
6. **Read-Only Docker Logs & Container Monitoring** (`services/docker.rs`, `services/docker_stream.rs`, `redact.rs`): Strict GET-only Unix socket client, Compose grouping, 3-tab virtualized live log viewer (`5,000`-line ring), ANSI token rendering, heuristic secret masking, confirmed `0600` export, and container lifecycle alerts.
7. **Grafana-Style Firewall Explorer, IP Lookup & User-Based Journal Logs**: Full netfilter/UFW + kernel `journalctl -k` log capture, LogQL query engine (`{action="BLOCK", country="DE"} dpt>=22 |= "SYN"`), stacked volume histogram, interactive facets, cached IP intelligence (`PTR` + Team Cymru `ASN` + `GeoIP` via `IpLookupDrawer`), RFC 1035 DNS diagnostics, plus cursor-based `journalctl` streaming (`All` / `User` / `System`).
8. **Antivirus (ClamAV + Native Heuristics), Scheduled Scans & CVE Fix Engine**: Scheduled malware & persistence scanning (ClamAV when installed + built-in Rust EICAR/temp-ELF/dropper/ld.so.preload checks), protected `0700`/`0400` quarantine vault, Ubuntu `apt`/OSV.dev CVE recommendations, and copyable/confirmed `pkexec apt-get` upgrades.
9. **Dual Theme Modes & Notifications**: Both **Skopra Smooth** (`skopra-dark` default `#0B0F19`/`#F97316` & `skopra-light`) and **Classic Old UI** (`blue`, `orange`, `matrix`) themes alongside native `org.freedesktop.Notifications` alerts and **Author & License** profile management.

## Quick Start (Non-Root User)

Run the dependency installer once (uses `sudo` internally for `apt`), then run builds and tests as your regular user (`npm`/`cargo` must not run in a `root` shell):

```bash
./packaging/install-deps-ubuntu22.sh
npm install
npm run build && npm test
cargo test --workspace
```

### Build & Install `.deb` Release
```bash
npx tauri build --bundles deb
./packaging/install.sh
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [CHANGELOG.md](CHANGELOG.md) for `.deb` / `.AppImage` releases, upgrades, backup/restore, `packaging/reset-auth.sh`, and uninstall procedures.
