# Architecture Overview

## Workspace Crates

- **`sentinel-core`**: Domain models, strict validators (`validation.rs`), Argon2id local lock (`auth.rs`), declarative feature registry (`features.rs`), heuristic log secret masking (`redact.rs`), bounded `TelemetryEvent` envelope, structured errors (`CommandError`), and XDG `ConfigManager`.
- **`sentinel-storage`**: SQLite WAL persistence (`0001_initial.sql`, `0002_services_dashboards_vpn.sql`, `0003_docker.sql`, `0004_drop_jvm.sql`), `HistoricalMetricsEngine` + `query_metrics` multi-series engine (capped at 20 series / 2,000 points), `DashboardStore` (built-in + custom dashboards), feature-scoped deletion, `RetentionManager`, and backup/restore preserving `auth.toml`.
- **`sentinel-collectors`**: Segregated Linux collectors (`networking/{network,vpn,vpn_session,wifi,dns,firewall}.rs` and `services/{systemd,docker,docker_stream}.rs`) powered by `sysinfo`, `procfs`, `rtnetlink`, `nix`, `zbus`, `hyper`, and pure Tokio UDP DNS probes — plus `journal.rs` (`--user` & system journal scopes) and `metric_catalog.rs`.
- **`sentinel-alerts`**: Stateful `AlertEngine` (system, network, firewall, DNS, service, VPN, and Docker anomaly rules) and `Notifier` (`org.freedesktop.Notifications` via `zbus`, dynamic `desktop-entry` discovery, GNOME banner diagnostics, severity mapping, `replaces_id`, `ActionInvoked` handler, 5/min sliding rate limit, quiet hours, locked redaction, optional in-app toast mirroring).
- **`ubuntu-sentinel` (`src-tauri`)**: Strix desktop shell, `CollectorSupervisor` (hot feature start/stop <= 2s via `CancellationToken`), feature-filtered system tray (`TrayIconBuilder`), declarative `COMMAND_GUARDS` (`require_session` + `require_feature`), sleep/resume & idle lock orchestration, and bounded `mpsc::channel(256)` telemetry pipeline.

## Concurrency & Backpressure

Collectors run cleanly under `CollectorSupervisor`: disabled modules spawn zero tasks. Active collectors write `TelemetryEvent` items into a bounded `mpsc::channel(256)` via `try_send`. A central consumer persists metrics/events to SQLite, evaluates alerts, dispatches desktop popups/toasts, and emits granular Tauri UI events (`telemetry://auth`, `telemetry://features`, `telemetry://vpn-state`, `telemetry://service`, `telemetry://docker-containers`, `telemetry://docker-log`, `telemetry://docker-event`, `telemetry://toast`, `telemetry://navigate`, plus core system/network/dns/firewall/journal/alert events).

No standalone HTTP/Axum server is started; frontend-backend communication uses Tauri IPC exclusively.
