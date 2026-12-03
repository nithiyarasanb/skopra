# Configuration Reference

Configuration is stored at `~/.config/skopra/config.toml` (mode `0600`, parent directory `0700`). Local authentication hash/salt is stored separately in `~/.config/skopra/auth.toml` (`0600`).

## Sections

- **`[intervals]`**:
  - `systemSecs` (default `2`), `diskSecs` (`15`), `networkSecs` (`5`), `dnsSecs` (`30`), `firewallSecs` (`3`), `journalPollMs` (`1000`), `retentionCleanupSecs` (`3600`).
- **`[retention]`**:
  - `retentionDays` (default `7`, valid `1..=3650`), `maxDbSizeMb` (`512`, `32..=102400`), `journaldMaxUseMb` (`500` advisory).
- **`[thresholds]`**:
  - `cpuWarnPct` (`85.0`) / `cpuCritPct` (`95.0`)
  - `memoryWarnPct` (`85.0`) / `memoryCritPct` (`95.0`)
  - `diskWarnPct` (`85.0`) / `diskCritPct` (`95.0`)
  - `inodeWarnPct` (`85.0`) / `inodeCritPct` (`95.0`)
  - `firewallBurstCount` (`25`), `firewallBurstWindowSecs` (`60`), `alertCooldownSecs` (`300`).
- **`[auth]`**:
  - `required` (default `true`): enforce local Skopra login/lock on startup & sleep resume.
  - `idleLockMinutes` (default `10`, `0` = disabled): auto-lock inactivity timeout.
- **`[features]`** (Single toggle registry; hot-reconciles collectors & tray without restart):
  - Default **on**: `firewallMonitor = true`, `dnsDiagnostics = true`, `journalViewer = true`, `serviceMonitoring = true` (auto-seeds installed critical Linux server daemons), `securityScanner = true`.
  - Default **off**: `vpnManager = false`, `dashboards = false`, `dockerLogs = false`.
- **`[author]`**:
  - `name` (`"Nithiyarasan"`), `email` (`"nithiyarasan@tible.com"`), `githubUrl` (`"https://github.com/nithiyarasanb"`), `linkedinUrl`, `websiteUrl`, `otherProfiles`.
- **`[securityScanner]`**:
  - `enabled` (`true`), `scheduleMode` (`"daily"` | `"manual"` | `"hourly"` | `"weekly"`), `avEngine` (`"auto"` | `"native"` | `"clamav"` | `"both"`), `scanPaths`, `scanCves` (`true`), `cveOnlineLookup` (`true`), `maxFileSizeMb` (`50`), `notifyOnFindings` (`true`).
- **`[network]`**:
  - `pingTargets`, `ufwLogPath` (`"/var/log/ufw.log"`), `ipLookupMode` (`"hybrid"` | `"dns-asn-only"` | `"local-only"`), `ipLookupCacheHours` (`24`), `firewallCaptureJournalKernel` (`true`).
- **`[vpn]`**:
  - `connectTimeoutSecs` (default `120`): bounded timeout for OpenVPN3 connect/OAuth flow.
  - `allowCompression` (default `"asym"`): automatically configures OpenVPN3 `--allow-compression` (`"asym"`, `"yes"`, or `"no"`) via D-Bus on import and connect.
- **`serviceTargets`** (`string[]`): Validated systemd unit names watched by the Service Monitoring collector (populated empty or auto-suggested via `discover_services`).
- **`[docker]`**:
  - `socketPath` (auto-detects rootless `$XDG_RUNTIME_DIR/docker.sock`, fallback `/var/run/docker.sock`)
  - `maxStreams` (`3`), `redactSecrets` (`true`), `pollSecs` (`5`), `statsMaxContainers` (`20`).
- **`[notifications]`**:
  - `enabled` (`true`), `mirrorInAppToasts` (`false`), `minSeverity` (`"warning"`), `showDesktopResolved` (`false`), `persistCritical` (`true`), `showDetailsWhenLocked` (`false`), `quietHoursEnabled` (`false`), `quietHoursStart` (`"22:00"`), `quietHoursEnd` (`"07:00"`), plus per-category map (`alerts`, `system`, `network`, `vpn`, `services`, `docker`, `firewall`, `dns`, `journal`).
- **`[security]`**:
  - `firewallReadOnly = true`, `autoRestartServices = false`, `autoModifyDns = false`, `exposeLocalApi = false`.

## Independent `systemd-journald` Retention

Skopra does **not** duplicate systemd logs into SQLite and does **not** overwrite `/etc/systemd/journald.conf`:

```ini
# /etc/systemd/journald.conf.d/99-skopra-retention.conf
[Journal]
SystemMaxUse=500M
MaxRetentionSec=7day
```

Apply manually with `sudo systemctl restart systemd-journald`.
