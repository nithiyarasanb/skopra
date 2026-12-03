# Changelog

All notable releases of **Skopra** (*See everything. Miss nothing.*) are documented here.

## v0.1.0 — 2026-12-04

### Initial Skopra Release (`io.skopra.app`)
- **Complete Brand, Packaging & License Identity**: Official Skopra logo/icons, desktop entry ([packaging/skopra.desktop](packaging/skopra.desktop)), XDG config/data storage (`~/.config/skopra`, `~/.local/share/skopra/skopra.db`), registered **Apache-2.0** license (`Copyright 2026 Nithiyarasan`), and editable **Author & Profile Links** settings category.
- **Dual Theme System**: Default **Skopra Smooth** (`skopra-dark`, `skopra-light`, `midnight-oled`) alongside preserved **Classic** (`blue`, `orange`, `matrix`, `high-contrast`) themes.
- **Real-Time Service Map & System Telemetry**: CPU/memory/disk, `rtnetlink` interface & bridge discovery, live TCP/UDP listeners, real-time Service Map topology, OpenVPN3 connect/disconnect/OAuth2 manager, and default monitoring of installed server daemons (`ServiceMonitoring` auto-seeded).
- **Grafana-Style Firewall Explorer & IP Intelligence**: Full netfilter/UFW + kernel `journalctl -k` capture, parameterized LogQL query engine, stacked volume histogram, interactive facets, and SQLite-cached IP Lookup (`PTR`, Team Cymru `ASN`, public `GeoIP`).
- **Scheduled Antivirus & CVE Scanner**: ClamAV integration (`clamdscan`/`clamscan`/`freshclam`) + Skopra Native Heuristics (`EICAR`, temp ELF drops, reverse-shell/miner payloads, `/etc/ld.so.preload`/autostart checks), protected `0700`/`0400` quarantine vault, bounded cold-scan timeouts, startup stale-run recovery, concurrent `dpkg`/`apt`/`pro` + OSV.dev CVE audits, and confirmed `pkexec apt-get install --only-upgrade` actions.
- **Release Installer & CI**: Added [packaging/install.sh](packaging/install.sh) and [.github/workflows/release.yml](.github/workflows/release.yml).
