# Deployment, Packaging & Maintenance

## 1. Install Ubuntu Dependencies (22.04 LTS, 24.04 LTS & 26.04 LTS)

Wait for any active `apt`/`dpkg` or `do-release-upgrade` process to finish first, then run from your normal user shell (the script invokes `sudo` internally only for `apt`):

```bash
chmod +x packaging/*.sh
./packaging/install-deps-ubuntu22.sh
```

## 2. Build Native `.deb` Package (Non-Root User)

> Always run `npm`, `cargo`, and `npx tauri build` as your regular user (for example `pepper`), **not** inside a `root` shell, so Cargo's toolchain remains in `PATH` and `dist/` / `target/` stay user-owned.

```bash
npm install
npm run build
npx tauri build --bundles deb
```

The generated `.deb` package is placed under `target/release/bundle/deb/`.

Install via:

```bash
sudo dpkg -i "target/release/bundle/deb/Strix_0.1.0_amd64.deb" || sudo apt-get install -f -y
```

## 3. Desktop Launcher & Autostart

- Desktop launcher template: `packaging/ubuntu-sentinel.desktop`
- Login autostart: Toggle **Start on Login** in **Settings** (`~/.config/autostart/ubuntu-sentinel.desktop`) with confirmation dialog.
- Tray behavior: Closing the window hides Ubuntu Sentinel to the system tray; select **Quit Ubuntu Sentinel** from the tray menu to stop background monitoring.

## 4. Backup & Restore

```bash
./packaging/backup-restore.sh backup ~/sentinel-backup-$(date +%F)
./packaging/backup-restore.sh restore ~/sentinel-backup-2026-12-03
```

You can also create an online SQLite `VACUUM INTO` backup directly from the **Settings** tab.

## 5. Safe Upgrade & Uninstall

```bash
./packaging/upgrade.sh /path/to/ubuntu-sentinel_0.1.0_amd64.deb
./packaging/uninstall.sh            # Removes app while preserving config & SQLite history
./packaging/uninstall.sh --purge-data  # Prompts before deleting config & SQLite history
```
