use std::collections::{HashMap, HashSet};
use std::time::Instant;

use nix::sys::statvfs::statvfs;
use tracing::debug;

use sentinel_core::DiskInfo;

#[derive(Debug, Clone, Copy)]
struct DiskStatSample {
    sectors_read: u64,
    sectors_written: u64,
}

/// Collects mounted filesystem space, inode saturation (`statvfs`), and `/proc/diskstats` I/O rates.
pub struct DiskCollector {
    prev_stats: HashMap<String, DiskStatSample>,
    prev_ts: Option<Instant>,
}

impl DiskCollector {
    pub fn new() -> Self {
        Self {
            prev_stats: HashMap::new(),
            prev_ts: None,
        }
    }

    pub fn reset_baselines(&mut self) {
        self.prev_stats.clear();
        self.prev_ts = None;
    }

    /// Returns `(disks, aggregate_read_bps, aggregate_write_bps)`.
    pub fn collect(&mut self) -> (Vec<DiskInfo>, f64, f64) {
        let now = Instant::now();
        let elapsed = self
            .prev_ts
            .map(|t| now.duration_since(t).as_secs_f64())
            .filter(|&s| s >= 0.1);

        let current_diskstats = read_proc_diskstats();
        let mut device_rates: HashMap<String, (f64, f64)> = HashMap::new();
        let mut total_read_bps = 0.0;
        let mut total_write_bps = 0.0;

        if let Some(dt) = elapsed {
            for (dev, cur) in &current_diskstats {
                if let Some(prev) = self.prev_stats.get(dev) {
                    let read_delta = cur.sectors_read.saturating_sub(prev.sectors_read) * 512;
                    let write_delta = cur.sectors_written.saturating_sub(prev.sectors_written) * 512;
                    let r_bps = read_delta as f64 / dt;
                    let w_bps = write_delta as f64 / dt;
                    device_rates.insert(dev.clone(), (r_bps, w_bps));
                    if is_whole_block_device(dev) {
                        total_read_bps += r_bps;
                        total_write_bps += w_bps;
                    }
                }
            }
        }

        self.prev_stats = current_diskstats;
        self.prev_ts = Some(now);

        let mounts = read_real_mounts();
        let mut disks = Vec::with_capacity(mounts.len());
        let mut seen_mounts = HashSet::new();

        for (device, mount_point, fs_type) in mounts {
            if !seen_mounts.insert(mount_point.clone()) {
                continue;
            }
            let Ok(v) = statvfs(mount_point.as_str()) else {
                continue;
            };
            let frsize = v.fragment_size() as u64;
            let total_bytes = (v.blocks() as u64).saturating_mul(frsize);
            if total_bytes == 0 {
                continue;
            }
            let avail_bytes = (v.blocks_available() as u64).saturating_mul(frsize);
            let free_bytes = (v.blocks_free() as u64).saturating_mul(frsize);
            let used_bytes = total_bytes.saturating_sub(free_bytes);
            let non_root_total = used_bytes.saturating_add(avail_bytes);
            let usage_pct = if non_root_total > 0 {
                (used_bytes as f64 / non_root_total as f64) * 100.0
            } else {
                0.0
            };

            let inodes_total = v.files() as u64;
            let inodes_free = v.files_free() as u64;
            let inodes_used = inodes_total.saturating_sub(inodes_free);
            let inode_usage_pct = if inodes_total > 0 {
                (inodes_used as f64 / inodes_total as f64) * 100.0
            } else {
                0.0
            };

            let dev_short = device.strip_prefix("/dev/").unwrap_or(&device);
            let (read_bps, write_bps) = device_rates
                .get(dev_short)
                .copied()
                .unwrap_or((0.0, 0.0));

            disks.push(DiskInfo {
                mount_point,
                device,
                fs_type,
                total_bytes,
                used_bytes,
                available_bytes: avail_bytes,
                usage_pct,
                inodes_total,
                inodes_used,
                inodes_free,
                inode_usage_pct,
                read_bytes_per_sec: read_bps,
                write_bytes_per_sec: write_bps,
            });
        }

        (disks, total_read_bps, total_write_bps)
    }
}

impl Default for DiskCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn read_real_mounts() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let ignored_fs = [
        "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "securityfs", "cgroup", "cgroup2",
        "pstore", "efivarfs", "bpf", "autofs", "debugfs", "tracefs", "hugetlbfs", "mqueue",
        "fusectl", "configfs", "ramfs", "squashfs", "overlay", "nsfs", "rpc_pipefs", "binfmt_misc",
    ];
    let Ok(mounts) = procfs::mounts() else {
        debug!("failed to read /proc/mounts");
        return out;
    };

    for m in mounts {
        if ignored_fs.contains(&m.fs_vfstype.as_str()) {
            continue;
        }
        if m.fs_file.starts_with("/snap/") || m.fs_file.starts_with("/var/lib/docker/") {
            continue;
        }
        if !m.fs_spec.starts_with("/dev/") && m.fs_vfstype != "zfs" && m.fs_vfstype != "nfs4" {
            continue;
        }
        out.push((m.fs_spec, m.fs_file, m.fs_vfstype));
    }
    out
}

fn read_proc_diskstats() -> HashMap<String, DiskStatSample> {
    let mut map = HashMap::new();
    let Ok(stats) = procfs::diskstats() else {
        return map;
    };
    for stat in stats {
        map.insert(
            stat.name,
            DiskStatSample {
                sectors_read: stat.sectors_read,
                sectors_written: stat.sectors_written,
            },
        );
    }
    map
}

fn is_whole_block_device(dev: &str) -> bool {
    if dev.starts_with("loop") || dev.starts_with("ram") || dev.starts_with("dm-") {
        return false;
    }
    if dev.starts_with("nvme") {
        // nvme0n1 is whole disk, nvme0n1p1 is partition
        return !dev.contains('p')
            || dev
                .rsplit_once('p')
                .map(|(_, suffix)| !suffix.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(true);
    }
    // sda/vda/xvda vs sda1
    !dev.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_real_filesystems_and_inodes() {
        let mut collector = DiskCollector::new();
        let (disks, _, _) = collector.collect();
        assert!(!disks.is_empty(), "expected at least root mount");
        let root = disks.iter().find(|d| d.mount_point == "/");
        assert!(root.is_some(), "expected / mount");
        let root = root.unwrap();
        assert!(root.total_bytes > 0);
        assert!(root.inodes_total > 0);
    }
}
