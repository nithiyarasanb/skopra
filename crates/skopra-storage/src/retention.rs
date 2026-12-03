use chrono::{Duration, Utc};
use tracing::info;

use skopra_core::{SkopraError, SkopraResult, StorageStats};

use crate::db::{ts_to_utc, SkopraStorage};

/// Enforces time-based retention (default 7 days) and SQLite size cap limits.
pub struct RetentionManager;

impl RetentionManager {
    pub async fn run_cleanup(
        storage: &SkopraStorage,
        retention_days: u32,
        max_db_size_mb: u64,
    ) -> SkopraResult<StorageStats> {
        let cutoff = (Utc::now() - Duration::days(i64::from(retention_days.max(1)))).timestamp();

        let tables = [
            "system_metrics",
            "firewall_events",
            "dns_events",
            "network_events",
            "service_metrics",
            "vpn_events",
            "docker_metrics",
            "docker_events",
        ];

        let mut deleted_total: u64 = 0;
        for table in tables {
            let query = format!("DELETE FROM {table} WHERE ts < ?;");
            let res = sqlx::query(&query)
                .bind(cutoff)
                .execute(storage.pool())
                .await
                .map_err(|e| SkopraError::Storage(e.to_string()))?;
            deleted_total += res.rows_affected();
        }

        let res_alerts = sqlx::query("DELETE FROM alerts WHERE state = 'resolved' AND last_triggered_at < ?;")
            .bind(cutoff)
            .execute(storage.pool())
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        deleted_total += res_alerts.rows_affected();

        let now_ts = Utc::now().timestamp();
        for sql in [
            "DELETE FROM ip_lookup_cache WHERE expires_at < ?;",
            "DELETE FROM scan_runs WHERE started_at < ?;",
            "DELETE FROM av_findings WHERE detected_at < ?;",
            "DELETE FROM cve_findings WHERE detected_at < ?;",
        ] {
            let bind_ts = if sql.contains("expires_at") { now_ts } else { cutoff };
            if let Ok(r) = sqlx::query(sql).bind(bind_ts).execute(storage.pool()).await {
                deleted_total += r.rows_affected();
            }
        }

        // Enforce database size limit if needed by pruning oldest rows in batches.
        let max_bytes = max_db_size_mb.saturating_mul(1024 * 1024);
        let mut iterations = 0;
        while db_total_size_bytes(storage.db_path()) > max_bytes && iterations < 5 {
            iterations += 1;
            for table in [
                "system_metrics",
                "firewall_events",
                "dns_events",
                "vpn_events",
                "docker_events",
            ] {
                let trim_q = format!(
                    "DELETE FROM {table} WHERE id IN (SELECT id FROM {table} ORDER BY ts ASC LIMIT 1000);"
                );
                let _ = sqlx::query(&trim_q).execute(storage.pool()).await;
            }
            let _ = sqlx::query(
                "DELETE FROM service_metrics WHERE (service, ts) IN (SELECT service, ts FROM service_metrics ORDER BY ts ASC LIMIT 1000);",
            )
            .execute(storage.pool())
            .await;
            let _ = sqlx::query(
                "DELETE FROM docker_metrics WHERE (container, ts) IN (SELECT container, ts FROM docker_metrics ORDER BY ts ASC LIMIT 1000);",
            )
            .execute(storage.pool())
            .await;
            let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
                .execute(storage.pool())
                .await;
            let _ = sqlx::query("PRAGMA incremental_vacuum(512);")
                .execute(storage.pool())
                .await;
        }

        if deleted_total > 0 || iterations > 0 {
            let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
                .execute(storage.pool())
                .await;
            let _ = sqlx::query("PRAGMA incremental_vacuum(256);")
                .execute(storage.pool())
                .await;
            let _ = sqlx::query("PRAGMA optimize;")
                .execute(storage.pool())
                .await;
            info!(deleted_total, iterations, "retention cleanup completed");
        }

        Self::stats(storage, retention_days, max_db_size_mb).await
    }

    pub async fn stats(
        storage: &SkopraStorage,
        retention_days: u32,
        max_db_size_mb: u64,
    ) -> SkopraResult<StorageStats> {
        let pool = storage.pool();
        let metrics_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM system_metrics")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let firewall_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM firewall_events")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let dns_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dns_events")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let network_events_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM network_events")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let alerts_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let ip_lookup_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ip_lookup_cache")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let scan_runs_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_runs")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let cve_findings_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cve_findings")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        let oldest_ts: Option<i64> = sqlx::query_scalar(
            "SELECT MIN(ts) FROM (SELECT MIN(ts) AS ts FROM system_metrics UNION ALL SELECT MIN(ts) FROM firewall_events)",
        )
        .fetch_one(pool)
        .await
        .ok()
        .flatten();

        Ok(StorageStats {
            db_path: storage.db_path().display().to_string(),
            db_size_bytes: db_total_size_bytes(storage.db_path()),
            max_db_size_mb,
            retention_days,
            metrics_count,
            firewall_count,
            dns_count,
            network_events_count,
            alerts_count,
            ip_lookup_count,
            scan_runs_count,
            cve_findings_count,
            oldest_record_ts: oldest_ts.map(ts_to_utc),
        })
    }
}

pub fn db_total_size_bytes(db_path: &std::path::Path) -> u64 {
    let main = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal = std::fs::metadata(format!("{}-wal", db_path.display()))
        .map(|m| m.len())
        .unwrap_or(0);
    let shm = std::fs::metadata(format!("{}-shm", db_path.display()))
        .map(|m| m.len())
        .unwrap_or(0);
    main + wal + shm
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use skopra_core::SystemMetricsSnapshot;

    #[tokio::test]
    async fn retention_deletes_expired_records_and_backups_cleanly() {
        let dir = std::env::temp_dir().join(format!("skopra_db_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("skopra.db");
        let storage = SkopraStorage::connect(&db_path).await.expect("connect sqlite");

        let old_snap = SystemMetricsSnapshot {
            timestamp: Utc::now() - Duration::days(10),
            uptime_secs: 100,
            cpu_usage_pct: 12.0,
            cpu_per_core_pct: vec![12.0],
            cpu_temp_celsius: Some(45.0),
            load_avg_1m: 0.2,
            load_avg_5m: 0.2,
            load_avg_15m: 0.1,
            ram_total_bytes: 1000,
            ram_used_bytes: 500,
            ram_available_bytes: 500,
            ram_usage_pct: 50.0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            swap_usage_pct: 0.0,
            rx_bytes_per_sec: 10.0,
            tx_bytes_per_sec: 5.0,
            disk_read_bytes_per_sec: 0.0,
            disk_write_bytes_per_sec: 0.0,
            process_count: 10,
            battery: None,
        };
        let mut recent_snap = old_snap.clone();
        recent_snap.timestamp = Utc::now();

        storage.insert_system_metric(&old_snap).await.unwrap();
        storage.insert_system_metric(&recent_snap).await.unwrap();

        let stats = RetentionManager::run_cleanup(&storage, 7, 512).await.unwrap();
        assert_eq!(stats.metrics_count, 1);

        let backup_path = dir.join("backup.db");
        storage.backup_to(&backup_path).await.unwrap();
        assert!(backup_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restore_keeps_auth() {
        let dir = std::env::temp_dir().join(format!("skopra_restore_auth_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let auth_path = dir.join("auth.toml");
        let original_auth = b"passwordHash = \"$argon2id$keep-me-intact\"\nfailedCount = 0\n";
        std::fs::write(&auth_path, original_auth).unwrap();

        let db_path = dir.join("skopra.db");
        let storage = SkopraStorage::connect(&db_path).await.unwrap();
        let backup_path = dir.join("backup.db");
        storage.backup_to(&backup_path).await.unwrap();

        storage
            .validate_and_copy_restore(&backup_path)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&auth_path).unwrap(), original_auth);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
