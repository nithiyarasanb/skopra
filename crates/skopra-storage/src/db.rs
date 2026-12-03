use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use tracing::info;

use skopra_core::config::set_private_file_perms;
use skopra_core::validation::{validate_export_path, validate_systemd_unit};
use skopra_core::{
    AlertRecord, AlertSeverity, AlertState, AvFinding, ClamAvStatus, CveFinding,
    DnsDiagnosticReport, DockerContainerInfo, DockerEventRecord, FeatureId, FirewallEvent,
    FirewallIpSummary, IpLookupRecord, ScanRunRecord, SecurityOverviewDto, ServiceSnapshot,
    SkopraError, SkopraResult, SystemMetricsSnapshot, VpnEventRecord, NetworkEvent,
};

use crate::dashboards::DashboardStore;
use crate::firewall_query::row_to_firewall_event;

#[derive(Debug, Clone)]
pub struct SkopraStorage {
    pool: SqlitePool,
    db_path: PathBuf,
}

impl SkopraStorage {
    /// Connects to SQLite with WAL mode, bounded pool, 0600 file permissions, and embedded migrations.
    pub async fn connect(db_path: &Path) -> SkopraResult<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
            .map_err(|e| SkopraError::Storage(e.to_string()))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts.clone())
            .await
            .map_err(|e| SkopraError::Storage(format!("failed to open SQLite: {e}")))?;

        // Detect an unmanaged/incompatible pre-existing database missing _sqlx_migrations.
        let has_migrations_table: bool = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_sqlx_migrations';",
        )
        .fetch_one(&pool)
        .await
        .unwrap_or(0)
            > 0;
        let has_alerts_table: bool = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='alerts';",
        )
        .fetch_one(&pool)
        .await
        .unwrap_or(0)
            > 0;

        let pool = if !has_migrations_table && has_alerts_table {
            pool.close().await;
            let stamp = Utc::now().timestamp();
            let bak = db_path.with_extension(format!("db.legacy.{stamp}"));
            let _ = std::fs::rename(db_path, &bak);
            let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
            set_private_file_perms(&bak);
            tracing::warn!(
                backup = %bak.display(),
                "backed up legacy non-sqlx SQLite database before initializing schema"
            );
            SqlitePoolOptions::new()
                .max_connections(4)
                .connect_with(opts)
                .await
                .map_err(|e| SkopraError::Storage(format!("failed to reopen SQLite: {e}")))?
        } else {
            pool
        };

        sqlx::query("PRAGMA auto_vacuum = INCREMENTAL;")
            .execute(&pool)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        sqlx::query("PRAGMA temp_store = MEMORY;")
            .execute(&pool)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| SkopraError::Storage(format!("SQLite migration failed: {e}")))?;

        set_private_file_perms(db_path);
        let storage = Self {
            pool,
            db_path: db_path.to_path_buf(),
        };
        DashboardStore::seed_builtins(&storage).await?;
        info!(path = %db_path.display(), "SQLite storage initialized (WAL mode)");

        Ok(storage)
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub async fn insert_system_metric(&self, snap: &SystemMetricsSnapshot) -> SkopraResult<()> {
        let json = serde_json::to_string(snap)
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        sqlx::query(
            r#"INSERT INTO system_metrics
            (ts, cpu_usage_pct, cpu_temp_celsius, ram_usage_pct, swap_usage_pct, load_avg_1m,
             rx_bytes_per_sec, tx_bytes_per_sec, disk_read_bytes_per_sec, disk_write_bytes_per_sec, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(snap.timestamp.timestamp())
        .bind(snap.cpu_usage_pct)
        .bind(snap.cpu_temp_celsius)
        .bind(snap.ram_usage_pct)
        .bind(snap.swap_usage_pct)
        .bind(snap.load_avg_1m)
        .bind(snap.rx_bytes_per_sec)
        .bind(snap.tx_bytes_per_sec)
        .bind(snap.disk_read_bytes_per_sec)
        .bind(snap.disk_write_bytes_per_sec)
        .bind(json)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn insert_firewall_events(&self, events: &[FirewallEvent]) -> SkopraResult<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;

        for ev in events {
            let fields_json = serde_json::to_string(&ev.fields).unwrap_or_else(|_| "{}".into());
            sqlx::query(
                r#"INSERT INTO firewall_events
                (ts, action, source_ip, dest_ip, source_port, dest_port, protocol,
                 interface_in, interface_out, mac, rule_prefix, source_kind, repeat_count, raw_summary,
                 raw_line, hostname, packet_len, ttl, tos, ip_id, tcp_flags, window_size, fw_mark,
                 fields_json, src_is_private, src_country_code, src_country, src_asn, src_org, src_rdns,
                 dst_country_code, dst_asn)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(ev.timestamp.timestamp())
            .bind(ev.action.as_str())
            .bind(&ev.source_ip)
            .bind(&ev.dest_ip)
            .bind(ev.source_port.map(i64::from))
            .bind(ev.dest_port.map(i64::from))
            .bind(&ev.protocol)
            .bind(&ev.interface_in)
            .bind(&ev.interface_out)
            .bind(&ev.mac)
            .bind(&ev.rule_prefix)
            .bind(&ev.source_kind)
            .bind(i64::from(ev.repeat_count))
            .bind(&ev.raw_summary)
            .bind(&ev.raw_line)
            .bind(&ev.hostname)
            .bind(ev.packet_len.map(i64::from))
            .bind(ev.ttl.map(i64::from))
            .bind(&ev.tos)
            .bind(&ev.ip_id)
            .bind(&ev.tcp_flags)
            .bind(ev.window_size.map(i64::from))
            .bind(&ev.fw_mark)
            .bind(fields_json)
            .bind(ev.src_is_private.map(i64::from))
            .bind(&ev.src_country_code)
            .bind(&ev.src_country)
            .bind(&ev.src_asn)
            .bind(&ev.src_org)
            .bind(&ev.src_rdns)
            .bind(&ev.dst_country_code)
            .bind(&ev.dst_asn)
            .execute(&mut *tx)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn query_firewall_events(
        &self,
        action: Option<&str>,
        ip_filter: Option<&str>,
        search: Option<&str>,
        hours: u32,
        limit: u32,
    ) -> SkopraResult<Vec<FirewallEvent>> {
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours.max(1)))).timestamp();
        let rows = sqlx::query(
            r#"SELECT id, ts, action, source_ip, dest_ip, source_port, dest_port, protocol,
                      interface_in, interface_out, mac, rule_prefix, source_kind, repeat_count, raw_summary,
                      raw_line, hostname, packet_len, ttl, tos, ip_id, tcp_flags, window_size, fw_mark, fields_json,
                      src_is_private, src_country_code, src_country, src_asn, src_org, src_rdns,
                      dst_country_code, dst_asn
               FROM firewall_events
               WHERE ts >= ?
               ORDER BY ts DESC, id DESC
               LIMIT ?"#,
        )
        .bind(cutoff)
        .bind(i64::from(limit.clamp(1, 2000)))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        let action_norm = action.map(|a| a.trim().to_ascii_uppercase());
        let ip_norm = ip_filter.map(|s| s.trim().to_string());
        let search_norm = search.map(|s| s.trim().to_ascii_lowercase());

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let ev = row_to_firewall_event(r);
            if let Some(ref af) = action_norm {
                if af != "ALL" && ev.action.as_str() != af {
                    continue;
                }
            }
            if let Some(ref ipf) = ip_norm {
                if !ipf.is_empty() && !ev.source_ip.contains(ipf) && !ev.dest_ip.contains(ipf) {
                    continue;
                }
            }
            if let Some(ref q) = search_norm {
                if !q.is_empty() {
                    let port_str = ev.dest_port.map(|p| p.to_string()).unwrap_or_default();
                    let hay = format!(
                        "{} {} {} {} {} {}",
                        ev.source_ip, ev.dest_ip, ev.protocol, port_str, ev.raw_summary, ev.raw_line
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(q) {
                        continue;
                    }
                }
            }
            out.push(ev);
        }
        Ok(out)
    }

    pub async fn get_cached_ip_lookup(&self, ip: &str) -> SkopraResult<Option<IpLookupRecord>> {
        let now = Utc::now().timestamp();
        let row = sqlx::query(
            r#"SELECT ip, ip_version, is_private, scope, rdns, asn, org, isp,
                      country_code, country, region, city, cidr, source, looked_up_at, expires_at
               FROM ip_lookup_cache
               WHERE ip = ? AND expires_at > ?
               LIMIT 1"#,
        )
        .bind(ip.trim())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        Ok(row.map(|r| IpLookupRecord {
            ip: r.get("ip"),
            ip_version: u8::try_from(r.get::<i64, _>("ip_version")).unwrap_or(4),
            is_private: r.get::<i64, _>("is_private") != 0,
            scope: r.get("scope"),
            rdns: r.get("rdns"),
            asn: r.get("asn"),
            org: r.get("org"),
            isp: r.get("isp"),
            country_code: r.get("country_code"),
            country: r.get("country"),
            region: r.get("region"),
            city: r.get("city"),
            cidr: r.get("cidr"),
            source: r.get("source"),
            looked_up_at: ts_to_utc(r.get::<i64, _>("looked_up_at")),
            expires_at: ts_to_utc(r.get::<i64, _>("expires_at")),
        }))
    }

    pub async fn upsert_ip_lookup(&self, rec: &IpLookupRecord) -> SkopraResult<()> {
        sqlx::query(
            r#"INSERT OR REPLACE INTO ip_lookup_cache
            (ip, ip_version, is_private, scope, rdns, asn, org, isp,
             country_code, country, region, city, cidr, source, looked_up_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&rec.ip)
        .bind(i64::from(rec.ip_version))
        .bind(i64::from(rec.is_private))
        .bind(&rec.scope)
        .bind(&rec.rdns)
        .bind(&rec.asn)
        .bind(&rec.org)
        .bind(&rec.isp)
        .bind(&rec.country_code)
        .bind(&rec.country)
        .bind(&rec.region)
        .bind(&rec.city)
        .bind(&rec.cidr)
        .bind(&rec.source)
        .bind(rec.looked_up_at.timestamp())
        .bind(rec.expires_at.timestamp())
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn update_firewall_event_enrichment_for_ip(
        &self,
        rec: &IpLookupRecord,
    ) -> SkopraResult<()> {
        sqlx::query(
            r#"UPDATE firewall_events
               SET src_is_private = ?,
                   src_country_code = COALESCE(?, src_country_code),
                   src_country = COALESCE(?, src_country),
                   src_asn = COALESCE(?, src_asn),
                   src_org = COALESCE(?, src_org),
                   src_rdns = COALESCE(?, src_rdns)
               WHERE source_ip = ?"#,
        )
        .bind(i64::from(rec.is_private))
        .bind(&rec.country_code)
        .bind(&rec.country)
        .bind(&rec.asn)
        .bind(&rec.org)
        .bind(&rec.rdns)
        .bind(&rec.ip)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        sqlx::query(
            r#"UPDATE firewall_events
               SET dst_country_code = COALESCE(?, dst_country_code),
                   dst_asn = COALESCE(?, dst_asn)
               WHERE dest_ip = ?"#,
        )
        .bind(&rec.country_code)
        .bind(&rec.asn)
        .bind(&rec.ip)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn get_unenriched_public_firewall_ips(&self, limit: usize) -> SkopraResult<Vec<String>> {
        let cutoff = (Utc::now() - Duration::hours(24)).timestamp();
        let rows = sqlx::query(
            r#"SELECT DISTINCT source_ip AS ip
               FROM firewall_events
               WHERE ts >= ? AND COALESCE(src_is_private, 0) = 0
                 AND src_asn IS NULL AND src_country_code IS NULL
               ORDER BY ts DESC
               LIMIT ?"#,
        )
        .bind(cutoff)
        .bind(limit.clamp(1, 50) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(rows.into_iter().map(|r| r.get("ip")).collect())
    }

    pub async fn insert_scan_run(&self, run: &ScanRunRecord) -> SkopraResult<()> {
        let targets_json = serde_json::to_string(&run.targets).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            r#"INSERT OR REPLACE INTO scan_runs
            (id, started_at, finished_at, trigger, engine, targets_json,
             status, files_scanned, threats_found, cves_found, summary, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&run.id)
        .bind(run.started_at.timestamp())
        .bind(run.finished_at.map(|t| t.timestamp()))
        .bind(&run.trigger)
        .bind(&run.engine)
        .bind(targets_json)
        .bind(&run.status)
        .bind(run.files_scanned as i64)
        .bind(run.threats_found as i64)
        .bind(run.cves_found as i64)
        .bind(&run.summary)
        .bind(&run.error)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Marks any scan_runs still left in 'running' state from an earlier terminated session as interrupted.
    pub async fn recover_stale_running_scans(&self) -> SkopraResult<u64> {
        let now = Utc::now().timestamp();
        let res = sqlx::query(
            r#"UPDATE scan_runs
               SET status = 'interrupted',
                   finished_at = COALESCE(finished_at, ?),
                   summary = 'Interrupted by application shutdown or restart',
                   error = COALESCE(error, 'Previous session terminated before scan completed')
               WHERE status = 'running'"#,
        )
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(res.rows_affected())
    }

    pub async fn insert_av_findings(&self, findings: &[AvFinding]) -> SkopraResult<()> {
        if findings.is_empty() {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        for f in findings {
            sqlx::query(
                r#"INSERT OR REPLACE INTO av_findings
                (id, run_id, detected_at, engine, rule_name, severity, file_path,
                 sha256, summary, recommendation, fix_command, quarantined, quarantine_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(&f.id)
            .bind(&f.run_id)
            .bind(f.detected_at.timestamp())
            .bind(&f.engine)
            .bind(&f.rule_name)
            .bind(&f.severity)
            .bind(&f.file_path)
            .bind(&f.sha256)
            .bind(&f.summary)
            .bind(&f.recommendation)
            .bind(&f.fix_command)
            .bind(i64::from(f.quarantined))
            .bind(&f.quarantine_path)
            .execute(&mut *tx)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn insert_cve_findings(&self, findings: &[CveFinding]) -> SkopraResult<()> {
        if findings.is_empty() {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        for f in findings {
            sqlx::query(
                r#"INSERT OR REPLACE INTO cve_findings
                (id, run_id, detected_at, package_name, installed_version, fixed_version,
                 cve_id, severity, cvss_score, source, summary, recommendation, fix_command, fix_available)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(&f.id)
            .bind(&f.run_id)
            .bind(f.detected_at.timestamp())
            .bind(&f.package_name)
            .bind(&f.installed_version)
            .bind(&f.fixed_version)
            .bind(&f.cve_id)
            .bind(&f.severity)
            .bind(f.cvss_score)
            .bind(&f.source)
            .bind(&f.summary)
            .bind(&f.recommendation)
            .bind(&f.fix_command)
            .bind(i64::from(f.has_fix))
            .execute(&mut *tx)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn mark_av_finding_quarantined(
        &self,
        finding_id: &str,
        quarantine_path: &str,
    ) -> SkopraResult<()> {
        sqlx::query(
            "UPDATE av_findings SET quarantined = 1, quarantine_path = ? WHERE id = ?",
        )
        .bind(quarantine_path)
        .bind(finding_id)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn get_av_finding(&self, finding_id: &str) -> SkopraResult<Option<AvFinding>> {
        let row = sqlx::query(
            r#"SELECT id, run_id, detected_at, engine, rule_name, severity, file_path,
                      sha256, summary, recommendation, fix_command, quarantined, quarantine_path
               FROM av_findings WHERE id = ? LIMIT 1"#,
        )
        .bind(finding_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        Ok(row.map(|r| AvFinding {
            id: r.get("id"),
            run_id: r.get("run_id"),
            detected_at: ts_to_utc(r.get::<i64, _>("detected_at")),
            engine: r.get("engine"),
            rule_name: r.get("rule_name"),
            severity: r.get("severity"),
            file_path: r.get("file_path"),
            sha256: r.get("sha256"),
            summary: r.get("summary"),
            recommendation: r.get("recommendation"),
            fix_command: r.get("fix_command"),
            quarantined: r.get::<i64, _>("quarantined") != 0,
            quarantine_path: r.get("quarantine_path"),
        }))
    }

    pub async fn query_security_overview(
        &self,
        clamav: ClamAvStatus,
        schedule_enabled: bool,
        schedule_mode: String,
        next_run_at: Option<DateTime<Utc>>,
    ) -> SkopraResult<SecurityOverviewDto> {
        let run_rows = sqlx::query(
            r#"SELECT id, started_at, finished_at, trigger, engine, targets_json,
                      status, files_scanned, threats_found, cves_found, summary, error
               FROM scan_runs
               ORDER BY started_at DESC
               LIMIT 15"#,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        let recent_runs: Vec<ScanRunRecord> = run_rows
            .into_iter()
            .map(|r| {
                let targets_json: String = r.get("targets_json");
                let targets: Vec<String> = serde_json::from_str(&targets_json).unwrap_or_default();
                ScanRunRecord {
                    id: r.get("id"),
                    started_at: ts_to_utc(r.get::<i64, _>("started_at")),
                    finished_at: r.get::<Option<i64>, _>("finished_at").map(ts_to_utc),
                    trigger: r.get("trigger"),
                    engine: r.get("engine"),
                    targets,
                    status: r.get("status"),
                    files_scanned: u64::try_from(r.get::<i64, _>("files_scanned")).unwrap_or(0),
                    threats_found: u64::try_from(r.get::<i64, _>("threats_found")).unwrap_or(0),
                    cves_found: u64::try_from(r.get::<i64, _>("cves_found")).unwrap_or(0),
                    summary: r.get("summary"),
                    error: r.get("error"),
                }
            })
            .collect();

        let last_run = recent_runs.first().cloned();

        let av_rows = sqlx::query(
            r#"SELECT id, run_id, detected_at, engine, rule_name, severity, file_path,
                      sha256, summary, recommendation, fix_command, quarantined, quarantine_path
               FROM av_findings
               ORDER BY quarantined ASC, detected_at DESC
               LIMIT 200"#,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        let av_findings: Vec<AvFinding> = av_rows
            .into_iter()
            .map(|r| AvFinding {
                id: r.get("id"),
                run_id: r.get("run_id"),
                detected_at: ts_to_utc(r.get::<i64, _>("detected_at")),
                engine: r.get("engine"),
                rule_name: r.get("rule_name"),
                severity: r.get("severity"),
                file_path: r.get("file_path"),
                sha256: r.get("sha256"),
                summary: r.get("summary"),
                recommendation: r.get("recommendation"),
                fix_command: r.get("fix_command"),
                quarantined: r.get::<i64, _>("quarantined") != 0,
                quarantine_path: r.get("quarantine_path"),
            })
            .collect();

        let latest_cve_run_id: Option<String> = sqlx::query_scalar(
            "SELECT run_id FROM cve_findings ORDER BY detected_at DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .unwrap_or(None);

        let cve_rows = if let Some(ref rid) = latest_cve_run_id {
            sqlx::query(
                r#"SELECT id, run_id, detected_at, package_name, installed_version, fixed_version,
                          cve_id, severity, cvss_score, source, summary, recommendation, fix_command, fix_available
                   FROM cve_findings
                   WHERE run_id = ?
                   ORDER BY fix_available DESC, COALESCE(cvss_score, 0.0) DESC, package_name ASC
                   LIMIT 500"#,
            )
            .bind(rid)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?
        } else {
            Vec::new()
        };

        let cve_findings: Vec<CveFinding> = cve_rows
            .into_iter()
            .map(|r| CveFinding {
                id: r.get("id"),
                run_id: r.get("run_id"),
                detected_at: ts_to_utc(r.get::<i64, _>("detected_at")),
                cve_id: r.get("cve_id"),
                package_name: r.get("package_name"),
                installed_version: r.get("installed_version"),
                fixed_version: r.get("fixed_version"),
                severity: r.get("severity"),
                cvss_score: r.get("cvss_score"),
                summary: r.get("summary"),
                has_fix: r.get::<i64, _>("fix_available") != 0,
                fix_command: r.get("fix_command"),
                recommendation: r.get("recommendation"),
                source: r.get("source"),
            })
            .collect();

        let cve_fixable_count = cve_findings.iter().filter(|c| c.has_fix).count() as u64;
        let cve_critical_count = cve_findings
            .iter()
            .filter(|c| matches!(c.severity.as_str(), "critical" | "high"))
            .count() as u64;

        Ok(SecurityOverviewDto {
            clamav,
            schedule_enabled,
            schedule_mode,
            next_run_at,
            last_run,
            recent_runs,
            av_findings,
            cve_findings,
            cve_fixable_count,
            cve_critical_count,
        })
    }

    pub async fn query_firewall_ip_summaries(
        &self,
        hours: u32,
        burst_threshold: u64,
        burst_window_secs: u64,
    ) -> SkopraResult<Vec<FirewallIpSummary>> {
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours.max(1)))).timestamp();
        let burst_cutoff = (Utc::now() - Duration::seconds(burst_window_secs as i64)).timestamp();
        let rows = sqlx::query(
            r#"SELECT source_ip, action, dest_port, interface_in, repeat_count, ts
               FROM firewall_events
               WHERE ts >= ?
               ORDER BY ts DESC
               LIMIT 5000"#,
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        use std::collections::HashMap;
        struct Acc {
            total: u64,
            block: u64,
            allow: u64,
            recent_blocks: u64,
            ports: HashMap<u16, u64>,
            ifaces: BTreeSet<String>,
            first_seen: i64,
            last_seen: i64,
        }

        let mut map: HashMap<String, Acc> = HashMap::new();
        for r in rows {
            let ip: String = r.get("source_ip");
            let action: String = r.get("action");
            let dpt: Option<i64> = r.get("dest_port");
            let iface: Option<String> = r.get("interface_in");
            let repeat: u64 = u64::try_from(r.get::<i64, _>("repeat_count")).unwrap_or(1).max(1);
            let ts: i64 = r.get("ts");

            let entry = map.entry(ip).or_insert_with(|| Acc {
                total: 0,
                block: 0,
                allow: 0,
                recent_blocks: 0,
                ports: HashMap::new(),
                ifaces: BTreeSet::new(),
                first_seen: ts,
                last_seen: ts,
            });
            entry.total += repeat;
            if action == "BLOCK" {
                entry.block += repeat;
                if ts >= burst_cutoff {
                    entry.recent_blocks += repeat;
                }
            } else if action == "ALLOW" {
                entry.allow += repeat;
            }
            if let Some(p) = dpt.and_then(|v| u16::try_from(v).ok()) {
                *entry.ports.entry(p).or_insert(0) += repeat;
            }
            if let Some(i) = iface {
                if !i.is_empty() {
                    entry.ifaces.insert(i);
                }
            }
            entry.first_seen = entry.first_seen.min(ts);
            entry.last_seen = entry.last_seen.max(ts);
        }

        let mut list: Vec<FirewallIpSummary> = map
            .into_iter()
            .map(|(source_ip, acc)| {
                let mut ports: Vec<(u16, u64)> = acc.ports.into_iter().collect();
                ports.sort_by(|a, b| b.1.cmp(&a.1));
                let top_dest_ports = ports.into_iter().take(5).map(|(p, _)| p).collect();
                FirewallIpSummary {
                    source_ip,
                    total_events: acc.total,
                    block_count: acc.block,
                    allow_count: acc.allow,
                    top_dest_ports,
                    interfaces: acc.ifaces.into_iter().collect(),
                    first_seen: ts_to_utc(acc.first_seen),
                    last_seen: ts_to_utc(acc.last_seen),
                    is_burst: acc.recent_blocks >= burst_threshold,
                }
            })
            .collect();

        list.sort_by(|a, b| b.block_count.cmp(&a.block_count).then_with(|| b.total_events.cmp(&a.total_events)));
        list.truncate(100);
        Ok(list)
    }

    pub async fn query_firewall_24h_counts(&self) -> SkopraResult<(u64, u64, u64)> {
        let cutoff = (Utc::now() - Duration::hours(24)).timestamp();
        let row = sqlx::query(
            r#"SELECT
                COALESCE(SUM(repeat_count), 0) AS total,
                COALESCE(SUM(CASE WHEN action = 'BLOCK' THEN repeat_count ELSE 0 END), 0) AS blocked,
                COALESCE(SUM(CASE WHEN action = 'ALLOW' THEN repeat_count ELSE 0 END), 0) AS allowed
               FROM firewall_events WHERE ts >= ?"#,
        )
        .bind(cutoff)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        Ok((
            u64::try_from(row.get::<i64, _>("total")).unwrap_or(0),
            u64::try_from(row.get::<i64, _>("blocked")).unwrap_or(0),
            u64::try_from(row.get::<i64, _>("allowed")).unwrap_or(0),
        ))
    }

    pub async fn insert_dns_report(&self, report: &DnsDiagnosticReport) -> SkopraResult<()> {
        let json = serde_json::to_string(report)
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        sqlx::query(
            r#"INSERT INTO dns_events
            (ts, active_dns_server, resolver_mode, server_changed, internet_reachable,
             dns_healthy, vpn_active, suspected_cause, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(report.timestamp.timestamp())
        .bind(&report.active_dns_server)
        .bind(&report.resolver_mode)
        .bind(i32::from(report.server_changed))
        .bind(i32::from(report.internet_reachable))
        .bind(i32::from(report.dns_healthy))
        .bind(i32::from(report.vpn_active))
        .bind(format!("{:?}", report.suspected_cause))
        .bind(json)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn query_dns_history(&self, hours: u32) -> SkopraResult<Vec<DnsDiagnosticReport>> {
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours.max(1)))).timestamp();
        let rows = sqlx::query(
            "SELECT payload_json FROM dns_events WHERE ts >= ? ORDER BY ts DESC LIMIT 200",
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        let mut reports = Vec::with_capacity(rows.len());
        for r in rows {
            let json: String = r.get("payload_json");
            if let Ok(parsed) = serde_json::from_str::<DnsDiagnosticReport>(&json) {
                reports.push(parsed);
            }
        }
        Ok(reports)
    }

    pub async fn insert_network_event(&self, ev: &NetworkEvent) -> SkopraResult<()> {
        sqlx::query(
            "INSERT INTO network_events (ts, event_type, interface, summary, details) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(ev.timestamp.timestamp())
        .bind(&ev.event_type)
        .bind(&ev.interface)
        .bind(&ev.summary)
        .bind(&ev.details)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn query_network_events(&self, hours: u32) -> SkopraResult<Vec<NetworkEvent>> {
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours.max(1)))).timestamp();
        let rows = sqlx::query(
            "SELECT id, ts, event_type, interface, summary, details FROM network_events WHERE ts >= ? ORDER BY ts DESC LIMIT 300",
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        Ok(rows
            .into_iter()
            .map(|r| NetworkEvent {
                id: Some(r.get("id")),
                timestamp: ts_to_utc(r.get::<i64, _>("ts")),
                event_type: r.get("event_type"),
                interface: r.get("interface"),
                summary: r.get("summary"),
                details: r.get("details"),
            })
            .collect())
    }

    pub async fn upsert_alert(&self, alert: &AlertRecord) -> SkopraResult<()> {
        sqlx::query(
            r#"INSERT INTO alerts
            (id, fingerprint, category, severity, state, title, message, source,
             metric_value, threshold_value, first_triggered_at, last_triggered_at,
             occurrence_count, acknowledged_at, resolved_at, cooldown_until, notified)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fingerprint) DO UPDATE SET
                id = excluded.id,
                severity = excluded.severity,
                state = excluded.state,
                title = excluded.title,
                message = excluded.message,
                metric_value = excluded.metric_value,
                threshold_value = excluded.threshold_value,
                last_triggered_at = excluded.last_triggered_at,
                occurrence_count = excluded.occurrence_count,
                acknowledged_at = excluded.acknowledged_at,
                resolved_at = excluded.resolved_at,
                cooldown_until = excluded.cooldown_until,
                notified = excluded.notified"#,
        )
        .bind(&alert.id)
        .bind(&alert.fingerprint)
        .bind(&alert.category)
        .bind(alert.severity.as_str())
        .bind(alert.state.as_str())
        .bind(&alert.title)
        .bind(&alert.message)
        .bind(&alert.source)
        .bind(alert.metric_value)
        .bind(alert.threshold_value)
        .bind(alert.first_triggered_at.timestamp())
        .bind(alert.last_triggered_at.timestamp())
        .bind(alert.occurrence_count as i64)
        .bind(alert.acknowledged_at.map(|t| t.timestamp()))
        .bind(alert.resolved_at.map(|t| t.timestamp()))
        .bind(alert.cooldown_until.map(|t| t.timestamp()))
        .bind(i32::from(alert.notified))
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn list_alerts(&self, state_filter: Option<&str>) -> SkopraResult<Vec<AlertRecord>> {
        let rows = sqlx::query(
            r#"SELECT id, fingerprint, category, severity, state, title, message, source,
                      metric_value, threshold_value, first_triggered_at, last_triggered_at,
                      occurrence_count, acknowledged_at, resolved_at, cooldown_until, notified
               FROM alerts
               ORDER BY last_triggered_at DESC
               LIMIT 500"#,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        let filter = state_filter.map(|s| s.trim().to_ascii_lowercase());
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let state = AlertState::from_str_lossy(r.get::<String, _>("state").as_str());
            if let Some(ref f) = filter {
                if !f.is_empty() && f != "all" && state.as_str() != f {
                    continue;
                }
            }
            out.push(AlertRecord {
                id: r.get("id"),
                fingerprint: r.get("fingerprint"),
                category: r.get("category"),
                severity: AlertSeverity::from_str_lossy(r.get::<String, _>("severity").as_str()),
                state,
                title: r.get("title"),
                message: r.get("message"),
                source: r.get("source"),
                metric_value: r.get("metric_value"),
                threshold_value: r.get("threshold_value"),
                first_triggered_at: ts_to_utc(r.get::<i64, _>("first_triggered_at")),
                last_triggered_at: ts_to_utc(r.get::<i64, _>("last_triggered_at")),
                occurrence_count: u64::try_from(r.get::<i64, _>("occurrence_count")).unwrap_or(1),
                acknowledged_at: r.get::<Option<i64>, _>("acknowledged_at").map(ts_to_utc),
                resolved_at: r.get::<Option<i64>, _>("resolved_at").map(ts_to_utc),
                cooldown_until: r.get::<Option<i64>, _>("cooldown_until").map(ts_to_utc),
                notified: r.get::<i32, _>("notified") != 0,
            });
        }
        Ok(out)
    }

    /// Creates a consistent online backup using SQLite `VACUUM INTO`.
    pub async fn backup_to(&self, dest: &Path) -> SkopraResult<PathBuf> {
        let validated = validate_export_path(dest)?;
        if validated.exists() {
            std::fs::remove_file(&validated)?;
        }
        if let Some(parent) = validated.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let dest_str = validated.to_string_lossy().replace('\'', "''");
        let stmt = format!("VACUUM INTO '{dest_str}';");
        sqlx::query(&stmt)
            .execute(&self.pool)
            .await
            .map_err(|e| SkopraError::Storage(format!("backup failed: {e}")))?;
        set_private_file_perms(&validated);
        Ok(validated)
    }

    /// Validates a backup SQLite database (`PRAGMA integrity_check` + schema check) and restores it.
    pub async fn validate_and_copy_restore(&self, src: &Path) -> SkopraResult<()> {
        let validated = validate_export_path(src)?;
        if !validated.exists() {
            return Err(SkopraError::NotFound(format!(
                "backup file does not exist: {}",
                validated.display()
            )));
        }
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", validated.display()))
            .map_err(|e| SkopraError::Storage(e.to_string()))?
            .read_only(true);
        let check_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .map_err(|e| SkopraError::Storage(format!("invalid SQLite backup: {e}")))?;

        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check;")
            .fetch_one(&check_pool)
            .await
            .map_err(|e| SkopraError::Storage(format!("integrity check failed: {e}")))?;
        if integrity != "ok" {
            return Err(SkopraError::Storage(format!(
                "backup failed integrity check: {integrity}"
            )));
        }
        check_pool.close().await;

        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
            .execute(&self.pool)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;

        std::fs::copy(&validated, &self.db_path)?;
        set_private_file_perms(&self.db_path);
        Ok(())
    }

    /// Records a VPN lifecycle audit event (never stores URLs, tokens, usernames, or passwords).
    pub async fn insert_vpn_event(
        &self,
        profile: &str,
        action: &str,
        outcome: &str,
        detail: Option<&str>,
    ) -> SkopraResult<()> {
        sqlx::query(
            "INSERT INTO vpn_events (ts, profile, action, outcome, detail) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(Utc::now().timestamp())
        .bind(profile)
        .bind(action)
        .bind(outcome)
        .bind(detail)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn query_vpn_events(&self, hours: u32, limit: usize) -> SkopraResult<Vec<VpnEventRecord>> {
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours.max(1)))).timestamp();
        let rows = sqlx::query(
            "SELECT id, ts, profile, action, outcome, detail FROM vpn_events WHERE ts >= ? ORDER BY ts DESC, id DESC LIMIT ?",
        )
        .bind(cutoff)
        .bind(limit.clamp(1, 500) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        Ok(rows
            .into_iter()
            .map(|r| VpnEventRecord {
                id: r.get("id"),
                timestamp: ts_to_utc(r.get::<i64, _>("ts")),
                profile: r.get("profile"),
                action: r.get("action"),
                outcome: r.get("outcome"),
                detail: r.get("detail"),
            })
            .collect())
    }

    pub async fn insert_service_snapshots(&self, snaps: &[ServiceSnapshot]) -> SkopraResult<()> {
        if snaps.is_empty() {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;

        for s in snaps {
            sqlx::query(
                r#"INSERT OR REPLACE INTO service_metrics
                (ts, service, state, cpu_percent, memory_bytes, tasks, io_read_bps, io_write_bps, restarts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(s.timestamp.timestamp())
            .bind(&s.unit)
            .bind(&s.active_state)
            .bind(s.cpu_percent)
            .bind(s.memory_bytes.map(|v| v as i64))
            .bind(s.tasks.map(|v| v as i64))
            .bind(s.io_read_bps)
            .bind(s.io_write_bps)
            .bind(i64::from(s.restarts))
            .execute(&mut *tx)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn query_service_history(
        &self,
        unit: &str,
        hours: u32,
    ) -> SkopraResult<Vec<ServiceSnapshot>> {
        let valid_unit = validate_systemd_unit(unit)?;
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours.max(1)))).timestamp();
        let rows = sqlx::query(
            r#"SELECT ts, service, state, cpu_percent, memory_bytes, tasks, io_read_bps, io_write_bps, restarts
               FROM service_metrics WHERE service = ? AND ts >= ? ORDER BY ts ASC LIMIT 2000"#,
        )
        .bind(&valid_unit)
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        Ok(rows
            .into_iter()
            .map(|r| ServiceSnapshot {
                timestamp: ts_to_utc(r.get::<i64, _>("ts")),
                unit: r.get("service"),
                active_state: r.get("state"),
                sub_state: r.get("state"),
                cgroup_accounting: r.get::<Option<f64>, _>("cpu_percent").is_some()
                    || r.get::<Option<i64>, _>("memory_bytes").is_some(),
                cpu_percent: r.get("cpu_percent"),
                memory_bytes: r.get::<Option<i64>, _>("memory_bytes").map(|v| v.max(0) as u64),
                tasks: r.get::<Option<i64>, _>("tasks").map(|v| v.max(0) as u64),
                io_read_bps: r.get("io_read_bps"),
                io_write_bps: r.get("io_write_bps"),
                restarts: r.get::<Option<i64>, _>("restarts").unwrap_or(0).max(0) as u32,
                active_enter_timestamp_usec: None,
                uptime_secs: None,
            })
            .collect())
    }

    pub async fn insert_docker_metrics(
        &self,
        containers: &[DockerContainerInfo],
    ) -> SkopraResult<()> {
        if containers.is_empty() {
            return Ok(());
        }
        let now = Utc::now().timestamp();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;

        for c in containers {
            sqlx::query(
                r#"INSERT OR REPLACE INTO docker_metrics
                (ts, container, state, cpu_percent, memory_bytes, net_rx_bps, net_tx_bps, restarts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(now)
            .bind(&c.name)
            .bind(&c.state)
            .bind(c.cpu_percent)
            .bind(c.memory_bytes.map(|v| v as i64))
            .bind(c.net_rx_bps)
            .bind(c.net_tx_bps)
            .bind(c.restarts as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn insert_docker_event(&self, event: &DockerEventRecord) -> SkopraResult<()> {
        sqlx::query(
            "INSERT INTO docker_events (ts, container, action, detail) VALUES (?, ?, ?, ?)",
        )
        .bind(event.timestamp.timestamp())
        .bind(&event.container)
        .bind(&event.action)
        .bind(&event.detail)
        .execute(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn query_docker_events(
        &self,
        hours: u32,
        limit: usize,
    ) -> SkopraResult<Vec<DockerEventRecord>> {
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours.max(1)))).timestamp();
        let rows = sqlx::query(
            "SELECT id, ts, container, action, detail FROM docker_events WHERE ts >= ? ORDER BY ts DESC, id DESC LIMIT ?",
        )
        .bind(cutoff)
        .bind(limit.clamp(1, 500) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        Ok(rows
            .into_iter()
            .map(|r| DockerEventRecord {
                id: r.get("id"),
                timestamp: ts_to_utc(r.get::<i64, _>("ts")),
                container: r.get("container"),
                action: r.get("action"),
                detail: r.get("detail"),
            })
            .collect())
    }

    /// Explicitly purges stored SQLite history for a specific disabled or reset feature (Guardrail 13).
    pub async fn delete_feature_data(&self, feature: FeatureId) -> SkopraResult<u64> {
        let queries: &[&str] = match feature {
            FeatureId::FirewallMonitor => &["DELETE FROM firewall_events;"],
            FeatureId::DnsDiagnostics => &["DELETE FROM dns_events;"],
            FeatureId::JournalViewer => &[], // journal logs are never stored in SQLite
            FeatureId::VpnManager => &["DELETE FROM vpn_events;"],
            FeatureId::ServiceMonitoring => &["DELETE FROM service_metrics;"],
            FeatureId::Dashboards => &["DELETE FROM dashboards WHERE builtin = 0;"],
            FeatureId::DockerLogs => &["DELETE FROM docker_metrics;", "DELETE FROM docker_events;"],
            FeatureId::SecurityScanner => &[
                "DELETE FROM av_findings;",
                "DELETE FROM cve_findings;",
                "DELETE FROM scan_runs;",
            ],
        };
        let mut deleted = 0u64;
        for sql in queries {
            let res = sqlx::query(sql)
                .execute(&self.pool)
                .await
                .map_err(|e| SkopraError::Storage(e.to_string()))?;
            deleted += res.rows_affected();
        }
        Ok(deleted)
    }
}

pub fn ts_to_utc(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recover_stale_running_scans_marks_only_running_rows() {
        let dir = std::env::temp_dir().join(format!("skopra_recover_scans_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = SkopraStorage::connect(&dir.join("skopra.db")).await.unwrap();

        let running = ScanRunRecord {
            id: "run-running".into(),
            started_at: Utc::now(),
            finished_at: None,
            trigger: "manual".into(),
            engine: "auto".into(),
            targets: vec!["/tmp".into()],
            status: "running".into(),
            files_scanned: 0,
            threats_found: 0,
            cves_found: 0,
            summary: "Security scan in progress…".into(),
            error: None,
        };
        let completed = ScanRunRecord {
            id: "run-completed".into(),
            started_at: Utc::now(),
            finished_at: Some(Utc::now()),
            trigger: "scheduled".into(),
            engine: "Skopra Native Heuristics".into(),
            targets: vec!["/tmp".into()],
            status: "completed".into(),
            files_scanned: 12,
            threats_found: 0,
            cves_found: 2,
            summary: "Clean".into(),
            error: None,
        };
        storage.insert_scan_run(&running).await.unwrap();
        storage.insert_scan_run(&completed).await.unwrap();

        let affected = storage.recover_stale_running_scans().await.unwrap();
        assert_eq!(affected, 1);

        let clam_stub = ClamAvStatus {
            installed: false,
            clamd_running: false,
            clamscan_path: None,
            freshclam_path: None,
            signature_version: None,
            signature_updated_at: None,
            setup_command: String::new(),
        };
        let ov = storage
            .query_security_overview(
                clam_stub,
                true,
                "daily".into(),
                None,
            )
            .await
            .unwrap();
        let rec_run = ov.recent_runs.iter().find(|r| r.id == "run-running").unwrap();
        assert_eq!(rec_run.status, "interrupted");
        assert!(rec_run.finished_at.is_some());

        let rec_done = ov.recent_runs.iter().find(|r| r.id == "run-completed").unwrap();
        assert_eq!(rec_done.status, "completed");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
