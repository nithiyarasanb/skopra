use chrono::{Duration, Utc};
use sqlx::Row;

use skopra_core::validation::{validate_label_key, validate_metric_name};
use skopra_core::{
    MetricDataPoint, MetricHistoryPoint, MetricQueryRequest, MetricSeriesQuery, MetricSeriesResult,
    SkopraError, SkopraResult,
};

use crate::db::{ts_to_utc, SkopraStorage};

const MAX_SERIES_PER_QUERY: usize = 20;
const MAX_POINTS_PER_SERIES: usize = 2000;

/// Historical metrics engine supporting multi-day queries and generic Grafana-style metric queries with downsampling.
pub struct HistoricalMetricsEngine;

impl HistoricalMetricsEngine {
    pub async fn query_range(
        storage: &SkopraStorage,
        hours: u32,
        max_points: usize,
    ) -> SkopraResult<Vec<MetricHistoryPoint>> {
        let hours = hours.clamp(1, 24 * 365);
        let cutoff = (Utc::now() - Duration::hours(i64::from(hours))).timestamp();
        let rows = sqlx::query(
            r#"SELECT ts, cpu_usage_pct, cpu_temp_celsius, ram_usage_pct, swap_usage_pct,
                      load_avg_1m, rx_bytes_per_sec, tx_bytes_per_sec,
                      disk_read_bytes_per_sec, disk_write_bytes_per_sec
               FROM system_metrics
               WHERE ts >= ?
               ORDER BY ts ASC"#,
        )
        .bind(cutoff)
        .fetch_all(storage.pool())
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

        let raw: Vec<MetricHistoryPoint> = rows
            .into_iter()
            .map(|r| MetricHistoryPoint {
                timestamp: ts_to_utc(r.get::<i64, _>("ts")),
                cpu_usage_pct: r.get("cpu_usage_pct"),
                cpu_temp_celsius: r.get("cpu_temp_celsius"),
                ram_usage_pct: r.get("ram_usage_pct"),
                swap_usage_pct: r.get("swap_usage_pct"),
                load_avg_1m: r.get("load_avg_1m"),
                rx_bytes_per_sec: r.get("rx_bytes_per_sec"),
                tx_bytes_per_sec: r.get("tx_bytes_per_sec"),
                disk_read_bytes_per_sec: r.get("disk_read_bytes_per_sec"),
                disk_write_bytes_per_sec: r.get("disk_write_bytes_per_sec"),
            })
            .collect();

        Ok(downsample_points(raw, max_points.max(30)))
    }

    /// Queries aligned, bucket-downsampled time-series across system, service, VPN, firewall, DNS, and Docker metrics.
    pub async fn query_metrics(
        storage: &SkopraStorage,
        req: &MetricQueryRequest,
    ) -> SkopraResult<Vec<MetricSeriesResult>> {
        if req.series.is_empty() {
            return Ok(Vec::new());
        }
        if req.series.len() > MAX_SERIES_PER_QUERY {
            return Err(SkopraError::Validation(format!(
                "query_metrics allows at most {MAX_SERIES_PER_QUERY} series per call"
            )));
        }

        let from_ts = req.from.timestamp();
        let to_ts = req.to.timestamp().max(from_ts + 1);
        let range_secs = (to_ts - from_ts) as u64;
        let min_step = range_secs.div_ceil(MAX_POINTS_PER_SERIES as u64).max(1);
        let step_secs = req.step_secs.unwrap_or(min_step).max(min_step) as i64;

        let mut results = Vec::with_capacity(req.series.len());
        for s in &req.series {
            validate_metric_name(&s.metric)?;
            for k in s.labels.keys() {
                validate_label_key(k)?;
            }
            let res = query_single_series(storage, s, from_ts, to_ts, step_secs).await?;
            results.push(res);
        }
        Ok(results)
    }
}

struct MetricBinding {
    table: &'static str,
    ts_col: &'static str,
    expr: &'static str,
    label_col: Option<&'static str>,
    label_key: Option<&'static str>,
    unit: &'static str,
}

fn resolve_metric_binding(metric: &str) -> Option<MetricBinding> {
    match metric {
        "system_cpu_percent" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(cpu_usage_pct)",
            label_col: None,
            label_key: None,
            unit: "%",
        }),
        "system_cpu_temp_celsius" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(cpu_temp_celsius)",
            label_col: None,
            label_key: None,
            unit: "C",
        }),
        "system_memory_percent" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(ram_usage_pct)",
            label_col: None,
            label_key: None,
            unit: "%",
        }),
        "system_swap_percent" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(swap_usage_pct)",
            label_col: None,
            label_key: None,
            unit: "%",
        }),
        "system_load_1m" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(load_avg_1m)",
            label_col: None,
            label_key: None,
            unit: "load",
        }),
        "net_rx_bytes_per_sec" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(rx_bytes_per_sec)",
            label_col: None,
            label_key: None,
            unit: "B/s",
        }),
        "net_tx_bytes_per_sec" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(tx_bytes_per_sec)",
            label_col: None,
            label_key: None,
            unit: "B/s",
        }),
        "disk_read_bytes_per_sec" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(disk_read_bytes_per_sec)",
            label_col: None,
            label_key: None,
            unit: "B/s",
        }),
        "disk_write_bytes_per_sec" => Some(MetricBinding {
            table: "system_metrics",
            ts_col: "ts",
            expr: "AVG(disk_write_bytes_per_sec)",
            label_col: None,
            label_key: None,
            unit: "B/s",
        }),
        "service_cpu_percent" => Some(MetricBinding {
            table: "service_metrics",
            ts_col: "ts",
            expr: "AVG(cpu_percent)",
            label_col: Some("service"),
            label_key: Some("service"),
            unit: "%",
        }),
        "service_memory_bytes" => Some(MetricBinding {
            table: "service_metrics",
            ts_col: "ts",
            expr: "AVG(CAST(memory_bytes AS REAL))",
            label_col: Some("service"),
            label_key: Some("service"),
            unit: "bytes",
        }),
        "service_tasks" => Some(MetricBinding {
            table: "service_metrics",
            ts_col: "ts",
            expr: "AVG(CAST(tasks AS REAL))",
            label_col: Some("service"),
            label_key: Some("service"),
            unit: "count",
        }),
        "service_io_read_bps" => Some(MetricBinding {
            table: "service_metrics",
            ts_col: "ts",
            expr: "AVG(io_read_bps)",
            label_col: Some("service"),
            label_key: Some("service"),
            unit: "B/s",
        }),
        "service_io_write_bps" => Some(MetricBinding {
            table: "service_metrics",
            ts_col: "ts",
            expr: "AVG(io_write_bps)",
            label_col: Some("service"),
            label_key: Some("service"),
            unit: "B/s",
        }),
        "service_restarts" => Some(MetricBinding {
            table: "service_metrics",
            ts_col: "ts",
            expr: "MAX(CAST(restarts AS REAL))",
            label_col: Some("service"),
            label_key: Some("service"),
            unit: "count",
        }),
        "service_state" => Some(MetricBinding {
            table: "service_metrics",
            ts_col: "ts",
            expr: "MAX(CASE WHEN state = 'active' THEN 1.0 WHEN state = 'failed' THEN -1.0 ELSE 0.0 END)",
            label_col: Some("service"),
            label_key: Some("service"),
            unit: "state",
        }),
        "firewall_blocked_events" => Some(MetricBinding {
            table: "firewall_events",
            ts_col: "ts",
            expr: "SUM(CASE WHEN action = 'BLOCK' THEN MAX(repeat_count, 1) ELSE 0 END)",
            label_col: Some("source_ip"),
            label_key: Some("source_ip"),
            unit: "events",
        }),
        "firewall_allowed_events" => Some(MetricBinding {
            table: "firewall_events",
            ts_col: "ts",
            expr: "SUM(CASE WHEN action = 'ALLOW' THEN MAX(repeat_count, 1) ELSE 0 END)",
            label_col: Some("source_ip"),
            label_key: Some("source_ip"),
            unit: "events",
        }),
        "firewall_total_events" => Some(MetricBinding {
            table: "firewall_events",
            ts_col: "ts",
            expr: "SUM(MAX(repeat_count, 1))",
            label_col: Some("action"),
            label_key: Some("action"),
            unit: "events",
        }),
        "security_av_threats" => Some(MetricBinding {
            table: "av_findings",
            ts_col: "detected_at",
            expr: "SUM(CASE WHEN quarantined = 0 THEN 1 ELSE 0 END)",
            label_col: Some("severity"),
            label_key: Some("severity"),
            unit: "findings",
        }),
        "security_cve_fixable" => Some(MetricBinding {
            table: "cve_findings",
            ts_col: "detected_at",
            expr: "SUM(CASE WHEN fix_available = 1 THEN 1 ELSE 0 END)",
            label_col: Some("severity"),
            label_key: Some("severity"),
            unit: "packages",
        }),
        "dns_healthy" => Some(MetricBinding {
            table: "dns_events",
            ts_col: "ts",
            expr: "MIN(CAST(dns_healthy AS REAL))",
            label_col: Some("active_dns_server"),
            label_key: Some("resolver"),
            unit: "state",
        }),
        "vpn_connected" => Some(MetricBinding {
            table: "vpn_events",
            ts_col: "ts",
            expr: "MAX(CASE WHEN action = 'connect' AND outcome = 'ok' THEN 1.0 WHEN action = 'disconnect' THEN 0.0 ELSE 0.5 END)",
            label_col: Some("profile"),
            label_key: Some("profile"),
            unit: "state",
        }),
        "docker_container_cpu_percent" => Some(MetricBinding {
            table: "docker_metrics",
            ts_col: "ts",
            expr: "AVG(cpu_percent)",
            label_col: Some("container"),
            label_key: Some("container"),
            unit: "%",
        }),
        "docker_container_memory_bytes" => Some(MetricBinding {
            table: "docker_metrics",
            ts_col: "ts",
            expr: "AVG(CAST(memory_bytes AS REAL))",
            label_col: Some("container"),
            label_key: Some("container"),
            unit: "bytes",
        }),
        "docker_container_net_rx_bps" => Some(MetricBinding {
            table: "docker_metrics",
            ts_col: "ts",
            expr: "AVG(net_rx_bps)",
            label_col: Some("container"),
            label_key: Some("container"),
            unit: "B/s",
        }),
        "docker_container_net_tx_bps" => Some(MetricBinding {
            table: "docker_metrics",
            ts_col: "ts",
            expr: "AVG(net_tx_bps)",
            label_col: Some("container"),
            label_key: Some("container"),
            unit: "B/s",
        }),
        "docker_container_restarts" => Some(MetricBinding {
            table: "docker_metrics",
            ts_col: "ts",
            expr: "MAX(CAST(restarts AS REAL))",
            label_col: Some("container"),
            label_key: Some("container"),
            unit: "count",
        }),
        "docker_container_state" => Some(MetricBinding {
            table: "docker_metrics",
            ts_col: "ts",
            expr: "MAX(CASE WHEN state = 'running' THEN 1.0 WHEN state = 'exited' THEN 0.0 ELSE 0.5 END)",
            label_col: Some("container"),
            label_key: Some("container"),
            unit: "state",
        }),
        _ => None,
    }
}

async fn query_single_series(
    storage: &SkopraStorage,
    query: &MetricSeriesQuery,
    from_ts: i64,
    to_ts: i64,
    step_secs: i64,
) -> SkopraResult<MetricSeriesResult> {
    let Some(binding) = resolve_metric_binding(&query.metric) else {
        return Err(SkopraError::Validation(format!(
            "unsupported metric '{}' in query_metrics",
            query.metric
        )));
    };

    let filter_val = binding
        .label_key
        .and_then(|k| query.labels.get(k))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "*");

    let series_label = query
        .alias
        .clone()
        .or_else(|| filter_val.map(|v| format!("{} ({v})", query.metric)))
        .unwrap_or_else(|| query.metric.clone());

    let (sql, has_bind_filter) = match (binding.label_col, filter_val) {
        (Some(col), Some(_)) => (
            format!(
                "SELECT (CAST({ts_col} / ? AS INTEGER) * ?) AS bucket_ts, CAST({expr} AS REAL) AS val \
                 FROM {table} WHERE {ts_col} >= ? AND {ts_col} <= ? AND {col} = ? \
                 GROUP BY bucket_ts ORDER BY bucket_ts ASC LIMIT {MAX_POINTS_PER_SERIES}",
                ts_col = binding.ts_col,
                expr = binding.expr,
                table = binding.table
            ),
            true,
        ),
        _ => (
            format!(
                "SELECT (CAST({ts_col} / ? AS INTEGER) * ?) AS bucket_ts, CAST({expr} AS REAL) AS val \
                 FROM {table} WHERE {ts_col} >= ? AND {ts_col} <= ? \
                 GROUP BY bucket_ts ORDER BY bucket_ts ASC LIMIT {MAX_POINTS_PER_SERIES}",
                ts_col = binding.ts_col,
                expr = binding.expr,
                table = binding.table
            ),
            false,
        ),
    };

    let mut q = sqlx::query(&sql)
        .bind(step_secs)
        .bind(step_secs)
        .bind(from_ts)
        .bind(to_ts);
    if has_bind_filter {
        if let Some(val) = filter_val {
            q = q.bind(val);
        }
    }

    let rows = q
        .fetch_all(storage.pool())
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

    let mut points = Vec::with_capacity(rows.len());
    for r in rows {
        let bucket_ts: i64 = r.get("bucket_ts");
        let val: Option<f64> = r.get("val");
        if let Some(v) = val {
            if v.is_finite() {
                points.push(MetricDataPoint {
                    timestamp: ts_to_utc(bucket_ts),
                    value: v,
                    label: filter_val.map(str::to_string),
                });
            }
        }
    }

    Ok(MetricSeriesResult {
        metric: query.metric.clone(),
        unit: binding.unit.to_string(),
        label: series_label,
        points,
    })
}

/// Bucket-averages time-series metrics when raw count exceeds `max_points` to keep charts fast.
pub fn downsample_points(
    points: Vec<MetricHistoryPoint>,
    max_points: usize,
) -> Vec<MetricHistoryPoint> {
    if points.len() <= max_points || max_points == 0 {
        return points;
    }
    let chunk_size = points.len().div_ceil(max_points);
    let mut result = Vec::with_capacity(max_points);

    for chunk in points.chunks(chunk_size) {
        let len = chunk.len() as f64;
        let mid = &chunk[chunk.len() / 2];
        let mut temps = Vec::new();
        for p in chunk {
            if let Some(t) = p.cpu_temp_celsius {
                temps.push(t);
            }
        }
        let avg_temp = if temps.is_empty() {
            None
        } else {
            Some(temps.iter().sum::<f64>() / temps.len() as f64)
        };

        result.push(MetricHistoryPoint {
            timestamp: mid.timestamp,
            cpu_usage_pct: chunk.iter().map(|p| p.cpu_usage_pct).sum::<f64>() / len,
            cpu_temp_celsius: avg_temp,
            ram_usage_pct: chunk.iter().map(|p| p.ram_usage_pct).sum::<f64>() / len,
            swap_usage_pct: chunk.iter().map(|p| p.swap_usage_pct).sum::<f64>() / len,
            load_avg_1m: chunk.iter().map(|p| p.load_avg_1m).sum::<f64>() / len,
            rx_bytes_per_sec: chunk.iter().map(|p| p.rx_bytes_per_sec).sum::<f64>() / len,
            tx_bytes_per_sec: chunk.iter().map(|p| p.tx_bytes_per_sec).sum::<f64>() / len,
            disk_read_bytes_per_sec: chunk.iter().map(|p| p.disk_read_bytes_per_sec).sum::<f64>() / len,
            disk_write_bytes_per_sec: chunk.iter().map(|p| p.disk_write_bytes_per_sec).sum::<f64>() / len,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn query_metrics_limits() {
        let dir = std::env::temp_dir().join(format!("skopra_qmetrics_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("skopra.db");
        let storage = SkopraStorage::connect(&db_path).await.unwrap();

        // Reject > 20 series in a single call
        let too_many: Vec<MetricSeriesQuery> = (0..21)
            .map(|i| MetricSeriesQuery {
                metric: "system_cpu_percent".to_string(),
                labels: BTreeMap::new(),
                alias: Some(format!("s{i}")),
            })
            .collect();
        let req_bad = MetricQueryRequest {
            series: too_many,
            from: Utc::now() - Duration::hours(1),
            to: Utc::now(),
            step_secs: None,
        };
        assert!(HistoricalMetricsEngine::query_metrics(&storage, &req_bad)
            .await
            .is_err());

        // Verify > 2,000 raw rows downsample to <= 2,000 returned points
        let base_ts = Utc::now().timestamp() - 3000;
        let mut tx = storage.pool().begin().await.unwrap();
        for offset in 0..2500i64 {
            sqlx::query(
                "INSERT INTO system_metrics (ts, cpu_usage_pct, cpu_temp_celsius, ram_usage_pct, swap_usage_pct, load_avg_1m, rx_bytes_per_sec, tx_bytes_per_sec, disk_read_bytes_per_sec, disk_write_bytes_per_sec, payload_json) VALUES (?, ?, NULL, 40.0, 0.0, 0.5, 0.0, 0.0, 0.0, 0.0, '{}')",
            )
            .bind(base_ts + offset)
            .bind((offset % 100) as f64)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();

        let req_ok = MetricQueryRequest {
            series: vec![MetricSeriesQuery {
                metric: "system_cpu_percent".to_string(),
                labels: BTreeMap::new(),
                alias: Some("CPU".to_string()),
            }],
            from: ts_to_utc(base_ts),
            to: ts_to_utc(base_ts + 2500),
            step_secs: Some(1),
        };
        let res = HistoricalMetricsEngine::query_metrics(&storage, &req_ok)
            .await
            .unwrap();
        assert_eq!(res.len(), 1);
        assert!(res[0].points.len() <= MAX_POINTS_PER_SERIES);
        assert!(!res[0].points.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
