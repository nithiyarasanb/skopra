use std::collections::BTreeMap;

use chrono::Utc;
use sqlx::Row;

use sentinel_core::validation::{
    validate_dashboard_id, validate_dashboard_title, validate_label_key, validate_metric_name,
};
use sentinel_core::{
    DashboardDef, MetricSeriesQuery, PanelDef, PanelThreshold, PanelType, SentinelError,
    SentinelResult,
};

use crate::db::{ts_to_utc, SentinelStorage};

/// Persistence and built-in seeding for Grafana-style customizable dashboards.
pub struct DashboardStore;

impl DashboardStore {
    pub async fn seed_builtins(storage: &SentinelStorage) -> SentinelResult<()> {
        let now = Utc::now().timestamp();
        for dash in builtin_dashboards() {
            let layout_json = serde_json::to_string(&dash.panels)
                .map_err(|e| SentinelError::Storage(e.to_string()))?;
            sqlx::query(
                r#"INSERT OR IGNORE INTO dashboards (id, title, builtin, layout_json, updated_at)
                   VALUES (?, ?, 1, ?, ?)"#,
            )
            .bind(&dash.id)
            .bind(&dash.title)
            .bind(&layout_json)
            .bind(now)
            .execute(storage.pool())
            .await
            .map_err(|e| SentinelError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub async fn list(storage: &SentinelStorage, include_docker: bool) -> SentinelResult<Vec<DashboardDef>> {
        let rows = sqlx::query(
            "SELECT id, title, builtin, layout_json, updated_at FROM dashboards ORDER BY builtin DESC, title ASC",
        )
        .fetch_all(storage.pool())
        .await
        .map_err(|e| SentinelError::Storage(e.to_string()))?;

        let mut list = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.get("id");
            if !include_docker && id == "docker" {
                continue;
            }
            let layout_json: String = r.get("layout_json");
            let panels: Vec<PanelDef> = serde_json::from_str(&layout_json).unwrap_or_default();
            list.push(DashboardDef {
                id,
                title: r.get("title"),
                builtin: r.get::<i32, _>("builtin") != 0,
                updated_at: ts_to_utc(r.get::<i64, _>("updated_at")),
                panels,
            });
        }
        Ok(list)
    }

    pub async fn get(storage: &SentinelStorage, id: &str) -> SentinelResult<DashboardDef> {
        let valid_id = validate_dashboard_id(id)?;
        let row = sqlx::query(
            "SELECT id, title, builtin, layout_json, updated_at FROM dashboards WHERE id = ?",
        )
        .bind(&valid_id)
        .fetch_optional(storage.pool())
        .await
        .map_err(|e| SentinelError::Storage(e.to_string()))?
        .ok_or_else(|| SentinelError::NotFound(format!("dashboard '{valid_id}' not found")))?;

        let layout_json: String = row.get("layout_json");
        let panels: Vec<PanelDef> = serde_json::from_str(&layout_json)
            .map_err(|e| SentinelError::Storage(format!("corrupt dashboard layout JSON: {e}")))?;
        Ok(DashboardDef {
            id: row.get("id"),
            title: row.get("title"),
            builtin: row.get::<i32, _>("builtin") != 0,
            updated_at: ts_to_utc(row.get::<i64, _>("updated_at")),
            panels,
        })
    }

    pub async fn save(storage: &SentinelStorage, mut dash: DashboardDef) -> SentinelResult<DashboardDef> {
        dash.id = validate_dashboard_id(&dash.id)?;
        dash.title = validate_dashboard_title(&dash.title)?;
        validate_panels(&dash.panels)?;

        if let Some(existing) = sqlx::query_scalar::<_, i32>("SELECT builtin FROM dashboards WHERE id = ?")
            .bind(&dash.id)
            .fetch_optional(storage.pool())
            .await
            .map_err(|e| SentinelError::Storage(e.to_string()))?
        {
            if existing != 0 {
                return Err(SentinelError::Validation(
                    "built-in dashboards are read-only; duplicate to customize".into(),
                ));
            }
        }

        dash.builtin = false;
        dash.updated_at = Utc::now();
        let layout_json = serde_json::to_string(&dash.panels)
            .map_err(|e| SentinelError::Storage(e.to_string()))?;
        sqlx::query(
            r#"INSERT INTO dashboards (id, title, builtin, layout_json, updated_at)
               VALUES (?, ?, 0, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 title = excluded.title,
                 layout_json = excluded.layout_json,
                 updated_at = excluded.updated_at"#,
        )
        .bind(&dash.id)
        .bind(&dash.title)
        .bind(&layout_json)
        .bind(dash.updated_at.timestamp())
        .execute(storage.pool())
        .await
        .map_err(|e| SentinelError::Storage(e.to_string()))?;

        Ok(dash)
    }

    pub async fn duplicate(
        storage: &SentinelStorage,
        source_id: &str,
        new_title: &str,
    ) -> SentinelResult<DashboardDef> {
        let mut base = Self::get(storage, source_id).await?;
        let valid_title = validate_dashboard_title(new_title)?;
        let slug: String = valid_title
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(44)
            .collect();
        let unique_id = format!(
            "{}-{}",
            if slug.is_empty() { "dash" } else { &slug },
            Utc::now().timestamp() % 100_000
        );
        base.id = validate_dashboard_id(&unique_id)?;
        base.title = valid_title;
        base.builtin = false;
        Self::save(storage, base).await
    }

    pub async fn delete(storage: &SentinelStorage, id: &str) -> SentinelResult<()> {
        let valid_id = validate_dashboard_id(id)?;
        let dash = Self::get(storage, &valid_id).await?;
        if dash.builtin {
            return Err(SentinelError::Validation(
                "built-in dashboards cannot be deleted".into(),
            ));
        }
        sqlx::query("DELETE FROM dashboards WHERE id = ? AND builtin = 0")
            .bind(&valid_id)
            .execute(storage.pool())
            .await
            .map_err(|e| SentinelError::Storage(e.to_string()))?;
        Ok(())
    }
}

fn validate_panels(panels: &[PanelDef]) -> SentinelResult<()> {
    if panels.len() > 32 {
        return Err(SentinelError::Validation(
            "dashboard cannot contain more than 32 panels".into(),
        ));
    }
    for p in panels {
        validate_dashboard_id(&p.id)?;
        validate_dashboard_title(&p.title)?;
        if p.w == 0 || p.w > 12 || p.h == 0 || p.h > 12 {
            return Err(SentinelError::Validation(format!(
                "invalid panel dimensions for '{}'",
                p.title
            )));
        }
        for q in &p.queries {
            validate_metric_name(&q.metric)?;
            for k in q.labels.keys() {
                validate_label_key(k)?;
            }
        }
    }
    Ok(())
}

fn series(metric: &str, alias: Option<&str>, labels: &[(&str, &str)]) -> MetricSeriesQuery {
    let mut map = BTreeMap::new();
    for (k, v) in labels {
        map.insert((*k).to_string(), (*v).to_string());
    }
    MetricSeriesQuery {
        metric: metric.to_string(),
        labels: map,
        alias: alias.map(str::to_string),
    }
}

fn thresh(value: f64, tone: &str, label: &str) -> PanelThreshold {
    PanelThreshold {
        value,
        tone: tone.to_string(),
        label: Some(label.to_string()),
    }
}

pub fn builtin_dashboards() -> Vec<DashboardDef> {
    let now = Utc::now();
    vec![
        DashboardDef {
            id: "host-overview".into(),
            title: "Host Overview".into(),
            builtin: true,
            updated_at: now,
            panels: vec![
                PanelDef {
                    id: "cpu-stat".into(),
                    title: "CPU Utilization".into(),
                    panel_type: PanelType::Stat,
                    x: 0,
                    y: 0,
                    w: 3,
                    h: 2,
                    unit: "%".into(),
                    queries: vec![series("system_cpu_percent", Some("CPU"), &[])],
                    thresholds: vec![thresh(85.0, "warn", "Warn"), thresh(95.0, "crit", "Crit")],
                },
                PanelDef {
                    id: "mem-gauge".into(),
                    title: "Memory Pressure".into(),
                    panel_type: PanelType::Gauge,
                    x: 3,
                    y: 0,
                    w: 3,
                    h: 2,
                    unit: "%".into(),
                    queries: vec![series("system_memory_percent", Some("RAM"), &[])],
                    thresholds: vec![thresh(85.0, "warn", "Warn"), thresh(95.0, "crit", "Crit")],
                },
                PanelDef {
                    id: "cpu-mem-ts".into(),
                    title: "CPU and Memory".into(),
                    panel_type: PanelType::TimeSeries,
                    x: 6,
                    y: 0,
                    w: 6,
                    h: 4,
                    unit: "%".into(),
                    queries: vec![
                        series("system_cpu_percent", Some("CPU %"), &[]),
                        series("system_memory_percent", Some("Memory %"), &[]),
                    ],
                    thresholds: vec![thresh(80.0, "warn", "80% warning")],
                },
                PanelDef {
                    id: "net-disk-ts".into(),
                    title: "Network & Disk Throughput".into(),
                    panel_type: PanelType::TimeSeries,
                    x: 0,
                    y: 4,
                    w: 12,
                    h: 3,
                    unit: "B/s".into(),
                    queries: vec![
                        series("net_rx_bytes_per_sec", Some("Net RX"), &[]),
                        series("net_tx_bytes_per_sec", Some("Net TX"), &[]),
                        series("disk_read_bytes_per_sec", Some("Disk Read"), &[]),
                        series("disk_write_bytes_per_sec", Some("Disk Write"), &[]),
                    ],
                    thresholds: vec![],
                },
            ],
        },
        DashboardDef {
            id: "services".into(),
            title: "Services".into(),
            builtin: true,
            updated_at: now,
            panels: vec![
                PanelDef {
                    id: "svc-timeline".into(),
                    title: "Service State Timeline".into(),
                    panel_type: PanelType::StateTimeline,
                    x: 0,
                    y: 0,
                    w: 12,
                    h: 3,
                    unit: "state".into(),
                    queries: vec![series("service_state", Some("Service State"), &[])],
                    thresholds: vec![],
                },
                PanelDef {
                    id: "svc-cpu".into(),
                    title: "Service CPU %".into(),
                    panel_type: PanelType::TimeSeries,
                    x: 0,
                    y: 3,
                    w: 6,
                    h: 3,
                    unit: "%".into(),
                    queries: vec![series("service_cpu_percent", Some("Service CPU"), &[])],
                    thresholds: vec![thresh(80.0, "warn", "80% warn")],
                },
                PanelDef {
                    id: "svc-mem".into(),
                    title: "Service Memory Bytes".into(),
                    panel_type: PanelType::Bar,
                    x: 6,
                    y: 3,
                    w: 6,
                    h: 3,
                    unit: "bytes".into(),
                    queries: vec![series("service_memory_bytes", Some("Memory"), &[])],
                    thresholds: vec![],
                },
            ],
        },
        DashboardDef {
            id: "network-vpn".into(),
            title: "Network & VPN".into(),
            builtin: true,
            updated_at: now,
            panels: vec![
                PanelDef {
                    id: "net-throughput".into(),
                    title: "Network Throughput".into(),
                    panel_type: PanelType::TimeSeries,
                    x: 0,
                    y: 0,
                    w: 8,
                    h: 3,
                    unit: "B/s".into(),
                    queries: vec![
                        series("net_rx_bytes_per_sec", Some("RX"), &[]),
                        series("net_tx_bytes_per_sec", Some("TX"), &[]),
                    ],
                    thresholds: vec![],
                },
                PanelDef {
                    id: "vpn-state".into(),
                    title: "VPN Connection State".into(),
                    panel_type: PanelType::StateTimeline,
                    x: 8,
                    y: 0,
                    w: 4,
                    h: 3,
                    unit: "state".into(),
                    queries: vec![series("vpn_connected", Some("VPN Connected"), &[])],
                    thresholds: vec![],
                },
            ],
        },
        DashboardDef {
            id: "firewall-dns".into(),
            title: "Firewall & DNS".into(),
            builtin: true,
            updated_at: now,
            panels: vec![
                PanelDef {
                    id: "fw-heatmap".into(),
                    title: "Firewall Blocks by Hour".into(),
                    panel_type: PanelType::Heatmap,
                    x: 0,
                    y: 0,
                    w: 8,
                    h: 3,
                    unit: "events".into(),
                    queries: vec![series("firewall_blocked_events", Some("Blocked Events"), &[])],
                    thresholds: vec![thresh(25.0, "warn", "Burst")],
                },
                PanelDef {
                    id: "dns-health".into(),
                    title: "DNS Health".into(),
                    panel_type: PanelType::StateTimeline,
                    x: 8,
                    y: 0,
                    w: 4,
                    h: 3,
                    unit: "state".into(),
                    queries: vec![series("dns_healthy", Some("DNS Healthy"), &[])],
                    thresholds: vec![],
                },
            ],
        },
        DashboardDef {
            id: "docker".into(),
            title: "Docker".into(),
            builtin: true,
            updated_at: now,
            panels: vec![
                PanelDef {
                    id: "docker-cpu".into(),
                    title: "Container CPU %".into(),
                    panel_type: PanelType::TimeSeries,
                    x: 0,
                    y: 0,
                    w: 6,
                    h: 3,
                    unit: "%".into(),
                    queries: vec![series("docker_container_cpu_percent", Some("CPU %"), &[])],
                    thresholds: vec![],
                },
                PanelDef {
                    id: "docker-mem".into(),
                    title: "Container Memory".into(),
                    panel_type: PanelType::TimeSeries,
                    x: 6,
                    y: 0,
                    w: 6,
                    h: 3,
                    unit: "bytes".into(),
                    queries: vec![series("docker_container_memory_bytes", Some("Memory"), &[])],
                    thresholds: vec![],
                },
            ],
        },
    ]
}
