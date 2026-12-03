CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    cpu_usage_pct REAL NOT NULL,
    cpu_temp_celsius REAL,
    ram_usage_pct REAL NOT NULL,
    swap_usage_pct REAL NOT NULL,
    load_avg_1m REAL NOT NULL,
    rx_bytes_per_sec REAL NOT NULL,
    tx_bytes_per_sec REAL NOT NULL,
    disk_read_bytes_per_sec REAL NOT NULL,
    disk_write_bytes_per_sec REAL NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_system_metrics_ts ON system_metrics(ts);

CREATE TABLE IF NOT EXISTS firewall_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    action TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    dest_ip TEXT NOT NULL,
    source_port INTEGER,
    dest_port INTEGER,
    protocol TEXT NOT NULL,
    interface_in TEXT,
    interface_out TEXT,
    mac TEXT,
    rule_prefix TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    repeat_count INTEGER NOT NULL DEFAULT 1,
    raw_summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_firewall_events_ts ON firewall_events(ts);
CREATE INDEX IF NOT EXISTS idx_firewall_events_src_ip ON firewall_events(source_ip, ts);
CREATE INDEX IF NOT EXISTS idx_firewall_events_action ON firewall_events(action, ts);

CREATE TABLE IF NOT EXISTS dns_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    active_dns_server TEXT,
    resolver_mode TEXT NOT NULL,
    server_changed INTEGER NOT NULL DEFAULT 0,
    internet_reachable INTEGER NOT NULL,
    dns_healthy INTEGER NOT NULL,
    vpn_active INTEGER NOT NULL,
    suspected_cause TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dns_events_ts ON dns_events(ts);

CREATE TABLE IF NOT EXISTS network_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    interface TEXT,
    summary TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_network_events_ts ON network_events(ts);

CREATE TABLE IF NOT EXISTS jvm_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    pid INTEGER NOT NULL,
    display_name TEXT NOT NULL,
    main_class TEXT NOT NULL,
    health TEXT NOT NULL,
    heap_used_bytes INTEGER NOT NULL,
    heap_max_bytes INTEGER NOT NULL,
    heap_usage_pct REAL NOT NULL,
    gc_count INTEGER NOT NULL,
    gc_time_ms INTEGER NOT NULL,
    thread_count INTEGER NOT NULL,
    oom_detected INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jvm_metrics_ts ON jvm_metrics(ts);
CREATE INDEX IF NOT EXISTS idx_jvm_metrics_proc ON jvm_metrics(main_class, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    state TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    source TEXT NOT NULL,
    metric_value REAL,
    threshold_value REAL,
    first_triggered_at INTEGER NOT NULL,
    last_triggered_at INTEGER NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    acknowledged_at INTEGER,
    resolved_at INTEGER,
    cooldown_until INTEGER,
    notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_state ON alerts(state, last_triggered_at);
