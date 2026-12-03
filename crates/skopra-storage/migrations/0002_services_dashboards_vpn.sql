CREATE TABLE IF NOT EXISTS service_metrics (
    ts INTEGER NOT NULL,
    service TEXT NOT NULL,
    state TEXT NOT NULL,
    cpu_percent REAL,
    memory_bytes INTEGER,
    tasks INTEGER,
    io_read_bps REAL,
    io_write_bps REAL,
    restarts INTEGER,
    PRIMARY KEY (service, ts)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_service_metrics_ts ON service_metrics(ts);

CREATE TABLE IF NOT EXISTS dashboards (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    builtin INTEGER NOT NULL DEFAULT 0,
    layout_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vpn_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    profile TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_vpn_events_ts ON vpn_events(ts);
