CREATE TABLE IF NOT EXISTS docker_metrics (
    ts INTEGER NOT NULL,
    container TEXT NOT NULL,
    state TEXT NOT NULL,
    cpu_percent REAL,
    memory_bytes INTEGER,
    net_rx_bps REAL,
    net_tx_bps REAL,
    restarts INTEGER,
    PRIMARY KEY (container, ts)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_docker_metrics_ts ON docker_metrics(ts);

CREATE TABLE IF NOT EXISTS docker_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    container TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_docker_events_ts ON docker_events(ts);
