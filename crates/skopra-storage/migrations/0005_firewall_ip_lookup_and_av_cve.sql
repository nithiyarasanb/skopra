-- Extend firewall_events for full netfilter fields, raw log lines, and IP lookup enrichment
ALTER TABLE firewall_events ADD COLUMN raw_line TEXT NOT NULL DEFAULT '';
ALTER TABLE firewall_events ADD COLUMN hostname TEXT;
ALTER TABLE firewall_events ADD COLUMN packet_len INTEGER;
ALTER TABLE firewall_events ADD COLUMN ttl INTEGER;
ALTER TABLE firewall_events ADD COLUMN tos TEXT;
ALTER TABLE firewall_events ADD COLUMN ip_id TEXT;
ALTER TABLE firewall_events ADD COLUMN tcp_flags TEXT;
ALTER TABLE firewall_events ADD COLUMN window_size INTEGER;
ALTER TABLE firewall_events ADD COLUMN fw_mark TEXT;
ALTER TABLE firewall_events ADD COLUMN fields_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE firewall_events ADD COLUMN src_is_private INTEGER;
ALTER TABLE firewall_events ADD COLUMN src_country_code TEXT;
ALTER TABLE firewall_events ADD COLUMN src_country TEXT;
ALTER TABLE firewall_events ADD COLUMN src_asn TEXT;
ALTER TABLE firewall_events ADD COLUMN src_org TEXT;
ALTER TABLE firewall_events ADD COLUMN src_rdns TEXT;
ALTER TABLE firewall_events ADD COLUMN dst_country_code TEXT;
ALTER TABLE firewall_events ADD COLUMN dst_asn TEXT;

CREATE INDEX IF NOT EXISTS idx_firewall_events_dpt ON firewall_events(dest_port, ts);
CREATE INDEX IF NOT EXISTS idx_firewall_events_proto ON firewall_events(protocol, ts);
CREATE INDEX IF NOT EXISTS idx_firewall_events_country ON firewall_events(src_country_code, ts);
CREATE INDEX IF NOT EXISTS idx_firewall_events_asn ON firewall_events(src_asn, ts);
CREATE INDEX IF NOT EXISTS idx_firewall_events_source_kind ON firewall_events(source_kind, ts);

-- Cached IP intelligence lookups (reverse DNS, Team Cymru DNS ASN, optional GeoIP)
CREATE TABLE IF NOT EXISTS ip_lookup_cache (
    ip TEXT PRIMARY KEY,
    ip_version INTEGER NOT NULL,
    is_private INTEGER NOT NULL DEFAULT 0,
    scope TEXT NOT NULL,
    rdns TEXT,
    asn TEXT,
    org TEXT,
    isp TEXT,
    country_code TEXT,
    country TEXT,
    region TEXT,
    city TEXT,
    cidr TEXT,
    source TEXT NOT NULL,
    looked_up_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_lookup_cache_expires ON ip_lookup_cache(expires_at);

-- Scheduled & on-demand security scan runs (Antivirus + CVE audit)
CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    trigger TEXT NOT NULL,
    engine TEXT NOT NULL,
    targets_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    threats_found INTEGER NOT NULL DEFAULT 0,
    cves_found INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_scan_runs_started_at ON scan_runs(started_at DESC);

-- Antivirus / native heuristic findings
CREATE TABLE IF NOT EXISTS av_findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    detected_at INTEGER NOT NULL,
    engine TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT,
    summary TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    fix_command TEXT,
    quarantined INTEGER NOT NULL DEFAULT 0,
    quarantine_path TEXT
);
CREATE INDEX IF NOT EXISTS idx_av_findings_run ON av_findings(run_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_av_findings_quarantined ON av_findings(quarantined, detected_at DESC);

-- CVE & security upgrade recommendations
CREATE TABLE IF NOT EXISTS cve_findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    detected_at INTEGER NOT NULL,
    package_name TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    fixed_version TEXT,
    cve_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL,
    source TEXT NOT NULL,
    summary TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    fix_command TEXT,
    fix_available INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cve_findings_run ON cve_findings(run_id);
CREATE INDEX IF NOT EXISTS idx_cve_findings_sev ON cve_findings(severity, fix_available);
