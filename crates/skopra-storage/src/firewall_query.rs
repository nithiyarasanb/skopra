use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use regex::Regex;
use sqlx::{QueryBuilder, Row, Sqlite};

use skopra_core::validation::validate_firewall_logql;
use skopra_core::{
    FacetCount, FirewallAction, FirewallEvent, FirewallFacets, FirewallHistogramBucket,
    FirewallQueryResult, SkopraError, SkopraResult,
};

use crate::db::{ts_to_utc, SkopraStorage};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterOp {
    Eq,
    Neq,
    Regex,
    NotRegex,
    Contains,
    NotContains,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallField {
    Action,
    SrcIp,
    DstIp,
    AnyIp,
    SrcPort,
    DstPort,
    Proto,
    InterfaceIn,
    InterfaceOut,
    Country,
    Asn,
    Org,
    Rdns,
    TcpFlags,
    Ttl,
    PacketLen,
    SourceKind,
    IsPrivate,
    RulePrefix,
    LineText,
}

#[derive(Debug, Clone)]
pub struct QueryPredicate {
    pub field: FirewallField,
    pub op: FilterOp,
    pub raw_value: String,
    pub compiled_regex: Option<Regex>,
}

#[derive(Debug, Clone)]
pub struct ParsedFirewallQuery {
    /// Conjunctive clauses inside OR alternatives: `(c1 AND c2) OR (c3 AND c4)`
    pub branches: Vec<Vec<QueryPredicate>>,
    pub normalized_query: String,
    pub has_regex: bool,
}

impl ParsedFirewallQuery {
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        validate_firewall_logql(trimmed).map_err(|e| e.to_string())?;
        if trimmed.is_empty() {
            return Ok(Self {
                branches: Vec::new(),
                normalized_query: String::new(),
                has_regex: false,
            });
        }

        let mut branches: Vec<Vec<QueryPredicate>> = vec![Vec::new()];
        let mut rest = trimmed;

        // 1. Optional leading `{label="value", ...}` block
        if rest.starts_with('{') {
            let close_idx = find_closing_brace(rest)
                .ok_or_else(|| "Unclosed `{` in label selector block".to_string())?;
            let inside = &rest[1..close_idx];
            let selectors = parse_label_selectors(inside)?;
            branches[0].extend(selectors);
            rest = rest[close_idx + 1..].trim();
        }

        // 2. Pipeline stages (`|=`, `!=`, `|~`, `!~`), bare `k=v`, `k>=n`, `AND`/`OR`, or bare terms
        let tokens = tokenize_query_rest(rest)?;
        let mut idx = 0;
        while idx < tokens.len() {
            let tok = &tokens[idx];
            if tok.eq_ignore_ascii_case("OR") {
                if !branches.last().map(|b| b.is_empty()).unwrap_or(true) {
                    branches.push(Vec::new());
                }
                idx += 1;
                continue;
            }
            if tok.eq_ignore_ascii_case("AND") {
                idx += 1;
                continue;
            }

            if matches!(tok.as_str(), "|=" | "|~" | "!~" | "!=") {
                idx += 1;
                if idx >= tokens.len() {
                    return Err(format!("Expected pattern after `{tok}`"));
                }
                let val = unquote_token(&tokens[idx]);
                let op = match tok.as_str() {
                    "|=" => FilterOp::Contains,
                    "!=" => FilterOp::NotContains,
                    "|~" => FilterOp::Regex,
                    "!~" => FilterOp::NotRegex,
                    _ => unreachable!(),
                };
                let compiled_regex = if matches!(op, FilterOp::Regex | FilterOp::NotRegex) {
                    Some(Regex::new(&val).map_err(|e| format!("Invalid regex `{val}`: {e}"))?)
                } else {
                    None
                };
                branches.last_mut().unwrap().push(QueryPredicate {
                    field: FirewallField::LineText,
                    op,
                    raw_value: val,
                    compiled_regex,
                });
                idx += 1;
                continue;
            }

            // Support detached operator e.g. `|= "ssh"` or `dpt >= 1024`
            if let Some(pred) = try_parse_kv_token(tok)? {
                branches.last_mut().unwrap().push(pred);
                idx += 1;
                continue;
            }

            // Three-token comparison `key >= value`
            if idx + 2 < tokens.len() && is_operator_tok(&tokens[idx + 1]) {
                let combined = format!("{}{}{}", tokens[idx], tokens[idx + 1], tokens[idx + 2]);
                if let Some(pred) = try_parse_kv_token(&combined)? {
                    branches.last_mut().unwrap().push(pred);
                    idx += 3;
                    continue;
                }
            }

            // Two-token pipeline or prefix match e.g. `|=foo` already handled? Check `|=value` prefix
            if let Some(val) = tok.strip_prefix("|=") {
                branches.last_mut().unwrap().push(QueryPredicate {
                    field: FirewallField::LineText,
                    op: FilterOp::Contains,
                    raw_value: unquote_token(val),
                    compiled_regex: None,
                });
                idx += 1;
                continue;
            }
            if let Some(val) = tok.strip_prefix("|~") {
                let raw = unquote_token(val);
                let rx = Regex::new(&raw).map_err(|e| format!("Invalid regex `{raw}`: {e}"))?;
                branches.last_mut().unwrap().push(QueryPredicate {
                    field: FirewallField::LineText,
                    op: FilterOp::Regex,
                    raw_value: raw,
                    compiled_regex: Some(rx),
                });
                idx += 1;
                continue;
            }
            if let Some(val) = tok.strip_prefix("!~") {
                let raw = unquote_token(val);
                let rx = Regex::new(&raw).map_err(|e| format!("Invalid regex `{raw}`: {e}"))?;
                branches.last_mut().unwrap().push(QueryPredicate {
                    field: FirewallField::LineText,
                    op: FilterOp::NotRegex,
                    raw_value: raw,
                    compiled_regex: Some(rx),
                });
                idx += 1;
                continue;
            }

            // Bare keyword fallback matches anywhere in the log line/summary/fields
            let bare = unquote_token(tok);
            if !bare.is_empty() {
                branches.last_mut().unwrap().push(QueryPredicate {
                    field: FirewallField::LineText,
                    op: FilterOp::Contains,
                    raw_value: bare,
                    compiled_regex: None,
                });
            }
            idx += 1;
        }

        branches.retain(|b| !b.is_empty());
        let has_regex = branches
            .iter()
            .flatten()
            .any(|p| matches!(p.op, FilterOp::Regex | FilterOp::NotRegex));

        Ok(Self {
            branches,
            normalized_query: trimmed.to_string(),
            has_regex,
        })
    }
}

fn find_closing_brace(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut quote_char = '"';
    let mut escaped = false;
    for (idx, ch) in s.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch == '}' {
            return Some(idx);
        }
    }
    None
}

fn parse_label_selectors(inside: &str) -> Result<Vec<QueryPredicate>, String> {
    let mut out = Vec::new();
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    let mut escaped = false;

    for ch in inside.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            current.push(ch);
            escaped = true;
            continue;
        }
        if in_quotes {
            current.push(ch);
            if ch == quote_char {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
            current.push(ch);
            continue;
        }
        if ch == ',' {
            parts.push(current.trim().to_string());
            current.clear();
            continue;
        }
        current.push(ch);
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }

    for part in parts {
        if part.is_empty() {
            continue;
        }
        let pred = try_parse_kv_token(&part)?
            .ok_or_else(|| format!("Invalid label matcher `{part}` in selector block"))?;
        out.push(pred);
    }
    Ok(out)
}

fn tokenize_query_rest(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    let mut escaped = false;

    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if in_quotes {
            cur.push(ch);
            if ch == quote_char {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
            cur.push(ch);
            continue;
        }
        if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if in_quotes {
        return Err("Unterminated quoted string in query".to_string());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn is_operator_tok(s: &str) -> bool {
    matches!(s, "=" | "!=" | "=~" | "!~" | ">=" | "<=" | ">" | "<")
}

fn unquote_token(tok: &str) -> String {
    let t = tok.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        t.to_string()
    }
}

fn map_field_name(key: &str) -> Result<FirewallField, String> {
    match key.trim().to_ascii_lowercase().as_str() {
        "action" | "act" => Ok(FirewallField::Action),
        "src" | "src_ip" | "source_ip" => Ok(FirewallField::SrcIp),
        "dst" | "dst_ip" | "dest_ip" => Ok(FirewallField::DstIp),
        "ip" => Ok(FirewallField::AnyIp),
        "spt" | "src_port" | "source_port" => Ok(FirewallField::SrcPort),
        "dpt" | "dst_port" | "dest_port" | "port" => Ok(FirewallField::DstPort),
        "proto" | "protocol" => Ok(FirewallField::Proto),
        "in" | "interface_in" | "iface" => Ok(FirewallField::InterfaceIn),
        "out" | "interface_out" => Ok(FirewallField::InterfaceOut),
        "country" | "cc" | "src_country_code" => Ok(FirewallField::Country),
        "asn" | "src_asn" => Ok(FirewallField::Asn),
        "org" | "src_org" | "isp" => Ok(FirewallField::Org),
        "rdns" | "src_rdns" | "ptr" => Ok(FirewallField::Rdns),
        "flags" | "tcp_flags" => Ok(FirewallField::TcpFlags),
        "ttl" => Ok(FirewallField::Ttl),
        "len" | "packet_len" => Ok(FirewallField::PacketLen),
        "source" | "source_kind" | "log" => Ok(FirewallField::SourceKind),
        "private" | "is_private" | "src_is_private" => Ok(FirewallField::IsPrivate),
        "rule" | "rule_prefix" => Ok(FirewallField::RulePrefix),
        other => Err(format!("Unsupported firewall query field `{other}`")),
    }
}

fn try_parse_kv_token(tok: &str) -> Result<Option<QueryPredicate>, String> {
    for (op_str, op) in [
        ("=~", FilterOp::Regex),
        ("!~", FilterOp::NotRegex),
        ("!=", FilterOp::Neq),
        (">=", FilterOp::Gte),
        ("<=", FilterOp::Lte),
        ("=", FilterOp::Eq),
        (">", FilterOp::Gt),
        ("<", FilterOp::Lt),
    ] {
        // Avoid matching leading pipeline tokens like `!= "foo"` where left side is empty
        if let Some(pos) = tok.find(op_str) {
            if pos == 0 {
                continue;
            }
            let key = tok[..pos].trim();
            if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let field = map_field_name(key)?;
                let mut raw_value = unquote_token(&tok[pos + op_str.len()..]);
                if field == FirewallField::Asn {
                    raw_value = raw_value
                        .trim()
                        .trim_start_matches("AS")
                        .trim_start_matches("as")
                        .to_string();
                }
                if is_numeric_field(&field) && raw_value.parse::<i64>().is_err() {
                    return Err(format!("Field `{key}` requires an integer, got `{raw_value}`"));
                }
                let compiled_regex = if matches!(op, FilterOp::Regex | FilterOp::NotRegex) {
                    Some(
                        Regex::new(&raw_value)
                            .map_err(|e| format!("Invalid regex `{raw_value}`: {e}"))?,
                    )
                } else {
                    None
                };
                return Ok(Some(QueryPredicate {
                    field,
                    op,
                    raw_value,
                    compiled_regex,
                }));
            }
        }
    }
    Ok(None)
}

fn is_numeric_field(f: &FirewallField) -> bool {
    matches!(
        f,
        FirewallField::SrcPort | FirewallField::DstPort | FirewallField::Ttl | FirewallField::PacketLen
    )
}

/// Executes a LogQL-inspired firewall query safely against SQLite with histogram & top facets.
pub async fn query_firewall_explorer(
    storage: &SkopraStorage,
    query_str: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    limit: u32,
) -> SkopraResult<FirewallQueryResult> {
    let from_ts = from.timestamp();
    let to_ts = to.timestamp().max(from_ts + 1);
    let clamped_limit = limit.clamp(1, 2000);

    let parsed = match ParsedFirewallQuery::parse(query_str) {
        Ok(p) => p,
        Err(err) => {
            return Ok(FirewallQueryResult {
                total_matched: 0,
                events: Vec::new(),
                histogram: Vec::new(),
                facets: FirewallFacets::default(),
                normalized_query: query_str.trim().to_string(),
                query_error: Some(err),
            });
        }
    };

    // Fast SQL path: when all predicates translate cleanly to SQLite expressions (even if regex exists,
    // SQL prefilters the non-regex clauses first).
    let bucket_secs = ((to_ts - from_ts) / 48).max(15);

    if !parsed.has_regex {
        let total_matched = query_total_matched_sql(storage, &parsed, from_ts, to_ts).await?;
        let histogram =
            query_histogram_sql(storage, &parsed, from_ts, to_ts, bucket_secs).await?;
        let facets = query_facets_sql(storage, &parsed, from_ts, to_ts).await?;
        let events =
            query_rows_sql(storage, &parsed, from_ts, to_ts, clamped_limit as i64).await?;

        return Ok(FirewallQueryResult {
            total_matched,
            events,
            histogram,
            facets,
            normalized_query: parsed.normalized_query,
            query_error: None,
        });
    }

    // Hybrid path for regex matchers (`=~`, `!~`, `|~`, `!~`): prefilter via SQL on time & non-regex clauses,
    // then apply compiled regexes over up to 25k candidate rows and aggregate histogram/facets accurately.
    let candidates = query_rows_sql(storage, &parsed, from_ts, to_ts, 25_000).await?;
    let mut matched = Vec::new();
    for ev in candidates {
        if event_matches_parsed(&ev, &parsed) {
            matched.push(ev);
        }
    }

    let total_matched: u64 = matched
        .iter()
        .map(|e| u64::from(e.repeat_count.max(1)))
        .sum();
    let histogram = build_histogram_in_memory(&matched, from_ts, bucket_secs);
    let facets = build_facets_in_memory(&matched);
    matched.truncate(clamped_limit as usize);

    Ok(FirewallQueryResult {
        total_matched,
        events: matched,
        histogram,
        facets,
        normalized_query: parsed.normalized_query,
        query_error: None,
    })
}

fn push_sql_where<'a>(
    qb: &mut QueryBuilder<'a, Sqlite>,
    parsed: &'a ParsedFirewallQuery,
    from_ts: i64,
    to_ts: i64,
) {
    qb.push(" WHERE ts >= ");
    qb.push_bind(from_ts);
    qb.push(" AND ts <= ");
    qb.push_bind(to_ts);

    // Filter out branches containing only non-SQL predicates neatly per OR branch
    let sql_branches: Vec<Vec<&QueryPredicate>> = parsed
        .branches
        .iter()
        .map(|b| {
            b.iter()
                .filter(|p| !matches!(p.op, FilterOp::Regex | FilterOp::NotRegex))
                .collect::<Vec<_>>()
        })
        .collect();

    if sql_branches.is_empty() || sql_branches.iter().any(|b| b.is_empty()) {
        return;
    }

    qb.push(" AND (");
    for (bi, branch) in sql_branches.iter().enumerate() {
        if bi > 0 {
            qb.push(" OR ");
        }
        qb.push("(");
        for (pi, pred) in branch.iter().enumerate() {
            if pi > 0 {
                qb.push(" AND ");
            }
            push_predicate_sql(qb, pred);
        }
        qb.push(")");
    }
    qb.push(")");
}

fn push_predicate_sql<'a>(qb: &mut QueryBuilder<'a, Sqlite>, pred: &'a QueryPredicate) {
    match &pred.field {
        FirewallField::AnyIp => {
            let pat = format!("%{}%", pred.raw_value);
            match pred.op {
                FilterOp::Neq => {
                    qb.push("(source_ip != ");
                    qb.push_bind(pred.raw_value.as_str());
                    qb.push(" AND dest_ip != ");
                    qb.push_bind(pred.raw_value.as_str());
                    qb.push(")");
                }
                FilterOp::Contains => {
                    qb.push("(source_ip LIKE ");
                    qb.push_bind(pat.clone());
                    qb.push(" OR dest_ip LIKE ");
                    qb.push_bind(pat);
                    qb.push(")");
                }
                _ => {
                    qb.push("(source_ip = ");
                    qb.push_bind(pred.raw_value.as_str());
                    qb.push(" OR dest_ip = ");
                    qb.push_bind(pred.raw_value.as_str());
                    qb.push(")");
                }
            }
            return;
        }
        FirewallField::LineText => {
            let pat = format!("%{}%", pred.raw_value);
            if pred.op == FilterOp::NotContains {
                qb.push("NOT ");
            }
            qb.push("(raw_line LIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR raw_summary LIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR source_ip LIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR dest_ip LIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR fields_json LIKE ");
            qb.push_bind(pat);
            qb.push(")");
            return;
        }
        FirewallField::IsPrivate => {
            let want = matches!(
                pred.raw_value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            );
            let target = if pred.op == FilterOp::Neq { !want } else { want };
            qb.push("src_is_private = ");
            qb.push_bind(if target { 1i64 } else { 0i64 });
            return;
        }
        _ => {}
    }

    if is_numeric_field(&pred.field) {
        let col = match pred.field {
            FirewallField::SrcPort => "source_port",
            FirewallField::DstPort => "dest_port",
            FirewallField::Ttl => "ttl",
            FirewallField::PacketLen => "packet_len",
            _ => unreachable!(),
        };
        let num = pred.raw_value.parse::<i64>().unwrap_or(0);
        let op_sql = match pred.op {
            FilterOp::Eq => " = ",
            FilterOp::Neq => " != ",
            FilterOp::Gt => " > ",
            FilterOp::Gte => " >= ",
            FilterOp::Lt => " < ",
            FilterOp::Lte => " <= ",
            _ => " = ",
        };
        qb.push(col);
        qb.push(op_sql);
        qb.push_bind(num);
        return;
    }

    let (col, upper, nullable) = match pred.field {
        FirewallField::Action => ("action", true, false),
        FirewallField::SrcIp => ("source_ip", false, false),
        FirewallField::DstIp => ("dest_ip", false, false),
        FirewallField::Proto => ("protocol", true, false),
        FirewallField::InterfaceIn => ("interface_in", false, true),
        FirewallField::InterfaceOut => ("interface_out", false, true),
        FirewallField::Country => ("src_country_code", true, true),
        FirewallField::Asn => ("src_asn", false, true),
        FirewallField::Org => ("src_org", false, true),
        FirewallField::Rdns => ("src_rdns", false, true),
        FirewallField::TcpFlags => ("tcp_flags", false, true),
        FirewallField::SourceKind => ("source_kind", false, false),
        FirewallField::RulePrefix => ("rule_prefix", false, false),
        _ => unreachable!(),
    };

    let bound = if upper {
        pred.raw_value.to_ascii_uppercase()
    } else {
        pred.raw_value.clone()
    };

    match pred.op {
        FilterOp::Neq => {
            if nullable {
                qb.push("COALESCE(");
                qb.push(col);
                qb.push(", '') != ");
                qb.push_bind(bound);
            } else {
                qb.push(col);
                qb.push(" != ");
                qb.push_bind(bound);
            }
        }
        FilterOp::Contains => {
            qb.push("COALESCE(");
            qb.push(col);
            qb.push(", '') LIKE ");
            qb.push_bind(format!("%{bound}%"));
        }
        FilterOp::NotContains => {
            qb.push("COALESCE(");
            qb.push(col);
            qb.push(", '') NOT LIKE ");
            qb.push_bind(format!("%{bound}%"));
        }
        _ => {
            if pred.field == FirewallField::Org
                || pred.field == FirewallField::Rdns
                || pred.field == FirewallField::TcpFlags
            {
                qb.push("COALESCE(");
                qb.push(col);
                qb.push(", '') LIKE ");
                qb.push_bind(format!("%{bound}%"));
            } else {
                qb.push(col);
                qb.push(" = ");
                qb.push_bind(bound);
            }
        }
    }
}

async fn query_total_matched_sql(
    storage: &SkopraStorage,
    parsed: &ParsedFirewallQuery,
    from_ts: i64,
    to_ts: i64,
) -> SkopraResult<u64> {
    let mut qb: QueryBuilder<'_, Sqlite> =
        QueryBuilder::new("SELECT COALESCE(SUM(MAX(repeat_count, 1)), 0) AS total FROM firewall_events");
    push_sql_where(&mut qb, parsed, from_ts, to_ts);
    let row = qb
        .build()
        .fetch_one(storage.pool())
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;
    Ok(u64::try_from(row.get::<i64, _>("total")).unwrap_or(0))
}

async fn query_histogram_sql(
    storage: &SkopraStorage,
    parsed: &ParsedFirewallQuery,
    from_ts: i64,
    to_ts: i64,
    bucket_secs: i64,
) -> SkopraResult<Vec<FirewallHistogramBucket>> {
    let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
        "SELECT (CAST((ts - ",
    );
    qb.push_bind(from_ts);
    qb.push(") / ");
    qb.push_bind(bucket_secs);
    qb.push(" AS INTEGER) * ");
    qb.push_bind(bucket_secs);
    qb.push(" + ");
    qb.push_bind(from_ts);
    qb.push(") AS bucket_ts, ");
    qb.push("COALESCE(SUM(CASE WHEN action = 'BLOCK' THEN MAX(repeat_count, 1) ELSE 0 END), 0) AS blocked, ");
    qb.push("COALESCE(SUM(CASE WHEN action = 'ALLOW' THEN MAX(repeat_count, 1) ELSE 0 END), 0) AS allowed, ");
    qb.push("COALESCE(SUM(CASE WHEN action NOT IN ('BLOCK', 'ALLOW') THEN MAX(repeat_count, 1) ELSE 0 END), 0) AS audit ");
    qb.push("FROM firewall_events");
    push_sql_where(&mut qb, parsed, from_ts, to_ts);
    qb.push(" GROUP BY bucket_ts ORDER BY bucket_ts ASC LIMIT 240");

    let rows = qb
        .build()
        .fetch_all(storage.pool())
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| {
            let block = u64::try_from(r.get::<i64, _>("blocked")).unwrap_or(0);
            let allow = u64::try_from(r.get::<i64, _>("allowed")).unwrap_or(0);
            let audit = u64::try_from(r.get::<i64, _>("audit")).unwrap_or(0);
            FirewallHistogramBucket {
                timestamp: ts_to_utc(r.get::<i64, _>("bucket_ts")),
                total: block + allow + audit,
                block,
                allow,
                audit,
            }
        })
        .collect())
}

async fn query_facet_list(
    storage: &SkopraStorage,
    parsed: &ParsedFirewallQuery,
    from_ts: i64,
    to_ts: i64,
    expr: &str,
    limit: i64,
) -> SkopraResult<Vec<FacetCount>> {
    let sql_prefix = format!(
        "SELECT CAST({expr} AS TEXT) AS val, COALESCE(SUM(MAX(repeat_count, 1)), 0) AS cnt FROM firewall_events"
    );
    let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(sql_prefix);
    push_sql_where(&mut qb, parsed, from_ts, to_ts);
    qb.push(" AND ");
    qb.push(expr);
    qb.push(" IS NOT NULL AND CAST(");
    qb.push(expr);
    qb.push(" AS TEXT) != '' GROUP BY val ORDER BY cnt DESC LIMIT ");
    qb.push_bind(limit);

    let rows = qb
        .build()
        .fetch_all(storage.pool())
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| FacetCount {
            value: r.get("val"),
            count: u64::try_from(r.get::<i64, _>("cnt")).unwrap_or(0),
            label: None,
        })
        .collect())
}

async fn query_facets_sql(
    storage: &SkopraStorage,
    parsed: &ParsedFirewallQuery,
    from_ts: i64,
    to_ts: i64,
) -> SkopraResult<FirewallFacets> {
    let actions = query_facet_list(storage, parsed, from_ts, to_ts, "action", 8).await?;
    let protocols = query_facet_list(storage, parsed, from_ts, to_ts, "protocol", 8).await?;
    let dest_ports = query_facet_list(storage, parsed, from_ts, to_ts, "dest_port", 10).await?;
    let source_ips = query_facet_list(storage, parsed, from_ts, to_ts, "source_ip", 10).await?;
    let countries =
        query_facet_list(storage, parsed, from_ts, to_ts, "src_country_code", 10).await?;
    let asns = query_facet_list(storage, parsed, from_ts, to_ts, "src_asn", 10).await?;
    let interfaces = query_facet_list(storage, parsed, from_ts, to_ts, "interface_in", 8).await?;
    let tcp_flags = query_facet_list(storage, parsed, from_ts, to_ts, "tcp_flags", 8).await?;

    Ok(FirewallFacets {
        actions,
        protocols,
        dest_ports,
        source_ips,
        countries,
        asns,
        interfaces,
        tcp_flags,
    })
}

async fn query_rows_sql(
    storage: &SkopraStorage,
    parsed: &ParsedFirewallQuery,
    from_ts: i64,
    to_ts: i64,
    limit: i64,
) -> SkopraResult<Vec<FirewallEvent>> {
    let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
        r#"SELECT id, ts, action, source_ip, dest_ip, source_port, dest_port, protocol,
                  interface_in, interface_out, mac, rule_prefix, source_kind, repeat_count, raw_summary,
                  raw_line, hostname, packet_len, ttl, tos, ip_id, tcp_flags, window_size, fw_mark, fields_json,
                  src_is_private, src_country_code, src_country, src_asn, src_org, src_rdns,
                  dst_country_code, dst_asn
           FROM firewall_events"#,
    );
    push_sql_where(&mut qb, parsed, from_ts, to_ts);
    qb.push(" ORDER BY ts DESC, id DESC LIMIT ");
    qb.push_bind(limit);

    let rows = qb
        .build()
        .fetch_all(storage.pool())
        .await
        .map_err(|e| SkopraError::Storage(e.to_string()))?;

    Ok(rows.into_iter().map(row_to_firewall_event).collect())
}

pub fn row_to_firewall_event(r: sqlx::sqlite::SqliteRow) -> FirewallEvent {
    let fields_json: String = r.try_get("fields_json").unwrap_or_default();
    let fields: BTreeMap<String, String> = if fields_json.is_empty() {
        BTreeMap::new()
    } else {
        serde_json::from_str(&fields_json).unwrap_or_default()
    };

    FirewallEvent {
        id: Some(r.get("id")),
        timestamp: ts_to_utc(r.get::<i64, _>("ts")),
        action: FirewallAction::from_str_lossy(r.get::<String, _>("action").as_str()),
        source_ip: r.get("source_ip"),
        dest_ip: r.get("dest_ip"),
        source_port: r
            .get::<Option<i64>, _>("source_port")
            .and_then(|v| u16::try_from(v).ok()),
        dest_port: r
            .get::<Option<i64>, _>("dest_port")
            .and_then(|v| u16::try_from(v).ok()),
        protocol: r.get("protocol"),
        interface_in: r.get("interface_in"),
        interface_out: r.get("interface_out"),
        mac: r.get("mac"),
        rule_prefix: r.get("rule_prefix"),
        source_kind: r.get("source_kind"),
        repeat_count: u32::try_from(r.get::<i64, _>("repeat_count")).unwrap_or(1),
        raw_summary: r.get("raw_summary"),
        raw_line: r.try_get("raw_line").unwrap_or_default(),
        hostname: r.try_get("hostname").ok().flatten(),
        packet_len: r
            .try_get::<Option<i64>, _>("packet_len")
            .ok()
            .flatten()
            .and_then(|v| u32::try_from(v).ok()),
        ttl: r
            .try_get::<Option<i64>, _>("ttl")
            .ok()
            .flatten()
            .and_then(|v| u16::try_from(v).ok()),
        tos: r.try_get("tos").ok().flatten(),
        ip_id: r.try_get("ip_id").ok().flatten(),
        tcp_flags: r.try_get("tcp_flags").ok().flatten(),
        window_size: r
            .try_get::<Option<i64>, _>("window_size")
            .ok()
            .flatten()
            .and_then(|v| u32::try_from(v).ok()),
        fw_mark: r.try_get("fw_mark").ok().flatten(),
        fields,
        src_is_private: r
            .try_get::<Option<i64>, _>("src_is_private")
            .ok()
            .flatten()
            .map(|v| v != 0),
        src_country_code: r.try_get("src_country_code").ok().flatten(),
        src_country: r.try_get("src_country").ok().flatten(),
        src_asn: r.try_get("src_asn").ok().flatten(),
        src_org: r.try_get("src_org").ok().flatten(),
        src_rdns: r.try_get("src_rdns").ok().flatten(),
        dst_country_code: r.try_get("dst_country_code").ok().flatten(),
        dst_asn: r.try_get("dst_asn").ok().flatten(),
    }
}

pub fn event_matches_parsed(ev: &FirewallEvent, parsed: &ParsedFirewallQuery) -> bool {
    if parsed.branches.is_empty() {
        return true;
    }
    parsed
        .branches
        .iter()
        .any(|branch| branch.iter().all(|pred| event_matches_predicate(ev, pred)))
}

fn event_matches_predicate(ev: &FirewallEvent, pred: &QueryPredicate) -> bool {
    if is_numeric_field(&pred.field) {
        let actual: Option<i64> = match pred.field {
            FirewallField::SrcPort => ev.source_port.map(i64::from),
            FirewallField::DstPort => ev.dest_port.map(i64::from),
            FirewallField::Ttl => ev.ttl.map(i64::from),
            FirewallField::PacketLen => ev.packet_len.map(i64::from),
            _ => None,
        };
        let target = pred.raw_value.parse::<i64>().unwrap_or(0);
        return match (actual, &pred.op) {
            (Some(v), FilterOp::Eq) => v == target,
            (Some(v), FilterOp::Neq) => v != target,
            (None, FilterOp::Neq) => true,
            (Some(v), FilterOp::Gt) => v > target,
            (Some(v), FilterOp::Gte) => v >= target,
            (Some(v), FilterOp::Lt) => v < target,
            (Some(v), FilterOp::Lte) => v <= target,
            _ => false,
        };
    }

    if pred.field == FirewallField::IsPrivate {
        let want = matches!(
            pred.raw_value.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        );
        let actual = ev.src_is_private.unwrap_or(false);
        return if pred.op == FilterOp::Neq {
            actual != want
        } else {
            actual == want
        };
    }

    if pred.field == FirewallField::AnyIp {
        return match_str(&ev.source_ip, pred, false) || match_str(&ev.dest_ip, pred, false);
    }

    let haystack: String = match pred.field {
        FirewallField::Action => ev.action.as_str().to_string(),
        FirewallField::SrcIp => ev.source_ip.clone(),
        FirewallField::DstIp => ev.dest_ip.clone(),
        FirewallField::Proto => ev.protocol.clone(),
        FirewallField::InterfaceIn => ev.interface_in.clone().unwrap_or_default(),
        FirewallField::InterfaceOut => ev.interface_out.clone().unwrap_or_default(),
        FirewallField::Country => ev.src_country_code.clone().unwrap_or_default(),
        FirewallField::Asn => ev
            .src_asn
            .as_deref()
            .unwrap_or("")
            .trim_start_matches("AS")
            .trim_start_matches("as")
            .to_string(),
        FirewallField::Org => ev.src_org.clone().unwrap_or_default(),
        FirewallField::Rdns => ev.src_rdns.clone().unwrap_or_default(),
        FirewallField::TcpFlags => ev.tcp_flags.clone().unwrap_or_default(),
        FirewallField::SourceKind => ev.source_kind.clone(),
        FirewallField::RulePrefix => ev.rule_prefix.clone(),
        FirewallField::LineText => {
            let fields_str = serde_json::to_string(&ev.fields).unwrap_or_default();
            format!(
                "{} {} {} {} {}",
                ev.raw_line, ev.raw_summary, ev.source_ip, ev.dest_ip, fields_str
            )
        }
        _ => String::new(),
    };
    let ci = matches!(pred.field, FirewallField::Action | FirewallField::Proto | FirewallField::Country);
    match_str(&haystack, pred, ci)
}

fn match_str(actual: &str, pred: &QueryPredicate, case_insensitive: bool) -> bool {
    match pred.op {
        FilterOp::Eq => {
            if pred.field == FirewallField::Org
                || pred.field == FirewallField::Rdns
                || pred.field == FirewallField::TcpFlags
            {
                actual
                    .to_ascii_lowercase()
                    .contains(&pred.raw_value.to_ascii_lowercase())
            } else if case_insensitive {
                actual.eq_ignore_ascii_case(&pred.raw_value)
            } else {
                actual == pred.raw_value
            }
        }
        FilterOp::Neq => {
            if case_insensitive {
                !actual.eq_ignore_ascii_case(&pred.raw_value)
            } else {
                actual != pred.raw_value
            }
        }
        FilterOp::Contains => actual
            .to_ascii_lowercase()
            .contains(&pred.raw_value.to_ascii_lowercase()),
        FilterOp::NotContains => !actual
            .to_ascii_lowercase()
            .contains(&pred.raw_value.to_ascii_lowercase()),
        FilterOp::Regex => pred
            .compiled_regex
            .as_ref()
            .map(|r| r.is_match(actual))
            .unwrap_or(false),
        FilterOp::NotRegex => pred
            .compiled_regex
            .as_ref()
            .map(|r| !r.is_match(actual))
            .unwrap_or(true),
        _ => false,
    }
}

fn build_histogram_in_memory(
    events: &[FirewallEvent],
    from_ts: i64,
    bucket_secs: i64,
) -> Vec<FirewallHistogramBucket> {
    let mut map: BTreeMap<i64, (u64, u64, u64)> = BTreeMap::new();
    for ev in events {
        let ts = ev.timestamp.timestamp();
        let b = ((ts - from_ts).max(0) / bucket_secs) * bucket_secs + from_ts;
        let entry = map.entry(b).or_insert((0, 0, 0));
        let cnt = u64::from(ev.repeat_count.max(1));
        match ev.action {
            FirewallAction::Block => entry.0 += cnt,
            FirewallAction::Allow => entry.1 += cnt,
            FirewallAction::Audit | FirewallAction::Unknown => entry.2 += cnt,
        }
    }
    map.into_iter()
        .map(|(b, (block, allow, audit))| FirewallHistogramBucket {
            timestamp: ts_to_utc(b),
            total: block + allow + audit,
            block,
            allow,
            audit,
        })
        .collect()
}

fn build_facets_in_memory(events: &[FirewallEvent]) -> FirewallFacets {
    let mut act: HashMap<String, u64> = HashMap::new();
    let mut proto: HashMap<String, u64> = HashMap::new();
    let mut dpt: HashMap<String, u64> = HashMap::new();
    let mut src: HashMap<String, u64> = HashMap::new();
    let mut cc: HashMap<String, u64> = HashMap::new();
    let mut asn: HashMap<String, u64> = HashMap::new();
    let mut iface: HashMap<String, u64> = HashMap::new();
    let mut flags: HashMap<String, u64> = HashMap::new();

    for ev in events {
        let w = u64::from(ev.repeat_count.max(1));
        *act.entry(ev.action.as_str().to_string()).or_insert(0) += w;
        if !ev.protocol.is_empty() {
            *proto.entry(ev.protocol.clone()).or_insert(0) += w;
        }
        if let Some(p) = ev.dest_port {
            *dpt.entry(p.to_string()).or_insert(0) += w;
        }
        *src.entry(ev.source_ip.clone()).or_insert(0) += w;
        if let Some(ref c) = ev.src_country_code {
            *cc.entry(c.clone()).or_insert(0) += w;
        }
        if let Some(ref a) = ev.src_asn {
            *asn.entry(a.clone()).or_insert(0) += w;
        }
        if let Some(ref i) = ev.interface_in {
            if !i.is_empty() {
                *iface.entry(i.clone()).or_insert(0) += w;
            }
        }
        if let Some(ref fl) = ev.tcp_flags {
            if !fl.is_empty() {
                *flags.entry(fl.clone()).or_insert(0) += w;
            }
        }
    }

    let top = |m: HashMap<String, u64>, n: usize| -> Vec<FacetCount> {
        let mut v: Vec<FacetCount> = m
            .into_iter()
            .map(|(value, count)| FacetCount {
                value,
                count,
                label: None,
            })
            .collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
        v.truncate(n);
        v
    };

    FirewallFacets {
        actions: top(act, 8),
        protocols: top(proto, 8),
        dest_ports: top(dpt, 10),
        source_ips: top(src, 10),
        countries: top(cc, 10),
        asns: top(asn, 10),
        interfaces: top(iface, 8),
        tcp_flags: top(flags, 8),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_logql_selector_and_pipeline() {
        let parsed = ParsedFirewallQuery::parse(
            r#"{action="BLOCK", country="CN", proto=~"TCP|UDP"} dpt>=22 |= "SYN""#,
        )
        .unwrap();
        assert!(parsed.has_regex);
        assert_eq!(parsed.branches.len(), 1);
        assert_eq!(parsed.branches[0].len(), 5);
        assert_eq!(parsed.branches[0][0].field, FirewallField::Action);
        assert_eq!(parsed.branches[0][3].field, FirewallField::DstPort);
        assert_eq!(parsed.branches[0][3].op, FilterOp::Gte);
        assert_eq!(parsed.branches[0][4].field, FirewallField::LineText);
        assert_eq!(parsed.branches[0][4].op, FilterOp::Contains);
    }

    #[test]
    fn rejects_invalid_field_and_syntax() {
        assert!(ParsedFirewallQuery::parse("{unknown_col=\"1\"}").is_err());
        assert!(ParsedFirewallQuery::parse("{action=\"BLOCK\"").is_err());
        assert!(ParsedFirewallQuery::parse("dpt>=notanumber").is_err());
        assert!(ParsedFirewallQuery::parse("{\"unterminated").is_err());
    }

    #[tokio::test]
    async fn explorer_queries_histogram_and_facets_from_sqlite() {
        let dir = std::env::temp_dir().join(format!("skopra_fw_explorer_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = SkopraStorage::connect(&dir.join("skopra.db"))
            .await
            .expect("connect sqlite");

        let now = Utc::now();
        let ev1 = FirewallEvent {
            id: None,
            timestamp: now - chrono::Duration::minutes(5),
            action: FirewallAction::Block,
            source_ip: "185.220.101.4".to_string(),
            dest_ip: "10.0.0.5".to_string(),
            source_port: Some(54321),
            dest_port: Some(22),
            protocol: "TCP".to_string(),
            interface_in: Some("eth0".to_string()),
            interface_out: None,
            mac: None,
            rule_prefix: "UFW BLOCK".to_string(),
            source_kind: "ufw.log".to_string(),
            repeat_count: 3,
            raw_summary: "BLOCK TCP 185.220.101.4:54321 -> 10.0.0.5:22".to_string(),
            raw_line: "kernel: [UFW BLOCK] IN=eth0 SRC=185.220.101.4 DST=10.0.0.5 PROTO=TCP DPT=22 SYN".to_string(),
            hostname: Some("srv1".to_string()),
            packet_len: Some(60),
            ttl: Some(52),
            tos: Some("0x00".to_string()),
            ip_id: Some("1234".to_string()),
            tcp_flags: Some("SYN".to_string()),
            window_size: Some(64240),
            fw_mark: None,
            fields: BTreeMap::from([("SYN".into(), "1".into()), ("DPT".into(), "22".into())]),
            src_is_private: Some(false),
            src_country_code: Some("DE".to_string()),
            src_country: Some("Germany".to_string()),
            src_asn: Some("205100".to_string()),
            src_org: Some("F3 Netze".to_string()),
            src_rdns: Some("exit.example.de".to_string()),
            dst_country_code: None,
            dst_asn: None,
        };
        let mut ev2 = ev1.clone();
        ev2.action = FirewallAction::Allow;
        ev2.source_ip = "192.168.1.10".to_string();
        ev2.dest_port = Some(443);
        ev2.repeat_count = 1;
        ev2.src_is_private = Some(true);
        ev2.src_country_code = None;
        ev2.raw_line = "kernel: [UFW ALLOW] IN=eth0 SRC=192.168.1.10 DST=10.0.0.5 PROTO=TCP DPT=443".to_string();

        storage.insert_firewall_events(&[ev1, ev2]).await.unwrap();

        let res = query_firewall_explorer(
            &storage,
            r#"{action="BLOCK", country="DE"} dpt=22 |= "SYN""#,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::minutes(1),
            50,
        )
        .await
        .unwrap();

        assert_eq!(res.query_error, None);
        assert_eq!(res.total_matched, 3);
        assert_eq!(res.events.len(), 1);
        assert_eq!(res.events[0].src_country_code.as_deref(), Some("DE"));
        assert_eq!(res.facets.dest_ports[0].value, "22");

        let regex_res = query_firewall_explorer(
            &storage,
            r#"src=~"^185\.220""#,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::minutes(1),
            50,
        )
        .await
        .unwrap();
        assert_eq!(regex_res.total_matched, 3);
        assert_eq!(regex_res.events.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
