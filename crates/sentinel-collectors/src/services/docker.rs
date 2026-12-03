use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use sentinel_core::validation::{
    validate_docker_container_ref, validate_docker_since, validate_docker_socket_path,
    validate_docker_tail, validate_regex_filter,
};
use sentinel_core::{
    DockerConnectionState, DockerContainerDetail, DockerContainerInfo, DockerEventRecord,
    DockerLogBatch, DockerLogLine, DockerStatusDto, SentinelError, SentinelResult, TelemetryEvent,
};

use crate::docker_stream::DockerStreamDecoder;

const DEFAULT_STREAM_BUFFER_CAP: usize = 1024;
const BATCH_MAX_LINES: usize = 50;
const BATCH_FLUSH_MS: u64 = 100;

/// Strict compile-time allow-list of read-only Docker Engine HTTP GET endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerGetEndpoint {
    Ping,
    Version,
    ContainersList,
    ContainerInspect { id: String },
    ContainerLogsFollow {
        id: String,
        stdout: bool,
        stderr: bool,
        tail: u32,
        since: Option<String>,
    },
    ContainerStatsOnce { id: String },
    Events,
}

impl DockerGetEndpoint {
    pub fn build_uri_path(&self) -> SentinelResult<String> {
        match self {
            Self::Ping => Ok("/_ping".to_string()),
            Self::Version => Ok("/version".to_string()),
            Self::ContainersList => Ok("/containers/json?all=1".to_string()),
            Self::ContainerInspect { id } => {
                let valid = validate_docker_container_ref(id)?;
                Ok(format!("/containers/{valid}/json"))
            }
            Self::ContainerLogsFollow {
                id,
                stdout,
                stderr,
                tail,
                since,
            } => {
                let valid_id = validate_docker_container_ref(id)?;
                let valid_tail = validate_docker_tail(*tail)?;
                let valid_since = validate_docker_since(since.as_deref())?;
                let mut uri = format!(
                    "/containers/{valid_id}/logs?follow=1&timestamps=1&stdout={}&stderr={}&tail={valid_tail}",
                    u8::from(*stdout),
                    u8::from(*stderr),
                );
                if let Some(s) = valid_since {
                    uri.push_str("&since=");
                    uri.push_str(&s);
                }
                Ok(uri)
            }
            Self::ContainerStatsOnce { id } => {
                let valid = validate_docker_container_ref(id)?;
                Ok(format!("/containers/{valid}/stats?stream=false"))
            }
            Self::Events => Ok("/events".to_string()),
        }
    }
}

/// Minimal HTTP/1.1 read-only Docker Engine client strictly bound to a local Unix socket.
#[derive(Debug, Clone)]
pub struct DockerClient {
    socket_path: String,
}

impl DockerClient {
    pub fn new(socket_path: &str) -> SentinelResult<Self> {
        let valid = validate_docker_socket_path(socket_path)?;
        Ok(Self { socket_path: valid })
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    async fn connect_http(
        &self,
    ) -> SentinelResult<hyper::client::conn::http1::SendRequest<Empty<Bytes>>> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| map_socket_error(&self.socket_path, e))?;
        let io = TokioIo::new(stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| SentinelError::DockerUnavailable {
                reason: format!("Docker socket handshake failed: {e}"),
            })?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                debug!(%err, "Docker Unix HTTP connection closed");
            }
        });
        Ok(sender)
    }

    async fn get_bytes(&self, endpoint: DockerGetEndpoint) -> SentinelResult<(u16, Bytes)> {
        let uri = endpoint.build_uri_path()?;
        let mut sender = self.connect_http().await?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .header("Host", "localhost")
            .body(Empty::<Bytes>::new())
            .map_err(|e| SentinelError::DockerUnavailable {
                reason: e.to_string(),
            })?;
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| SentinelError::DockerUnavailable {
                reason: format!("Docker GET {uri} failed: {e}"),
            })?;
        let status = res.status().as_u16();
        let body = res
            .into_body()
            .collect()
            .await
            .map_err(|e| SentinelError::DockerUnavailable {
                reason: format!("Docker response read failed: {e}"),
            })?
            .to_bytes();
        Ok((status, body))
    }

    async fn open_stream(
        &self,
        endpoint: DockerGetEndpoint,
    ) -> SentinelResult<hyper::Response<hyper::body::Incoming>> {
        let uri = endpoint.build_uri_path()?;
        let mut sender = self.connect_http().await?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .header("Host", "localhost")
            .body(Empty::<Bytes>::new())
            .map_err(|e| SentinelError::DockerUnavailable {
                reason: e.to_string(),
            })?;
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| SentinelError::DockerUnavailable {
                reason: format!("Docker stream {uri} failed: {e}"),
            })?;
        Ok(res)
    }

    /// Probes Docker binary, Unix socket availability, and permissions cleanly without modifying groups.
    pub async fn probe_status(&self) -> DockerStatusDto {
        let sock = Path::new(&self.socket_path);
        if !sock.exists() {
            let docker_bin_present =
                Path::new("/usr/bin/docker").exists() || Path::new("/usr/local/bin/docker").exists();
            return if docker_bin_present {
                DockerStatusDto {
                    state: DockerConnectionState::DaemonNotRunning,
                    socket_path: self.socket_path.clone(),
                    version: None,
                    api_version: None,
                    message: format!("Docker socket '{}' not found; daemon is stopped or rootless socket not active.", self.socket_path),
                    hint: Some("Start Docker daemon (`sudo systemctl start docker`) or configure Settings -> Docker socket path.".into()),
                }
            } else {
                DockerStatusDto {
                    state: DockerConnectionState::NotInstalled,
                    socket_path: self.socket_path.clone(),
                    version: None,
                    api_version: None,
                    message: "Docker does not appear to be installed on this host.".into(),
                    hint: Some("Install Docker Engine or point Docker socket path to a valid rootless socket.".into()),
                }
            };
        }

        match self.get_bytes(DockerGetEndpoint::Ping).await {
            Ok((200..=299, _)) => {}
            Ok((code, _)) => {
                return DockerStatusDto {
                    state: DockerConnectionState::Error,
                    socket_path: self.socket_path.clone(),
                    version: None,
                    api_version: None,
                    message: format!("Docker /_ping returned HTTP {code}"),
                    hint: None,
                };
            }
            Err(SentinelError::PermissionDenied { message, hint }) => {
                return DockerStatusDto {
                    state: DockerConnectionState::PermissionDenied,
                    socket_path: self.socket_path.clone(),
                    version: None,
                    api_version: None,
                    message,
                    hint: Some(hint),
                };
            }
            Err(err) => {
                return DockerStatusDto {
                    state: DockerConnectionState::DaemonNotRunning,
                    socket_path: self.socket_path.clone(),
                    version: None,
                    api_version: None,
                    message: err.to_string(),
                    hint: Some("Verify Docker Engine is running and accessible on the configured socket.".into()),
                };
            }
        }

        let (version, api_version) = match self.get_bytes(DockerGetEndpoint::Version).await {
            Ok((200..=299, body)) => match serde_json::from_slice::<RawDockerVersion>(&body) {
                Ok(v) => (v.version, v.api_version),
                Err(_) => (None, None),
            },
            _ => (None, None),
        };

        DockerStatusDto {
            state: DockerConnectionState::Ok,
            socket_path: self.socket_path.clone(),
            version,
            api_version,
            message: "Connected read-only over local Docker Unix socket.".into(),
            hint: None,
        }
    }

    pub async fn list_containers(&self) -> SentinelResult<Vec<DockerContainerInfo>> {
        let (status, body) = self.get_bytes(DockerGetEndpoint::ContainersList).await?;
        if !(200..=299).contains(&status) {
            return Err(SentinelError::DockerUnavailable {
                reason: format!("GET /containers/json returned HTTP {status}"),
            });
        }
        let raw: Vec<RawContainerSummary> = serde_json::from_slice(&body)
            .map_err(|e| SentinelError::DockerUnavailable {
                reason: format!("failed parsing /containers/json: {e}"),
            })?;
        Ok(raw.into_iter().map(convert_container_summary).collect())
    }

    pub async fn inspect_container(&self, id: &str) -> SentinelResult<DockerContainerDetail> {
        let (status, body) = self
            .get_bytes(DockerGetEndpoint::ContainerInspect {
                id: id.to_string(),
            })
            .await?;
        if status == 404 {
            return Err(SentinelError::NotFound(format!("container '{id}' not found")));
        }
        if !(200..=299).contains(&status) {
            return Err(SentinelError::DockerUnavailable {
                reason: format!("GET /containers/{id}/json returned HTTP {status}"),
            });
        }
        let raw: RawContainerInspect = serde_json::from_slice(&body).map_err(|e| {
            SentinelError::DockerUnavailable {
                reason: format!("failed parsing inspect payload: {e}"),
            }
        })?;
        Ok(convert_container_inspect(raw))
    }

    pub async fn stats_once(&self, id: &str) -> SentinelResult<RawContainerStats> {
        let (status, body) = self
            .get_bytes(DockerGetEndpoint::ContainerStatsOnce {
                id: id.to_string(),
            })
            .await?;
        if !(200..=299).contains(&status) {
            return Err(SentinelError::DockerUnavailable {
                reason: format!("stats returned HTTP {status}"),
            });
        }
        serde_json::from_slice::<RawContainerStats>(&body).map_err(|e| {
            SentinelError::DockerUnavailable {
                reason: format!("failed parsing stats JSON: {e}"),
            }
        })
    }

    pub async fn open_logs_stream(
        &self,
        id: &str,
        tail: u32,
        since: Option<String>,
    ) -> SentinelResult<(bool, hyper::Response<hyper::body::Incoming>)> {
        let detail = self.inspect_container_raw(id).await?;
        let tty = detail.config.as_ref().and_then(|c| c.tty).unwrap_or(false);
        let res = self
            .open_stream(DockerGetEndpoint::ContainerLogsFollow {
                id: id.to_string(),
                stdout: true,
                stderr: true,
                tail,
                since,
            })
            .await?;
        if !res.status().is_success() {
            return Err(SentinelError::DockerUnavailable {
                reason: format!("log stream returned HTTP {}", res.status().as_u16()),
            });
        }
        Ok((tty, res))
    }

    async fn inspect_container_raw(&self, id: &str) -> SentinelResult<RawContainerInspect> {
        let (status, body) = self
            .get_bytes(DockerGetEndpoint::ContainerInspect {
                id: id.to_string(),
            })
            .await?;
        if !(200..=299).contains(&status) {
            return Err(SentinelError::DockerUnavailable {
                reason: format!("inspect returned HTTP {status}"),
            });
        }
        serde_json::from_slice(&body).map_err(|e| SentinelError::DockerUnavailable {
            reason: format!("inspect decode failed: {e}"),
        })
    }

    pub async fn open_events_stream(&self) -> SentinelResult<hyper::Response<hyper::body::Incoming>> {
        let res = self.open_stream(DockerGetEndpoint::Events).await?;
        if !res.status().is_success() {
            return Err(SentinelError::DockerUnavailable {
                reason: format!("events stream returned HTTP {}", res.status().as_u16()),
            });
        }
        Ok(res)
    }
}

fn map_socket_error(path: &str, err: std::io::Error) -> SentinelError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        SentinelError::PermissionDenied {
            message: format!("permission denied accessing Docker socket '{path}'"),
            hint: "Add your user to the 'docker' group manually (`sudo usermod -aG docker \"$USER\"`) and log back in, or use rootless Docker. Strix never modifies groups automatically.".to_string(),
        }
    } else {
        SentinelError::DockerUnavailable {
            reason: format!("cannot connect to '{path}': {err}"),
        }
    }
}

/// Polls Docker container inventory + one-shot container stats and computes network rx/tx rates cleanly.
#[derive(Debug, Default)]
pub struct DockerCollector {
    prev_net: HashMap<String, (u64, u64, Instant)>,
}

impl DockerCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_baselines(&mut self) {
        self.prev_net.clear();
    }

    pub async fn collect_snapshot(
        &mut self,
        client: &DockerClient,
        stats_max_containers: usize,
    ) -> SentinelResult<Vec<DockerContainerInfo>> {
        let mut containers = client.list_containers().await?;
        let now = Instant::now();
        let mut fetched_stats = 0usize;

        for c in &mut containers {
            if !c.state.eq_ignore_ascii_case("running") {
                self.prev_net.remove(&c.id);
                continue;
            }
            if fetched_stats >= stats_max_containers {
                continue;
            }
            fetched_stats += 1;
            if let Ok(stats) = client.stats_once(&c.id).await {
                c.cpu_percent = compute_docker_cpu_percent(&stats);
                c.memory_bytes = compute_docker_memory_bytes(&stats);
                let (rx_total, tx_total) = sum_docker_net_bytes(&stats);
                let prev = self.prev_net.insert(c.id.clone(), (rx_total, tx_total, now));
                if let Some((prx, ptx, pat)) = prev {
                    let dt = now.duration_since(pat).as_secs_f64();
                    if dt >= 0.2 {
                        if rx_total >= prx {
                            c.net_rx_bps = Some((rx_total - prx) as f64 / dt);
                        }
                        if tx_total >= ptx {
                            c.net_tx_bps = Some((tx_total - ptx) as f64 / dt);
                        }
                    }
                }
            }
        }
        Ok(containers)
    }
}

/// Runs a reconnectable `/events` watcher filtering container lifecycle events into `TelemetryEvent`.
pub async fn watch_docker_events(
    socket_path: String,
    tx: mpsc::Sender<TelemetryEvent>,
    cancel: CancellationToken,
) {
    let mut backoff_secs = 2u64;
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let Ok(client) = DockerClient::new(&socket_path) else {
            break;
        };
        let stream_res = tokio::select! {
            _ = cancel.cancelled() => break,
            res = client.open_events_stream() => res,
        };
        let Ok(res) = stream_res else {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            }
            backoff_secs = (backoff_secs * 2).min(30);
            continue;
        };
        backoff_secs = 2;

        let mut body = res.into_body();
        let mut line_buf = Vec::new();
        loop {
            let next_frame = tokio::select! {
                _ = cancel.cancelled() => return,
                frame = body.frame() => frame,
            };
            let Some(Ok(frame)) = next_frame else {
                break;
            };
            if let Ok(data) = frame.into_data() {
                line_buf.extend_from_slice(&data);
                while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                    let raw_line: Vec<u8> = line_buf.drain(..=pos).collect();
                    if let Some(ev) = parse_docker_event_line(&raw_line) {
                        let _ = tx.try_send(TelemetryEvent::DockerEvent(ev));
                    }
                }
            }
        }
    }
}

fn parse_docker_event_line(raw: &[u8]) -> Option<DockerEventRecord> {
    #[derive(Deserialize)]
    struct RawActor {
        #[serde(rename = "ID", default)]
        id: String,
        #[serde(rename = "Attributes", default)]
        attributes: HashMap<String, String>,
    }
    #[derive(Deserialize)]
    struct RawEvent {
        #[serde(rename = "Type", default)]
        ev_type: String,
        #[serde(rename = "Action", default)]
        action: String,
        #[serde(default)]
        time: Option<i64>,
        #[serde(rename = "Actor")]
        actor: Option<RawActor>,
    }

    let parsed: RawEvent = serde_json::from_slice(raw).ok()?;
    if parsed.ev_type != "container" {
        return None;
    }
    let action_base = parsed.action.split(':').next().unwrap_or("").trim();
    if !matches!(
        action_base,
        "die" | "oom" | "health_status" | "restart" | "start" | "stop"
    ) {
        return None;
    }
    let actor = parsed.actor?;
    let name = actor
        .attributes
        .get("name")
        .cloned()
        .unwrap_or_else(|| actor.id.chars().take(12).collect());
    let detail = actor
        .attributes
        .get("exitCode")
        .map(|ec| format!("exitCode={ec}"))
        .or_else(|| {
            if action_base == "health_status" {
                Some(parsed.action.clone())
            } else {
                None
            }
        });
    let ts = parsed
        .time
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .unwrap_or_else(Utc::now);
    Some(DockerEventRecord {
        id: 0,
        timestamp: ts,
        container: name,
        action: action_base.to_string(),
        detail,
    })
}

/// Bounded drop-oldest per-stream ring queue shared cleanly between stream reader and batch flusher.
struct BoundedLineRing {
    queue: VecDeque<DockerLogLine>,
    cap: usize,
    dropped_since_flush: AtomicU64,
}

impl BoundedLineRing {
    fn new(cap: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(cap.min(256)),
            cap,
            dropped_since_flush: AtomicU64::new(0),
        }
    }

    fn push(&mut self, line: DockerLogLine) {
        if self.queue.len() >= self.cap {
            self.queue.pop_front();
            self.dropped_since_flush.fetch_add(1, Ordering::Relaxed);
        }
        self.queue.push_back(line);
    }

    fn take_batch(&mut self, max_lines: usize) -> (Vec<DockerLogLine>, u64) {
        let count = self.queue.len().min(max_lines);
        let mut lines = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(item) = self.queue.pop_front() {
                lines.push(item);
            }
        }
        let dropped = self.dropped_since_flush.swap(0, Ordering::Relaxed);
        (lines, dropped)
    }
}

struct ActiveStreamHandle {
    cancel: CancellationToken,
    paused: Arc<AtomicBool>,
}

/// Manages concurrent Docker container log streams (max 3), drop-oldest bounding, and instant lock/disable shutdown.
pub struct DockerLogStreamManager {
    streams: Mutex<HashMap<String, ActiveStreamHandle>>,
    max_streams: usize,
}

impl DockerLogStreamManager {
    pub fn new(max_streams: usize) -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            max_streams: max_streams.max(1),
        }
    }

    pub fn active_count(&self) -> usize {
        self.streams.lock().expect("docker streams poisoned").len()
    }

    pub fn active_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .streams
            .lock()
            .expect("docker streams poisoned")
            .keys()
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    /// Starts streaming a container's logs with validated options and emits batches on `TelemetryEvent::DockerLogBatch`.
    pub async fn start_stream(
        &self,
        socket_path: &str,
        container_id: &str,
        tail: u32,
        since: Option<String>,
        regex_filter: Option<String>,
        redact: bool,
        tx: mpsc::Sender<TelemetryEvent>,
    ) -> SentinelResult<()> {
        let valid_socket = validate_docker_socket_path(socket_path)?;
        let valid_id = validate_docker_container_ref(container_id)?;
        let valid_tail = validate_docker_tail(tail)?;
        let valid_since = validate_docker_since(since.as_deref())?;
        let compiled_regex = validate_regex_filter(regex_filter.as_deref())?;

        // Reserve stream slot (stops previous stream for same container cleanly if restarting filter/tail)
        let cancel = CancellationToken::new();
        let paused = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.streams.lock().expect("docker streams poisoned");
            if let Some(old) = guard.remove(&valid_id) {
                old.cancel.cancel();
            }
            if guard.len() >= self.max_streams {
                return Err(SentinelError::Validation(format!(
                    "maximum {} concurrent Docker log streams reached; close a log tab first",
                    self.max_streams
                )));
            }
            guard.insert(
                valid_id.clone(),
                ActiveStreamHandle {
                    cancel: cancel.clone(),
                    paused: Arc::clone(&paused),
                },
            );
        }

        let client = DockerClient::new(&valid_socket)?;
        let (tty, res) = match client.open_logs_stream(&valid_id, valid_tail, valid_since).await {
            Ok(pair) => pair,
            Err(err) => {
                self.streams.lock().expect("docker streams poisoned").remove(&valid_id);
                return Err(err);
            }
        };

        let ring = Arc::new(Mutex::new(BoundedLineRing::new(DEFAULT_STREAM_BUFFER_CAP)));
        let cid_reader = valid_id.clone();
        let ring_reader = Arc::clone(&ring);
        let cancel_reader = cancel.clone();
        let tx_reader = tx.clone();

        // Reader + periodic batch flusher (50 lines or 100 ms)
        tokio::spawn(async move {
            let mut decoder = DockerStreamDecoder::new(tty, redact);
            let mut body = res.into_body();
            let mut flush_tick = tokio::time::interval(Duration::from_millis(BATCH_FLUSH_MS));
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let end_reason: Option<String>;
            loop {
                tokio::select! {
                    _ = cancel_reader.cancelled() => {
                        end_reason = Some("stream stopped".to_string());
                        break;
                    }
                    _ = flush_tick.tick() => {
                        if !paused.load(Ordering::Relaxed) {
                            let (lines, dropped) = ring_reader.lock().expect("ring poisoned").take_batch(BATCH_MAX_LINES);
                            if !lines.is_empty() || dropped > 0 {
                                let _ = tx_reader.try_send(TelemetryEvent::DockerLogBatch(DockerLogBatch {
                                    container_id: cid_reader.clone(),
                                    lines,
                                    dropped_count: dropped,
                                    stream_ended: false,
                                    end_reason: None,
                                }));
                            }
                        }
                    }
                    frame = body.frame() => {
                        match frame {
                            Some(Ok(f)) => {
                                if let Ok(data) = f.into_data() {
                                    let decoded = decoder.push_chunk(&data);
                                    let mut guard = ring_reader.lock().expect("ring poisoned");
                                    for line in decoded {
                                        if let Some(ref re) = compiled_regex {
                                            if !re.is_match(&line.text) {
                                                continue;
                                            }
                                        }
                                        guard.push(line);
                                    }
                                    if !paused.load(Ordering::Relaxed) && guard.queue.len() >= BATCH_MAX_LINES {
                                        let (lines, dropped) = guard.take_batch(BATCH_MAX_LINES);
                                        drop(guard);
                                        let _ = tx_reader.try_send(TelemetryEvent::DockerLogBatch(DockerLogBatch {
                                            container_id: cid_reader.clone(),
                                            lines,
                                            dropped_count: dropped,
                                            stream_ended: false,
                                            end_reason: None,
                                        }));
                                    }
                                }
                            }
                            Some(Err(err)) => {
                                warn!(container = %cid_reader, %err, "Docker log stream read error");
                                end_reason = Some(err.to_string());
                                break;
                            }
                            None => {
                                let tail_lines = decoder.finish();
                                let mut guard = ring_reader.lock().expect("ring poisoned");
                                for line in tail_lines {
                                    if let Some(ref re) = compiled_regex {
                                        if !re.is_match(&line.text) {
                                            continue;
                                        }
                                    }
                                    guard.push(line);
                                }
                                end_reason = Some("container stream ended".to_string());
                                break;
                            }
                        }
                    }
                }
            }

            let (remaining, dropped) = ring_reader.lock().expect("ring poisoned").take_batch(DEFAULT_STREAM_BUFFER_CAP);
            let _ = tx_reader.try_send(TelemetryEvent::DockerLogBatch(DockerLogBatch {
                container_id: cid_reader,
                lines: remaining,
                dropped_count: dropped,
                stream_ended: true,
                end_reason,
            }));
        });

        Ok(())
    }

    pub fn stop_stream(&self, container_id: &str) {
        if let Some(handle) = self
            .streams
            .lock()
            .expect("docker streams poisoned")
            .remove(container_id)
        {
            handle.cancel.cancel();
        }
    }

    pub fn set_stream_paused(&self, container_id: &str, is_paused: bool) {
        if let Some(handle) = self
            .streams
            .lock()
            .expect("docker streams poisoned")
            .get(container_id)
        {
            handle.paused.store(is_paused, Ordering::Relaxed);
        }
    }

    /// Stops all active streams immediately (called on App Lock or disabling `dockerLogs`).
    pub fn stop_all(&self) {
        let handles: Vec<ActiveStreamHandle> = self
            .streams
            .lock()
            .expect("docker streams poisoned")
            .drain()
            .map(|(_, h)| h)
            .collect();
        for h in handles {
            h.cancel.cancel();
        }
    }

    #[cfg(test)]
    fn insert_dummy_for_test(&self, id: &str) -> SentinelResult<()> {
        let mut guard = self.streams.lock().unwrap();
        if guard.len() >= self.max_streams && !guard.contains_key(id) {
            return Err(SentinelError::Validation("max streams reached".into()));
        }
        guard.insert(
            id.to_string(),
            ActiveStreamHandle {
                cancel: CancellationToken::new(),
                paused: Arc::new(AtomicBool::new(false)),
            },
        );
        Ok(())
    }
}

#[derive(Deserialize)]
struct RawDockerVersion {
    #[serde(rename = "Version")]
    version: Option<String>,
    #[serde(rename = "ApiVersion")]
    api_version: Option<String>,
}

#[derive(Deserialize)]
struct RawContainerPort {
    #[serde(rename = "PrivatePort")]
    private_port: Option<u16>,
    #[serde(rename = "PublicPort")]
    public_port: Option<u16>,
    #[serde(rename = "Type")]
    proto: Option<String>,
}

#[derive(Deserialize)]
struct RawContainerSummary {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Names", default)]
    names: Vec<String>,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "State", default)]
    state: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "Created", default)]
    created: i64,
    #[serde(rename = "Labels", default)]
    labels: BTreeMap<String, String>,
    #[serde(rename = "Ports", default)]
    ports: Vec<RawContainerPort>,
}

#[derive(Deserialize)]
struct RawContainerInspectConfig {
    #[serde(rename = "Tty")]
    tty: Option<bool>,
    #[serde(rename = "Image")]
    image: Option<String>,
    #[serde(rename = "Labels", default)]
    labels: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct RawContainerHealth {
    #[serde(rename = "Status")]
    status: Option<String>,
}

#[derive(Deserialize)]
struct RawContainerInspectState {
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "ExitCode")]
    exit_code: Option<i64>,
    #[serde(rename = "OOMKilled", default)]
    oom_killed: bool,
    #[serde(rename = "StartedAt")]
    started_at: Option<String>,
    #[serde(rename = "FinishedAt")]
    finished_at: Option<String>,
    #[serde(rename = "Health")]
    health: Option<RawContainerHealth>,
}

#[derive(Deserialize)]
struct RawContainerInspect {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "RestartCount", default)]
    restart_count: u64,
    #[serde(rename = "State")]
    state: Option<RawContainerInspectState>,
    #[serde(rename = "Config")]
    config: Option<RawContainerInspectConfig>,
}

#[derive(Debug, Deserialize)]
pub struct RawContainerStats {
    cpu_stats: Option<RawCpuStats>,
    precpu_stats: Option<RawCpuStats>,
    memory_stats: Option<RawMemoryStats>,
    networks: Option<HashMap<String, RawNetStats>>,
}

#[derive(Debug, Deserialize)]
struct RawCpuStats {
    cpu_usage: Option<RawCpuUsage>,
    system_cpu_usage: Option<u64>,
    online_cpus: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawCpuUsage {
    total_usage: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawMemoryStats {
    usage: Option<u64>,
    stats: Option<HashMap<String, u64>>,
}

#[derive(Debug, Deserialize)]
struct RawNetStats {
    rx_bytes: Option<u64>,
    tx_bytes: Option<u64>,
}

fn convert_container_summary(r: RawContainerSummary) -> DockerContainerInfo {
    let clean_name = r
        .names
        .first()
        .map(|s| s.trim_start_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r.id.chars().take(12).collect());
    let health = extract_health_from_status(&r.status);
    let compose_project = r.labels.get("com.docker.compose.project").cloned();
    let ports = r
        .ports
        .into_iter()
        .filter_map(|p| match (p.public_port, p.private_port) {
            (Some(pub_p), Some(priv_p)) => Some(format!(
                "{pub_p}:{priv_p}/{}",
                p.proto.unwrap_or_else(|| "tcp".into())
            )),
            (None, Some(priv_p)) => Some(format!(
                "{priv_p}/{}",
                p.proto.unwrap_or_else(|| "tcp".into())
            )),
            _ => None,
        })
        .collect();

    DockerContainerInfo {
        short_id: r.id.chars().take(12).collect(),
        id: r.id,
        name: clean_name,
        image: r.image,
        state: r.state,
        health,
        status: r.status,
        compose_project,
        created_unix: r.created,
        restarts: 0,
        ports,
        cpu_percent: None,
        memory_bytes: None,
        net_rx_bps: None,
        net_tx_bps: None,
    }
}

fn convert_container_inspect(r: RawContainerInspect) -> DockerContainerDetail {
    let state = r.state.unwrap_or(RawContainerInspectState {
        status: "unknown".into(),
        exit_code: None,
        oom_killed: false,
        started_at: None,
        finished_at: None,
        health: None,
    });
    let cfg = r.config;
    let info = DockerContainerInfo {
        short_id: r.id.chars().take(12).collect(),
        id: r.id,
        name: r.name.trim_start_matches('/').to_string(),
        image: cfg.as_ref().and_then(|c| c.image.clone()).unwrap_or_default(),
        state: state.status.clone(),
        health: state.health.and_then(|h| h.status),
        status: state.status,
        compose_project: cfg
            .as_ref()
            .and_then(|c| c.labels.get("com.docker.compose.project").cloned()),
        created_unix: 0,
        restarts: r.restart_count,
        ports: Vec::new(),
        cpu_percent: None,
        memory_bytes: None,
        net_rx_bps: None,
        net_tx_bps: None,
    };
    DockerContainerDetail {
        container: info,
        exit_code: state.exit_code,
        oom_killed: state.oom_killed,
        started_at: state.started_at,
        finished_at: state.finished_at,
    }
}

fn extract_health_from_status(status: &str) -> Option<String> {
    let lower = status.to_ascii_lowercase();
    if lower.contains("(healthy)") {
        Some("healthy".into())
    } else if lower.contains("(unhealthy)") {
        Some("unhealthy".into())
    } else if lower.contains("health: starting") {
        Some("starting".into())
    } else {
        None
    }
}

fn compute_docker_cpu_percent(stats: &RawContainerStats) -> Option<f64> {
    let cpu = stats.cpu_stats.as_ref()?;
    let pre = stats.precpu_stats.as_ref()?;
    let tot = cpu.cpu_usage.as_ref()?.total_usage?;
    let pre_tot = pre.cpu_usage.as_ref()?.total_usage?;
    let sys = cpu.system_cpu_usage?;
    let pre_sys = pre.system_cpu_usage?;
    let cpu_delta = tot.checked_sub(pre_tot)?;
    let sys_delta = sys.checked_sub(pre_sys)?;
    if sys_delta == 0 {
        return Some(0.0);
    }
    let cpus = cpu.online_cpus.unwrap_or(1).max(1) as f64;
    Some(((cpu_delta as f64 / sys_delta as f64) * cpus * 100.0).clamp(0.0, 10000.0))
}

fn compute_docker_memory_bytes(stats: &RawContainerStats) -> Option<u64> {
    let mem = stats.memory_stats.as_ref()?;
    let usage = mem.usage?;
    let cache = mem
        .stats
        .as_ref()
        .and_then(|m| m.get("inactive_file").or_else(|| m.get("cache")))
        .copied()
        .unwrap_or(0);
    Some(usage.saturating_sub(cache))
}

fn sum_docker_net_bytes(stats: &RawContainerStats) -> (u64, u64) {
    let Some(ref nets) = stats.networks else {
        return (0, 0);
    };
    nets.values().fold((0u64, 0u64), |(rx, tx), n| {
        (
            rx.saturating_add(n.rx_bytes.unwrap_or(0)),
            tx.saturating_add(n.tx_bytes.unwrap_or(0)),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_list_builds_safe_get_paths_only() {
        assert_eq!(DockerGetEndpoint::Ping.build_uri_path().unwrap(), "/_ping");
        assert_eq!(DockerGetEndpoint::Version.build_uri_path().unwrap(), "/version");
        assert_eq!(
            DockerGetEndpoint::ContainersList.build_uri_path().unwrap(),
            "/containers/json?all=1"
        );
        assert_eq!(
            DockerGetEndpoint::ContainerLogsFollow {
                id: "api-gateway".into(),
                stdout: true,
                stderr: true,
                tail: 200,
                since: Some("15m".into()),
            }
            .build_uri_path()
            .unwrap(),
            "/containers/api-gateway/logs?follow=1&timestamps=1&stdout=1&stderr=1&tail=200&since=15m"
        );
        assert!(DockerGetEndpoint::ContainerInspect {
            id: "../etc".into()
        }
        .build_uri_path()
        .is_err());
    }

    #[test]
    fn stream_manager_caps_streams_tracks_drops_and_stops_on_lock() {
        let mgr = DockerLogStreamManager::new(3);
        mgr.insert_dummy_for_test("c1").unwrap();
        mgr.insert_dummy_for_test("c2").unwrap();
        mgr.insert_dummy_for_test("c3").unwrap();
        assert!(mgr.insert_dummy_for_test("c4").is_err());
        assert_eq!(mgr.active_count(), 3);
        mgr.stop_all();
        assert_eq!(mgr.active_count(), 0);

        let mut ring = BoundedLineRing::new(2);
        for i in 0..5 {
            ring.push(DockerLogLine {
                stream: "stdout".into(),
                timestamp: None,
                text: format!("line {i}"),
                level: "INFO".into(),
                truncated: false,
            });
        }
        let (batch, dropped) = ring.take_batch(10);
        assert_eq!(dropped, 3);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].text, "line 3");
        assert_eq!(batch[1].text, "line 4");
    }
}
