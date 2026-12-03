use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, NaiveTime, Utc};
use futures::StreamExt;
use tokio::sync::mpsc;
use tracing::{info, warn};
use zbus::zvariant::Value;
use zbus::{Connection, Proxy};

use skopra_core::{
    mask_secrets, AlertRecord, AlertSeverity, FeatureManager, NotificationCapabilitiesStatus,
    NotificationCategory, NotificationConfig, NotificationTestOutcome, UiToastPayload,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const RATE_LIMIT_WINDOW_SECS: u64 = 60;
const RATE_LIMIT_MAX_PER_CAT: usize = 5;
const MAX_NOTIFICATION_TEXT_CHARS: usize = 200;

/// Single request shape routed through `Notifier::send(...)`.
#[derive(Debug, Clone)]
pub struct NotificationRequest {
    pub category: NotificationCategory,
    pub severity: AlertSeverity,
    pub title: String,
    pub body: String,
    pub target: Option<String>,
    pub fingerprint: String,
    pub resolved: bool,
    /// Optional explicit action pairs `(action_id, label)`.
    pub actions: Vec<(String, String)>,
    /// Explicit test notifications bypass min_severity, quiet hours, mute & rate-limit gates.
    pub force_bypass_filter: bool,
}

/// Complete delivery result returning both optional in-app fallback toast and diagnostic outcome.
#[derive(Debug, Clone)]
pub struct NotificationSendOutcome {
    pub toast: Option<UiToastPayload>,
    pub outcome: NotificationTestOutcome,
}

/// Clicked desktop notification action emitted cleanly by D-Bus `ActionInvoked`.
#[derive(Debug, Clone)]
pub struct NotificationActionEvent {
    pub notification_id: u32,
    pub action_key: String,
    pub fingerprint: Option<String>,
    pub category: Option<NotificationCategory>,
    pub target: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BackendDispatch {
    pub summary: String,
    pub body: String,
    pub app_icon: String,
    pub desktop_entry: String,
    pub replaces_id: u32,
    pub urgency: u8,
    pub expire_timeout_ms: i32,
    pub actions: Vec<String>,
    pub category_hint: String,
}

#[derive(Debug, Clone, Default)]
pub struct BackendCapabilities {
    pub reachable: bool,
    pub actions: bool,
    pub persistence: bool,
    pub body_markup: bool,
    pub error: Option<String>,
}

/// Abstracted notification delivery backend (real D-Bus `org.freedesktop.Notifications` + test fake).
pub trait NotificationBackend: Send + Sync {
    fn get_capabilities(&self) -> BoxFuture<'_, BackendCapabilities>;
    fn notify(&self, payload: BackendDispatch) -> BoxFuture<'_, Result<u32, String>>;
}

pub struct DbusNotificationBackend;

impl NotificationBackend for DbusNotificationBackend {
    fn get_capabilities(&self) -> BoxFuture<'_, BackendCapabilities> {
        Box::pin(async {
            let Ok(conn) = Connection::session().await else {
                return BackendCapabilities {
                    reachable: false,
                    error: Some("session D-Bus unavailable".to_string()),
                    ..Default::default()
                };
            };
            let Ok(proxy) = Proxy::new(
                &conn,
                "org.freedesktop.Notifications",
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
            )
            .await
            else {
                return BackendCapabilities {
                    reachable: false,
                    error: Some("org.freedesktop.Notifications proxy creation failed".to_string()),
                    ..Default::default()
                };
            };

            match proxy.call::<_, _, Vec<String>>("GetCapabilities", &()).await {
                Ok(caps) => BackendCapabilities {
                    reachable: true,
                    actions: caps.iter().any(|c| c == "actions"),
                    persistence: caps.iter().any(|c| c == "persistence"),
                    body_markup: caps.iter().any(|c| c == "body-markup"),
                    error: None,
                },
                Err(err) => BackendCapabilities {
                    reachable: false,
                    error: Some(err.to_string()),
                    ..Default::default()
                },
            }
        })
    }

    fn notify(&self, payload: BackendDispatch) -> BoxFuture<'_, Result<u32, String>> {
        Box::pin(async move {
            let conn = Connection::session()
                .await
                .map_err(|e| format!("session D-Bus error: {e}"))?;
            let proxy = Proxy::new(
                &conn,
                "org.freedesktop.Notifications",
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
            )
            .await
            .map_err(|e| format!("notifications proxy error: {e}"))?;

            let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
            hints.insert("urgency", Value::U8(payload.urgency));
            hints.insert("desktop-entry", Value::from(payload.desktop_entry.as_str()));
            hints.insert("category", Value::from(payload.category_hint.as_str()));
            if payload.expire_timeout_ms == 0 {
                hints.insert("resident", Value::Bool(true));
            }

            let id: u32 = proxy
                .call(
                    "Notify",
                    &(
                        "Skopra",
                        payload.replaces_id,
                        payload.app_icon.as_str(),
                        payload.summary.as_str(),
                        payload.body.as_str(),
                        payload.actions,
                        hints,
                        payload.expire_timeout_ms,
                    ),
                )
                .await
                .map_err(|e| format!("Notify D-Bus call failed: {e}"))?;
            Ok(id)
        })
    }
}

struct SeverityPolicy {
    urgency: u8,
    timeout_ms: i32,
    icon: &'static str,
}

fn severity_policy(severity: AlertSeverity, persist_critical: bool) -> SeverityPolicy {
    match severity {
        AlertSeverity::Critical => SeverityPolicy {
            urgency: 2,
            timeout_ms: if persist_critical { 0 } else { 10_000 },
            icon: "dialog-error",
        },
        AlertSeverity::Warning => SeverityPolicy {
            urgency: 1,
            timeout_ms: 8_000,
            icon: "dialog-warning",
        },
        AlertSeverity::Info => SeverityPolicy {
            urgency: 0,
            timeout_ms: 5_000,
            icon: "dialog-information",
        },
    }
}

struct NotifiedRecord {
    fingerprint: String,
    category: NotificationCategory,
    target: Option<String>,
}

struct NotifierState {
    replaces_by_fp: HashMap<String, u32>,
    meta_by_id: HashMap<u32, NotifiedRecord>,
    rate_windows: HashMap<NotificationCategory, VecDeque<Instant>>,
    summary_sent_at: HashMap<NotificationCategory, Instant>,
    snoozed_until: HashMap<String, DateTime<Utc>>,
    muted_until: Option<DateTime<Utc>>,
    caps: BackendCapabilities,
    warned_unreachable: bool,
    desktop_entry_id: String,
    resolved_desktop_file: bool,
    gnome_banners_enabled: Option<bool>,
    running_as_root: bool,
    session_bus_available: bool,
    last_delivered_id: Option<u32>,
}

/// Centralized notification service managing severity, replace_id, rate limits, quiet hours, redaction, actions, and fallback toasts.
pub struct Notifier {
    backend: Arc<dyn NotificationBackend>,
    state: Mutex<NotifierState>,
}

impl Notifier {
    pub fn new(backend: Arc<dyn NotificationBackend>) -> Self {
        let (desktop_entry_id, resolved_desktop_file) = resolve_desktop_entry_id();
        Self {
            backend,
            state: Mutex::new(NotifierState {
                replaces_by_fp: HashMap::new(),
                meta_by_id: HashMap::new(),
                rate_windows: HashMap::new(),
                summary_sent_at: HashMap::new(),
                snoozed_until: HashMap::new(),
                muted_until: None,
                caps: BackendCapabilities {
                    reachable: true,
                    actions: true,
                    persistence: false,
                    body_markup: false,
                    error: None,
                },
                warned_unreachable: false,
                desktop_entry_id,
                resolved_desktop_file,
                gnome_banners_enabled: None,
                running_as_root: detect_running_as_root(),
                session_bus_available: detect_session_bus_available(),
                last_delivered_id: None,
            }),
        }
    }

    pub async fn refresh_capabilities(&self) -> NotificationCapabilitiesStatus {
        let caps = self.backend.get_capabilities().await;
        let (desktop_entry_id, resolved_desktop_file) = resolve_desktop_entry_id();
        let gnome_banners_enabled = read_gnome_banners_enabled().await;
        let running_as_root = detect_running_as_root();
        let session_bus_available = detect_session_bus_available();

        let mut st = self.state.lock().expect("notifier state poisoned");
        st.caps = caps.clone();
        st.desktop_entry_id = desktop_entry_id;
        st.resolved_desktop_file = resolved_desktop_file;
        st.gnome_banners_enabled = gnome_banners_enabled;
        st.running_as_root = running_as_root;
        st.session_bus_available = session_bus_available;
        build_capabilities_dto(&st)
    }

    pub fn capabilities_status(&self) -> NotificationCapabilitiesStatus {
        let st = self.state.lock().expect("notifier state poisoned");
        build_capabilities_dto(&st)
    }

    pub fn set_mute_until(&self, until: Option<DateTime<Utc>>) {
        self.state.lock().expect("notifier state poisoned").muted_until = until;
    }

    pub fn snooze_fingerprint(&self, fingerprint: &str, duration: chrono::Duration) {
        self.state
            .lock()
            .expect("notifier state poisoned")
            .snoozed_until
            .insert(fingerprint.to_string(), Utc::now() + duration);
    }

    pub fn resolve_action(&self, notification_id: u32, action_key: &str) -> NotificationActionEvent {
        let st = self.state.lock().expect("notifier state poisoned");
        let meta = st.meta_by_id.get(&notification_id);
        NotificationActionEvent {
            notification_id,
            action_key: action_key.to_string(),
            fingerprint: meta.map(|m| m.fingerprint.clone()),
            category: meta.map(|m| m.category),
            target: meta.and_then(|m| m.target.clone()),
        }
    }

    /// Sends one notification request cleanly through gating, sanitization, redaction, rate limits, and fallback toasts.
    /// Returns `Some(UiToastPayload)` whenever the D-Bus backend fails (or `mirror_in_app_toasts` is enabled).
    pub async fn send(
        &self,
        req: NotificationRequest,
        cfg: &NotificationConfig,
        features: Option<&FeatureManager>,
        is_locked: bool,
    ) -> Option<UiToastPayload> {
        self.send_with_outcome(req, cfg, features, is_locked)
            .await
            .toast
    }

    /// Sends one notification request and returns both the optional fallback toast and a structured outcome.
    pub async fn send_with_outcome(
        &self,
        req: NotificationRequest,
        cfg: &NotificationConfig,
        features: Option<&FeatureManager>,
        is_locked: bool,
    ) -> NotificationSendOutcome {
        let skipped = |reason: String, st_caps: NotificationCapabilitiesStatus| NotificationSendOutcome {
            toast: None,
            outcome: NotificationTestOutcome {
                desktop_delivered: false,
                dbus_notification_id: None,
                fallback_toast_shown: false,
                suppressed_reason: Some(reason),
                error: None,
                summary: req.title.clone(),
                capabilities: st_caps,
            },
        };

        if !req.force_bypass_filter {
            if !cfg.enabled {
                return skipped("Desktop popups are turned off in Settings.".into(), self.capabilities_status());
            }
            if let Some(req_feat_str) = req.category.required_feature_str() {
                if let (Some(fm), Some(fid)) = (
                    features,
                    skopra_core::FeatureId::from_str_id(req_feat_str),
                ) {
                    if !fm.is_enabled(fid) {
                        return skipped(format!("Module '{req_feat_str}' is disabled."), self.capabilities_status());
                    }
                }
            }
            if !cfg
                .categories
                .get(req.category.as_str())
                .copied()
                .unwrap_or(true)
            {
                return skipped(format!("Category '{}' is muted in Settings.", req.category.as_str()), self.capabilities_status());
            }
            if !req.resolved && req.severity < cfg.min_severity {
                return skipped(
                    format!(
                        "Severity '{}' is below minimum '{}'.",
                        req.severity.as_str(),
                        cfg.min_severity.as_str()
                    ),
                    self.capabilities_status(),
                );
            }
            if req.resolved && !cfg.show_desktop_resolved {
                // If an existing popup exists for this fingerprint, replace it; otherwise skip noise.
                let has_prev = self
                    .state
                    .lock()
                    .expect("notifier state poisoned")
                    .replaces_by_fp
                    .contains_key(&req.fingerprint);
                if !has_prev {
                    return skipped("Resolved desktop popups disabled and no active popup to replace.".into(), self.capabilities_status());
                }
            }
            if is_in_quiet_hours(cfg, Local::now().time()) {
                return skipped("Quiet hours active.".into(), self.capabilities_status());
            }
        }

        // Mute, snooze & rate-limit checks + backend metadata
        let (replaces_id, supports_actions, desktop_entry, rate_summary_needed, suppressed_reason) = {
            let mut st = self.state.lock().expect("notifier state poisoned");
            if !req.force_bypass_filter {
                if let Some(muted) = st.muted_until {
                    if Utc::now() < muted {
                        return NotificationSendOutcome {
                            toast: None,
                            outcome: NotificationTestOutcome {
                                desktop_delivered: false,
                                dbus_notification_id: None,
                                fallback_toast_shown: false,
                                suppressed_reason: Some("Notifications are currently muted.".into()),
                                error: None,
                                summary: req.title.clone(),
                                capabilities: build_capabilities_dto(&st),
                            },
                        };
                    }
                    st.muted_until = None;
                }
                if let Some(until) = st.snoozed_until.get(&req.fingerprint).copied() {
                    if Utc::now() < until {
                        return NotificationSendOutcome {
                            toast: None,
                            outcome: NotificationTestOutcome {
                                desktop_delivered: false,
                                dbus_notification_id: None,
                                fallback_toast_shown: false,
                                suppressed_reason: Some("Notification fingerprint is snoozed.".into()),
                                error: None,
                                summary: req.title.clone(),
                                capabilities: build_capabilities_dto(&st),
                            },
                        };
                    }
                    st.snoozed_until.remove(&req.fingerprint);
                }
            }

            let replaces = st
                .replaces_by_fp
                .get(&req.fingerprint)
                .copied()
                .unwrap_or(0);

            if !req.force_bypass_filter && !req.resolved && replaces == 0 {
                let now_inst = Instant::now();
                let win = st.rate_windows.entry(req.category).or_default();
                while let Some(&front) = win.front() {
                    if now_inst.duration_since(front) >= Duration::from_secs(RATE_LIMIT_WINDOW_SECS) {
                        win.pop_front();
                    } else {
                        break;
                    }
                }
                if win.len() >= RATE_LIMIT_MAX_PER_CAT {
                    let already_summarized = st
                        .summary_sent_at
                        .get(&req.category)
                        .map(|t| now_inst.duration_since(*t) < Duration::from_secs(RATE_LIMIT_WINDOW_SECS))
                        .unwrap_or(false);
                    if already_summarized {
                        (
                            0,
                            st.caps.actions,
                            st.desktop_entry_id.clone(),
                            false,
                            Some("Category rate limit exceeded (5/min).".into()),
                        )
                    } else {
                        st.summary_sent_at.insert(req.category, now_inst);
                        (0, st.caps.actions, st.desktop_entry_id.clone(), true, None)
                    }
                } else {
                    win.push_back(now_inst);
                    (replaces, st.caps.actions, st.desktop_entry_id.clone(), false, None)
                }
            } else {
                (replaces, st.caps.actions, st.desktop_entry_id.clone(), false, None)
            }
        };

        if let Some(reason) = suppressed_reason {
            return skipped(reason, self.capabilities_status());
        }

        if rate_summary_needed {
            let cat_label = req.category.as_str();
            let dispatch = BackendDispatch {
                summary: format!("Skopra · {cat_label}"),
                body: format!("Additional {cat_label} alerts suppressed (rate limit 5/min reached)."),
                app_icon: resolve_notification_icon("dialog-warning"),
                desktop_entry,
                replaces_id: 0,
                urgency: 1,
                expire_timeout_ms: 6_000,
                actions: if supports_actions {
                    vec!["open".into(), "Open".into()]
                } else {
                    Vec::new()
                },
                category_hint: format!("x-skopra.{cat_label}"),
            };
            let _ = self.backend.notify(dispatch).await;
            return skipped("Category rate limit reached (5/min); sent summary popup.".into(), self.capabilities_status());
        }

        let redact_for_lock = is_locked && !cfg.show_details_when_locked;
        let policy = severity_policy(req.severity, cfg.persist_critical);

        let (raw_summary, raw_body) = if redact_for_lock {
            (
                "Skopra · Locked".to_string(),
                format!(
                    "Skopra: {} alert — unlock Skopra to view details",
                    req.severity.as_str()
                ),
            )
        } else if req.resolved {
            (
                format!("Skopra · {} (Resolved)", category_title(req.category)),
                format!("Resolved: {}", req.title),
            )
        } else {
            (
                format!("Skopra · {}", category_title(req.category)),
                format!("{} — {}", req.title, req.body),
            )
        };

        let summary = sanitize_plain_text(&raw_summary);
        let body = sanitize_plain_text(&raw_body);

        let actions = if !supports_actions || req.resolved {
            Vec::new()
        } else if redact_for_lock {
            vec!["open".into(), "Open".into()]
        } else {
            let mut flat = Vec::new();
            for (k, label) in &req.actions {
                flat.push(k.clone());
                flat.push(label.clone());
            }
            if flat.is_empty() {
                flat.push("open".into());
                flat.push("Open".into());
            }
            flat
        };

        let app_icon = if req.severity == AlertSeverity::Critical {
            policy.icon.to_string()
        } else {
            resolve_notification_icon(policy.icon)
        };

        let dispatch = BackendDispatch {
            summary: summary.clone(),
            body: body.clone(),
            app_icon,
            desktop_entry: desktop_entry.clone(),
            replaces_id,
            urgency: if req.resolved { 0 } else { policy.urgency },
            expire_timeout_ms: if req.resolved { 4_000 } else { policy.timeout_ms },
            actions,
            category_hint: format!("x-skopra.{}", req.category.as_str()),
        };

        match self.backend.notify(dispatch).await {
            Ok(id) => {
                info!(id, fingerprint = %req.fingerprint, desktop_entry = %desktop_entry, "dispatched Ubuntu desktop notification");
                let mut st = self.state.lock().expect("notifier state poisoned");
                st.caps.reachable = true;
                st.caps.error = None;
                st.last_delivered_id = Some(id);
                if req.resolved {
                    st.replaces_by_fp.remove(&req.fingerprint);
                } else if id > 0 {
                    st.replaces_by_fp.insert(req.fingerprint.clone(), id);
                    st.meta_by_id.insert(
                        id,
                        NotifiedRecord {
                            fingerprint: req.fingerprint,
                            category: req.category,
                            target: req.target.clone(),
                        },
                    );
                }
                let caps_dto = build_capabilities_dto(&st);
                drop(st);

                let toast = if cfg.mirror_in_app_toasts && !req.resolved {
                    Some(UiToastPayload {
                        category: req.category.as_str().to_string(),
                        severity: req.severity,
                        title: summary.clone(),
                        body,
                        target: req.target,
                        timestamp: Utc::now(),
                    })
                } else {
                    None
                };

                NotificationSendOutcome {
                    toast,
                    outcome: NotificationTestOutcome {
                        desktop_delivered: true,
                        dbus_notification_id: Some(id),
                        fallback_toast_shown: false,
                        suppressed_reason: None,
                        error: None,
                        summary,
                        capabilities: caps_dto,
                    },
                }
            }
            Err(err) => {
                let mut st = self.state.lock().expect("notifier state poisoned");
                st.caps.reachable = false;
                st.caps.error = Some(err.clone());
                if !st.warned_unreachable {
                    st.warned_unreachable = true;
                    warn!(%err, "notification server unreachable; falling back to in-app toasts");
                }
                let caps_dto = build_capabilities_dto(&st);
                drop(st);

                NotificationSendOutcome {
                    toast: Some(UiToastPayload {
                        category: req.category.as_str().to_string(),
                        severity: req.severity,
                        title: summary.clone(),
                        body,
                        target: req.target,
                        timestamp: Utc::now(),
                    }),
                    outcome: NotificationTestOutcome {
                        desktop_delivered: false,
                        dbus_notification_id: None,
                        fallback_toast_shown: true,
                        suppressed_reason: None,
                        error: Some(err),
                        summary,
                        capabilities: caps_dto,
                    },
                }
            }
        }
    }

    pub async fn notify_alert(
        &self,
        alert: &AlertRecord,
        cfg: &NotificationConfig,
        features: Option<&FeatureManager>,
        is_locked: bool,
    ) -> Option<UiToastPayload> {
        let cat = map_alert_category(&alert.category);
        let actions = if alert.category == "Docker" {
            vec![
                ("open".into(), "Open logs".into()),
                ("ack".into(), "Acknowledge".into()),
                ("snooze".into(), "Snooze 1h".into()),
            ]
        } else {
            vec![
                ("open".into(), "Open".into()),
                ("ack".into(), "Acknowledge".into()),
                ("snooze".into(), "Snooze 1h".into()),
            ]
        };
        let target = if alert.category == "Docker" {
            Some(format!("/docker?container={}", alert.source))
        } else if matches!(alert.category.as_str(), "Service" | "ServiceFailure") {
            Some(format!("/services/{}", alert.source))
        } else if alert.category == "Vpn" {
            Some("/network".into())
        } else if alert.category.starts_with("Firewall") {
            Some("/firewall".into())
        } else if alert.category == "Dns" {
            Some("/dns".into())
        } else {
            Some(format!("/alerts?id={}", alert.id))
        };

        self.send(
            NotificationRequest {
                category: cat,
                severity: alert.severity,
                title: alert.title.clone(),
                body: alert.message.clone(),
                target,
                fingerprint: alert.fingerprint.clone(),
                resolved: alert.state == skopra_core::AlertState::Resolved,
                actions,
                force_bypass_filter: false,
            },
            cfg,
            features,
            is_locked,
        )
        .await
    }
}

/// Async loop listening for D-Bus `ActionInvoked` signals and forwarding actions to Skopra.
pub async fn run_dbus_action_listener(
    notifier: Arc<Notifier>,
    on_action: mpsc::UnboundedSender<NotificationActionEvent>,
) {
    let Ok(conn) = Connection::session().await else {
        return;
    };
    let Ok(proxy) = Proxy::new(
        &conn,
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
    )
    .await
    else {
        return;
    };
    let Ok(mut stream) = proxy.receive_signal("ActionInvoked").await else {
        return;
    };
    while let Some(msg) = stream.next().await {
        if let Ok((nid, action_key)) = msg.body().deserialize::<(u32, String)>() {
            let ev = notifier.resolve_action(nid, &action_key);
            let _ = on_action.send(ev);
        }
    }
}

/// Spawns an async D-Bus `ActionInvoked` watcher when already inside a Tokio runtime.
pub fn spawn_dbus_action_listener(
    notifier: Arc<Notifier>,
    on_action: mpsc::UnboundedSender<NotificationActionEvent>,
) {
    tokio::spawn(run_dbus_action_listener(notifier, on_action));
}

fn category_title(cat: NotificationCategory) -> &'static str {
    match cat {
        NotificationCategory::Alerts => "Alerts",
        NotificationCategory::System => "System",
        NotificationCategory::Network => "Network",
        NotificationCategory::Vpn => "VPN",
        NotificationCategory::Services => "Services",
        NotificationCategory::Docker => "Docker",
        NotificationCategory::Firewall => "Firewall",
        NotificationCategory::Dns => "DNS",
        NotificationCategory::Journal => "Journal",
        NotificationCategory::Security => "Security",
    }
}

fn build_capabilities_dto(st: &NotifierState) -> NotificationCapabilitiesStatus {
    NotificationCapabilitiesStatus {
        server_reachable: st.caps.reachable,
        supports_actions: st.caps.actions,
        supports_persistence: st.caps.persistence,
        supports_body_markup: st.caps.body_markup,
        muted_until: st.muted_until,
        last_error: st.caps.error.clone(),
        desktop_entry_id: Some(st.desktop_entry_id.clone()),
        resolved_desktop_file: st.resolved_desktop_file,
        gnome_banners_enabled: st.gnome_banners_enabled,
        running_as_root: st.running_as_root,
        session_bus_available: st.session_bus_available,
        last_delivered_id: st.last_delivered_id,
    }
}

fn xdg_application_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    let data_dirs = std::env::var("XDG_DATA_DIRS")
        .unwrap_or_else(|_| "/usr/local/share:/usr/share".to_string());
    for entry in data_dirs.split(':').filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(entry).join("applications"));
    }
    dirs
}

fn resolve_desktop_entry_id() -> (String, bool) {
    let candidates = [
        ("Skopra.desktop", "Skopra"),
        ("skopra.desktop", "skopra"),
        ("skopra.desktop", "skopra"),
        ("Skopra.desktop", "Skopra"),
    ];
    for dir in xdg_application_dirs() {
        for (file, id) in candidates {
            if dir.join(file).is_file() {
                return (id.to_string(), true);
            }
        }
    }
    ("Skopra".to_string(), false)
}

fn resolve_notification_icon(severity_icon: &'static str) -> String {
    let icon_candidates = [
        "/usr/share/icons/hicolor/128x128/apps/skopra.png",
        "/usr/share/icons/hicolor/128x128/apps/skopra.png",
    ];
    if icon_candidates
        .iter()
        .any(|p| PathBuf::from(p).is_file())
    {
        return "skopra".to_string();
    }
    if let Some(home) = std::env::var_os("HOME") {
        let local_icon = PathBuf::from(home).join(".local/share/icons/hicolor/128x128/apps/skopra.png");
        if local_icon.is_file() {
            return local_icon.to_string_lossy().to_string();
        }
    }
    severity_icon.to_string()
}

fn detect_running_as_root() -> bool {
    std::fs::metadata("/proc/self")
        .map(|m| m.uid() == 0)
        .unwrap_or(false)
}

fn detect_session_bus_available() -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        return true;
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("bus").exists();
    }
    false
}

async fn read_gnome_banners_enabled() -> Option<bool> {
    let fut = tokio::process::Command::new("gsettings")
        .args(["get", "org.gnome.desktop.notifications", "show-banners"])
        .output();
    let out = tokio::time::timeout(Duration::from_millis(300), fut)
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    match String::from_utf8_lossy(&out.stdout).trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn map_alert_category(raw: &str) -> NotificationCategory {
    match raw.to_ascii_lowercase().as_str() {
        "cpu" | "memory" | "disk" | "inode" | "system" => NotificationCategory::System,
        "firewall" | "firewallburst" => NotificationCategory::Firewall,
        "dns" => NotificationCategory::Dns,
        "network" | "wifi" => NotificationCategory::Network,
        "vpn" => NotificationCategory::Vpn,
        "service" | "services" | "servicefailure" => NotificationCategory::Services,
        "docker" => NotificationCategory::Docker,
        "kernel" | "kernellog" | "servicefailed" | "journal" => NotificationCategory::Journal,
        "security" | "av" | "cve" => NotificationCategory::Security,
        _ => NotificationCategory::Alerts,
    }
}

/// Escapes markup, masks secret/OAuth URLs if present, strips control characters, and truncates to 200 chars.
pub fn sanitize_plain_text(raw: &str) -> String {
    let masked = mask_secrets(raw);
    let mut cleaned = String::with_capacity(masked.len().min(MAX_NOTIFICATION_TEXT_CHARS));
    for word in masked.split_whitespace() {
        if word.starts_with("https://") || word.starts_with("http://") {
            if !cleaned.is_empty() {
                cleaned.push(' ');
            }
            cleaned.push_str("[link omitted]");
            continue;
        }
        if !cleaned.is_empty() {
            cleaned.push(' ');
        }
        for ch in word.chars() {
            if ch.is_control() {
                continue;
            }
            match ch {
                '<' => cleaned.push_str("&lt;"),
                '>' => cleaned.push_str("&gt;"),
                '&' => cleaned.push_str("&amp;"),
                _ => cleaned.push(ch),
            }
        }
    }
    let count = cleaned.chars().count();
    if count > MAX_NOTIFICATION_TEXT_CHARS {
        let mut cut: String = cleaned.chars().take(MAX_NOTIFICATION_TEXT_CHARS - 3).collect();
        cut.push_str("...");
        cut
    } else {
        cleaned
    }
}

fn is_in_quiet_hours(cfg: &NotificationConfig, now: NaiveTime) -> bool {
    if !cfg.quiet_hours_enabled {
        return false;
    }
    let Ok(start) = NaiveTime::parse_from_str(cfg.quiet_hours_start.trim(), "%H:%M") else {
        return false;
    };
    let Ok(end) = NaiveTime::parse_from_str(cfg.quiet_hours_end.trim(), "%H:%M") else {
        return false;
    };
    if start == end {
        return false;
    }
    if start < end {
        now >= start && now < end
    } else {
        now >= start || now < end
    }
}

/// Backwards-compatible convenience alias kept clean.
pub type DesktopNotifier = Notifier;

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeBackend {
        sent: Mutex<Vec<BackendDispatch>>,
        fail: Mutex<bool>,
        caps: Mutex<BackendCapabilities>,
        next_id: Mutex<u32>,
    }

    impl FakeBackend {
        fn new() -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                fail: Mutex::new(false),
                caps: Mutex::new(BackendCapabilities {
                    reachable: true,
                    actions: true,
                    persistence: true,
                    body_markup: false,
                    error: None,
                }),
                next_id: Mutex::new(100),
            }
        }
    }

    impl NotificationBackend for FakeBackend {
        fn get_capabilities(&self) -> BoxFuture<'_, BackendCapabilities> {
            let c = self.caps.lock().unwrap().clone();
            Box::pin(async move { c })
        }

        fn notify(&self, payload: BackendDispatch) -> BoxFuture<'_, Result<u32, String>> {
            if *self.fail.lock().unwrap() {
                return Box::pin(async { Err("daemon disconnected".into()) });
            }
            self.sent.lock().unwrap().push(payload);
            let mut id = self.next_id.lock().unwrap();
            *id += 1;
            let assigned = *id;
            Box::pin(async move { Ok(assigned) })
        }
    }

    #[tokio::test]
    async fn severity_replaces_id_redaction_rate_limit_and_fallback_work() {
        let backend = Arc::new(FakeBackend::new());
        let notifier = Notifier::new(backend.clone());
        let mut cfg = NotificationConfig::default();
        cfg.show_desktop_resolved = true;

        // 1. Critical popup triggers urgency 2 and persists (0ms), stores replaces_id
        notifier
            .send(
                NotificationRequest {
                    category: NotificationCategory::Docker,
                    severity: AlertSeverity::Critical,
                    title: "api-gateway exited".into(),
                    body: "Exit code 137 https://secret-oauth.example.com/tok".into(),
                    target: Some("/docker?container=api-gateway".into()),
                    fingerprint: "docker:exit:api-gateway".into(),
                    resolved: false,
                    actions: vec![("open".into(), "Open logs".into())],
                    force_bypass_filter: false,
                },
                &cfg,
                None,
                false,
            )
            .await;
        {
            let sent = backend.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].urgency, 2);
            assert_eq!(sent[0].expire_timeout_ms, 0);
            assert!(!sent[0].body.contains("https://"));
        }

        // 2. Resolved notification reuses replaces_id 101
        notifier
            .send(
                NotificationRequest {
                    category: NotificationCategory::Docker,
                    severity: AlertSeverity::Info,
                    title: "api-gateway exited".into(),
                    body: "Back up".into(),
                    target: None,
                    fingerprint: "docker:exit:api-gateway".into(),
                    resolved: true,
                    actions: vec![],
                    force_bypass_filter: false,
                },
                &cfg,
                None,
                false,
            )
            .await;
        assert_eq!(backend.sent.lock().unwrap()[1].replaces_id, 101);

        // 3. Locked-state redaction hides details and offers Open only
        notifier
            .send(
                NotificationRequest {
                    category: NotificationCategory::System,
                    severity: AlertSeverity::Critical,
                    title: "Secret host CPU spike".into(),
                    body: "Confidential detail".into(),
                    target: Some("/system".into()),
                    fingerprint: "sys:cpu:locked".into(),
                    resolved: false,
                    actions: vec![("ack".into(), "Acknowledge".into())],
                    force_bypass_filter: false,
                },
                &cfg,
                None,
                true,
            )
            .await;
        {
            let sent = backend.sent.lock().unwrap();
            let last = sent.last().unwrap();
            assert!(!last.body.contains("Confidential"));
            assert!(last.body.contains("unlock Skopra"));
            assert_eq!(last.actions, vec!["open", "Open"]);
        }

        // 4. Sliding window rate limit (5 per category -> 6th sends 1 summary, 7th dropped)
        for i in 0..8 {
            notifier
                .send(
                    NotificationRequest {
                        category: NotificationCategory::Network,
                        severity: AlertSeverity::Warning,
                        title: format!("Ping drop #{i}"),
                        body: "Packet loss".into(),
                        target: None,
                        fingerprint: format!("net:rate:{i}"),
                        resolved: false,
                        actions: vec![],
                        force_bypass_filter: false,
                    },
                    &cfg,
                    None,
                    false,
                )
                .await;
        }
        let net_msgs: Vec<_> = backend
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.category_hint == "x-skopra.network")
            .cloned()
            .collect();
        assert_eq!(net_msgs.len(), 6); // 5 normal + 1 summary
        assert!(net_msgs[5].body.contains("rate limit"));

        // 5. Fallback toast when backend fails
        *backend.fail.lock().unwrap() = true;
        let toast = notifier
            .send(
                NotificationRequest {
                    category: NotificationCategory::Alerts,
                    severity: AlertSeverity::Critical,
                    title: "Fallback test".into(),
                    body: "Works without daemon".into(),
                    target: None,
                    fingerprint: "fallback:1".into(),
                    resolved: false,
                    actions: vec![],
                    force_bypass_filter: false,
                },
                &cfg,
                None,
                false,
            )
            .await;
        assert!(toast.is_some());
    }

    #[tokio::test]
    async fn force_bypass_filter_delivers_test_notification_despite_severity_and_quiet_hours() {
        let backend = Arc::new(FakeBackend::new());
        let notifier = Notifier::new(backend.clone());
        let mut cfg = NotificationConfig::default();
        cfg.min_severity = AlertSeverity::Critical;
        cfg.quiet_hours_enabled = true;
        cfg.quiet_hours_start = "00:00".into();
        cfg.quiet_hours_end = "23:59".into();

        // Non-forced Info popup is filtered out cleanly
        let filtered = notifier
            .send_with_outcome(
                NotificationRequest {
                    category: NotificationCategory::Alerts,
                    severity: AlertSeverity::Info,
                    title: "Filtered info".into(),
                    body: "Dropped".into(),
                    target: None,
                    fingerprint: "test:filtered".into(),
                    resolved: false,
                    actions: vec![],
                    force_bypass_filter: false,
                },
                &cfg,
                None,
                false,
            )
            .await;
        assert!(!filtered.outcome.desktop_delivered);
        assert!(filtered.outcome.suppressed_reason.is_some());

        // Forced test notification dispatches directly to D-Bus backend
        let delivered = notifier
            .send_with_outcome(
                NotificationRequest {
                    category: NotificationCategory::Alerts,
                    severity: AlertSeverity::Warning,
                    title: "Skopra Test".into(),
                    body: "Desktop popup check".into(),
                    target: Some("/settings".into()),
                    fingerprint: "test:alerts".into(),
                    resolved: false,
                    actions: vec![("open".into(), "Open".into())],
                    force_bypass_filter: true,
                },
                &cfg,
                None,
                false,
            )
            .await;
        assert!(delivered.outcome.desktop_delivered);
        assert_eq!(delivered.outcome.dbus_notification_id, Some(101));
        assert!(delivered.toast.is_none());
        assert_eq!(backend.sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn maps_all_alert_engine_categories_accurately() {
        assert_eq!(map_alert_category("FirewallBurst"), NotificationCategory::Firewall);
        assert_eq!(map_alert_category("Kernel"), NotificationCategory::Journal);
        assert_eq!(map_alert_category("ServiceFailure"), NotificationCategory::Services);
    }

    #[test]
    fn sanitize_truncates_and_escapes_html() {
        let long = format!("<script>alert(1)</script> {}", "x".repeat(250));
        let clean = sanitize_plain_text(&long);
        assert!(!clean.contains("<script>"));
        assert!(clean.contains("&lt;script&gt;"));
        assert!(clean.chars().count() <= 200);
    }
}
