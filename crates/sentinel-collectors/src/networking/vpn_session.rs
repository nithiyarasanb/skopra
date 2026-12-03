use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use futures::StreamExt;
use tokio::sync::mpsc;
use tracing::info;
use zbus::zvariant::{ObjectPath, OwnedObjectPath};
use zbus::{Connection, Proxy};

use sentinel_core::validation::{validate_openvpn3_dbus_path, validate_ovpn_profile_name};
use sentinel_core::{
    NetworkInterfaceInfo, OpenVpn3AuthPrompt, SentinelError, SentinelResult, TelemetryEvent,
    VpnSessionInfo, VpnSessionState,
};

use crate::vpn::{
    disconnect_openvpn3_session, ensure_openvpn3_compression_override, list_openvpn3_profiles,
    poll_session_prompt,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
pub enum VpnBackendProbe {
    Connecting(String),
    AwaitingOAuth { url: String, message: String },
    Connected(String),
    Disconnected(String),
    Error(String),
}

/// Abstracted OpenVPN3 D-Bus backend so unit tests verify every state transition without live D-Bus.
pub trait VpnDbusBackend: Send + Sync {
    fn list_profiles(&self) -> BoxFuture<'_, SentinelResult<Vec<String>>>;
    fn start_session(&self, profile: &str) -> BoxFuture<'_, SentinelResult<String>>;
    fn disconnect_session(&self, profile: &str, session_path: Option<&str>) -> BoxFuture<'_, SentinelResult<()>>;
    fn poll_or_wait_state<'a>(
        &'a self,
        session_path: &'a str,
        profile: &'a str,
        wait: Duration,
    ) -> BoxFuture<'a, VpnBackendProbe>;
}

pub struct RealOpenVpn3Backend;

impl VpnDbusBackend for RealOpenVpn3Backend {
    fn list_profiles(&self) -> BoxFuture<'_, SentinelResult<Vec<String>>> {
        Box::pin(async {
            let list = list_openvpn3_profiles().await?;
            Ok(list.into_iter().map(|p| p.name).collect())
        })
    }

    fn start_session(&self, profile: &str) -> BoxFuture<'_, SentinelResult<String>> {
        let valid_name = profile.to_string();
        Box::pin(async move {
            let valid_name = validate_ovpn_profile_name(&valid_name)?;
            let conn = Connection::system()
                .await
                .map_err(|e| SentinelError::Dbus(format!("cannot connect to system D-Bus: {e}")))?;

            let cfg_mgr = Proxy::new(
                &conn,
                "net.openvpn.v3.configuration",
                "/net/openvpn/v3/configuration",
                "net.openvpn.v3.configuration",
            )
            .await
            .map_err(|e| SentinelError::Dbus(e.to_string()))?;

            let cfg_paths: Vec<OwnedObjectPath> = cfg_mgr
                .call("LookupConfigName", &(valid_name.as_str(),))
                .await
                .map_err(|e| SentinelError::Dbus(e.to_string()))?;
            let cfg_path = cfg_paths.into_iter().next().ok_or_else(|| {
                SentinelError::NotFound(format!(
                    "No user-owned OpenVPN3 config named '{valid_name}'. Upload the .ovpn profile first."
                ))
            })?;

            let sess_mgr = Proxy::new(
                &conn,
                "net.openvpn.v3.sessions",
                "/net/openvpn/v3/sessions",
                "net.openvpn.v3.sessions",
            )
            .await
            .map_err(|e| SentinelError::Dbus(e.to_string()))?;

            if let Err(err) =
                ensure_openvpn3_compression_override(&conn, cfg_path.as_str(), "asym").await
            {
                tracing::warn!(profile = %valid_name, %err, "failed applying OpenVPN3 allow-compression=asym before connect");
            }

            let cfg_obj_ref: ObjectPath<'_> = cfg_path.as_ref();
            let session_path: OwnedObjectPath = sess_mgr
                .call("NewTunnel", &(cfg_obj_ref,))
                .await
                .map_err(|e| SentinelError::Dbus(format!("OpenVPN3 NewTunnel failed: {e}")))?;

            let sess_proxy = Proxy::new(
                &conn,
                "net.openvpn.v3.sessions",
                session_path.as_str(),
                "net.openvpn.v3.sessions",
            )
            .await
            .map_err(|e| SentinelError::Dbus(e.to_string()))?;

            let mut ready_err = None;
            for _ in 0..8 {
                match sess_proxy.call::<_, _, ()>("Ready", &()).await {
                    Ok(()) => {
                        ready_err = None;
                        break;
                    }
                    Err(err) => {
                        ready_err = Some(err);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
            if let Some(err) = ready_err {
                return Err(SentinelError::Dbus(format!("OpenVPN3 Ready failed: {err}")));
            }

            sess_proxy
                .call::<_, _, ()>("Connect", &())
                .await
                .map_err(|e| SentinelError::Dbus(format!("OpenVPN3 Connect failed: {e}")))?;

            let sp = session_path.to_string();
            validate_openvpn3_dbus_path(&sp)?;
            Ok(sp)
        })
    }

    fn disconnect_session(&self, profile: &str, session_path: Option<&str>) -> BoxFuture<'_, SentinelResult<()>> {
        let profile = profile.to_string();
        let sess_opt = session_path.map(str::to_string);
        Box::pin(async move {
            if let Some(sp) = sess_opt {
                if validate_openvpn3_dbus_path(&sp).is_ok() {
                    if let Ok(conn) = Connection::system().await {
                        if let Ok(proxy) = Proxy::new(
                            &conn,
                            "net.openvpn.v3.sessions",
                            sp.as_str(),
                            "net.openvpn.v3.sessions",
                        )
                        .await
                        {
                            if proxy.call::<_, _, ()>("Disconnect", &()).await.is_ok() {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            disconnect_openvpn3_session(&profile).await
        })
    }

    fn poll_or_wait_state<'a>(
        &'a self,
        session_path: &'a str,
        profile: &'a str,
        wait: Duration,
    ) -> BoxFuture<'a, VpnBackendProbe> {
        Box::pin(async move {
            let Ok(conn) = Connection::system().await else {
                tokio::time::sleep(wait).await;
                return VpnBackendProbe::Disconnected("D-Bus unavailable".into());
            };
            let Ok(proxy) = Proxy::new(
                &conn,
                "net.openvpn.v3.sessions",
                session_path,
                "net.openvpn.v3.sessions",
            )
            .await
            else {
                tokio::time::sleep(wait).await;
                return VpnBackendProbe::Disconnected("Session ended".into());
            };

            // Subscribe to StatusChange D-Bus signal with bounded 2s fallback timeout.
            if let Ok(mut stream) = proxy.receive_signal("StatusChange").await {
                let _ = tokio::time::timeout(wait, stream.next()).await;
            } else {
                tokio::time::sleep(wait).await;
            }

            let Some(prompt) = poll_session_prompt(&proxy, session_path, profile).await else {
                return VpnBackendProbe::Disconnected("Session removed".into());
            };
            match prompt.auth_kind.as_str() {
                "oauth_url" => {
                    if let Some(url) = prompt.auth_url {
                        VpnBackendProbe::AwaitingOAuth {
                            url,
                            message: prompt.message,
                        }
                    } else {
                        VpnBackendProbe::Connecting(prompt.message)
                    }
                }
                "connected" => VpnBackendProbe::Connected(prompt.message),
                "failed" => VpnBackendProbe::Error(prompt.message),
                "disconnected" => VpnBackendProbe::Disconnected(prompt.message),
                _ => VpnBackendProbe::Connecting(prompt.message),
            }
        })
    }
}

#[derive(Debug, Clone)]
struct ManagedEntry {
    info: VpnSessionInfo,
    started_at: Option<Instant>,
    timeout_secs: u64,
    cancelled: bool,
}

/// Manages interactive OpenVPN3 session transitions, OAuth2 handoff in RAM only, and stats sync.
pub struct VpnSessionManager {
    backend: Arc<dyn VpnDbusBackend>,
    sessions: RwLock<HashMap<String, ManagedEntry>>,
    oauth_urls: Mutex<HashMap<String, String>>,
    in_flight: Mutex<HashSet<String>>,
    last_profile: RwLock<Option<String>>,
}

impl VpnSessionManager {
    pub fn new(backend: Arc<dyn VpnDbusBackend>) -> Self {
        Self {
            backend,
            sessions: RwLock::new(HashMap::new()),
            oauth_urls: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashSet::new()),
            last_profile: RwLock::new(None),
        }
    }

    pub fn last_profile(&self) -> Option<String> {
        self.last_profile.read().expect("last_profile poisoned").clone()
    }

    pub fn list_sessions(&self) -> Vec<VpnSessionInfo> {
        let mut guard = self.sessions.write().expect("sessions lock poisoned");
        let now_utc = Utc::now();
        let mut out = Vec::with_capacity(guard.len());
        for entry in guard.values_mut() {
            if let Some(since) = entry.info.since {
                if entry.info.state == VpnSessionState::Connected {
                    entry.info.connected_secs = Some((now_utc - since).num_seconds().max(0) as u64);
                }
            }
            if matches!(
                entry.info.state,
                VpnSessionState::Connecting | VpnSessionState::AwaitingAuth
            ) {
                if let Some(started) = entry.started_at {
                    let elapsed = started.elapsed().as_secs();
                    entry.info.timeout_remaining_secs = Some(entry.timeout_secs.saturating_sub(elapsed));
                }
            } else {
                entry.info.timeout_remaining_secs = None;
            }
            out.push(entry.info.clone());
        }
        out.sort_by(|a, b| a.profile.cmp(&b.profile));
        out
    }

    pub fn get_oauth_url(&self, profile: &str) -> Option<String> {
        self.oauth_urls
            .lock()
            .expect("oauth lock poisoned")
            .get(profile)
            .cloned()
    }

    pub fn clear_sensitive_urls(&self) {
        self.oauth_urls.lock().expect("oauth lock poisoned").clear();
    }

    /// Reconciles live OpenVPN3 profiles and network interface throughput into session views.
    pub async fn sync_external_state(
        &self,
        profiles: &[sentinel_core::OpenVpn3ProfileInfo],
        interfaces: &[NetworkInterfaceInfo],
    ) -> Vec<VpnSessionInfo> {
        let mut guard = self.sessions.write().expect("sessions lock poisoned");
        for prof in profiles {
            let entry = guard.entry(prof.name.clone()).or_insert_with(|| ManagedEntry {
                info: VpnSessionInfo {
                    profile: prof.name.clone(),
                    config_path: prof.dbus_path.clone(),
                    session_path: prof.active_session_path.clone(),
                    state: VpnSessionState::Disconnected,
                    since: None,
                    connected_secs: None,
                    interface: None,
                    local_ip: None,
                    remote_ip: None,
                    bytes_in: 0,
                    bytes_out: 0,
                    message: prof.details.clone(),
                    timeout_remaining_secs: None,
                    oauth_pending: false,
                },
                started_at: None,
                timeout_secs: 120,
                cancelled: false,
            });
            entry.info.config_path = prof.dbus_path.clone().or_else(|| entry.info.config_path.clone());
            if prof.active_session_path.is_some() {
                entry.info.session_path = prof.active_session_path.clone();
            }

            // Reconcile state only when no local connect/disconnect transition is driving it.
            let busy = matches!(
                entry.info.state,
                VpnSessionState::Connecting
                    | VpnSessionState::AwaitingAuth
                    | VpnSessionState::Disconnecting
            );
            if !busy {
                let is_conn = prof.active_state.eq_ignore_ascii_case("Connected");
                if is_conn {
                    entry.info.state = VpnSessionState::Connected;
                    if entry.info.since.is_none() {
                        entry.info.since = Some(Utc::now());
                    }
                } else if entry.info.state == VpnSessionState::Connected {
                    entry.info.state = VpnSessionState::Disconnected;
                    entry.info.since = None;
                    entry.info.connected_secs = None;
                    entry.info.oauth_pending = false;
                }
            }

            if entry.info.state == VpnSessionState::Connected {
                if let Some(iface) = interfaces.iter().find(|i| i.is_vpn) {
                    entry.info.interface = Some(iface.name.clone());
                    entry.info.local_ip = iface.ipv4_addrs.first().cloned();
                    entry.info.bytes_in = iface.rx_bytes;
                    entry.info.bytes_out = iface.tx_bytes;
                }
            }
        }
        drop(guard);
        self.list_sessions()
    }

    /// Starts an interactive OpenVPN3 connect state machine (single in-flight per profile).
    pub async fn connect_profile(
        self: &Arc<Self>,
        profile: &str,
        timeout_secs: u64,
        tx: Option<mpsc::Sender<TelemetryEvent>>,
        on_auth_prompt: impl Fn(OpenVpn3AuthPrompt) + Send + Sync + 'static,
        on_audit: impl Fn(String, String, String, Option<String>) + Send + Sync + 'static,
    ) -> SentinelResult<VpnSessionInfo> {
        let valid = validate_ovpn_profile_name(profile)?;
        {
            let mut lock = self.in_flight.lock().expect("in_flight poisoned");
            if !lock.insert(valid.clone()) {
                return Err(SentinelError::Validation(format!(
                    "connection transition already in progress for '{valid}'"
                )));
            }
        }
        *self.last_profile.write().expect("last_profile poisoned") = Some(valid.clone());

        self.set_state(
            &valid,
            VpnSessionState::Connecting,
            None,
            "Starting OpenVPN3 session...",
            timeout_secs,
            false,
        );
        self.emit_state(tx.as_ref());

        let sess_path = match self.backend.start_session(&valid).await {
            Ok(p) => p,
            Err(err) => {
                self.in_flight.lock().expect("in_flight poisoned").remove(&valid);
                self.set_state(
                    &valid,
                    VpnSessionState::Error,
                    None,
                    &err.to_string(),
                    timeout_secs,
                    false,
                );
                self.emit_state(tx.as_ref());
                on_audit(
                    valid.clone(),
                    "connect".to_string(),
                    "error".to_string(),
                    Some(err.to_string()),
                );
                return Err(err);
            }
        };

        self.set_state(
            &valid,
            VpnSessionState::Connecting,
            Some(sess_path.clone()),
            "Waiting for OpenVPN3 handshake or OAuth2 prompt...",
            timeout_secs,
            false,
        );
        self.emit_state(tx.as_ref());

        let mgr = Arc::clone(self);
        let profile_bg = valid.clone();
        let sess_bg = sess_path.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let timeout_dur = Duration::from_secs(timeout_secs.max(5));
            let mut last_url: Option<String> = None;

            loop {
                if mgr.is_cancelled(&profile_bg) {
                    let _ = mgr.backend.disconnect_session(&profile_bg, Some(&sess_bg)).await;
                    mgr.oauth_urls.lock().expect("oauth poisoned").remove(&profile_bg);
                    mgr.set_state(
                        &profile_bg,
                        VpnSessionState::Disconnected,
                        None,
                        "Connection cancelled by user",
                        timeout_secs,
                        false,
                    );
                    mgr.in_flight.lock().expect("in_flight poisoned").remove(&profile_bg);
                    mgr.emit_state(tx.as_ref());
                    on_audit(
                        profile_bg.clone(),
                        "cancel".to_string(),
                        "cancelled".to_string(),
                        None,
                    );
                    break;
                }

                if started.elapsed() >= timeout_dur {
                    let _ = mgr.backend.disconnect_session(&profile_bg, Some(&sess_bg)).await;
                    mgr.oauth_urls.lock().expect("oauth poisoned").remove(&profile_bg);
                    let detail = format!("Timed out after {}s waiting for connection", timeout_secs);
                    mgr.set_state(
                        &profile_bg,
                        VpnSessionState::Error,
                        None,
                        &detail,
                        timeout_secs,
                        false,
                    );
                    mgr.in_flight.lock().expect("in_flight poisoned").remove(&profile_bg);
                    mgr.emit_state(tx.as_ref());
                    on_audit(
                        profile_bg.clone(),
                        "connect".to_string(),
                        "timeout".to_string(),
                        Some(detail),
                    );
                    break;
                }

                let probe = mgr
                    .backend
                    .poll_or_wait_state(&sess_bg, &profile_bg, Duration::from_secs(2))
                    .await;

                if mgr.is_cancelled(&profile_bg) {
                    continue;
                }

                match probe {
                    VpnBackendProbe::AwaitingOAuth { url, message } => {
                        if last_url.as_deref() != Some(url.as_str()) {
                            last_url = Some(url.clone());
                            mgr.oauth_urls
                                .lock()
                                .expect("oauth poisoned")
                                .insert(profile_bg.clone(), url.clone());
                            on_auth_prompt(OpenVpn3AuthPrompt {
                                session_path: sess_bg.clone(),
                                config_name: profile_bg.clone(),
                                auth_kind: "oauth_url".to_string(),
                                auth_url: Some(url),
                                message: message.clone(),
                                timestamp: Utc::now(),
                            });
                        }
                        mgr.set_state(
                            &profile_bg,
                            VpnSessionState::AwaitingAuth,
                            Some(sess_bg.clone()),
                            &message,
                            timeout_secs,
                            true,
                        );
                        mgr.emit_state(tx.as_ref());
                    }
                    VpnBackendProbe::Connected(message) => {
                        mgr.oauth_urls.lock().expect("oauth poisoned").remove(&profile_bg);
                        mgr.mark_connected(&profile_bg, &sess_bg, &message);
                        mgr.in_flight.lock().expect("in_flight poisoned").remove(&profile_bg);
                        mgr.emit_state(tx.as_ref());
                        on_auth_prompt(OpenVpn3AuthPrompt {
                            session_path: sess_bg.clone(),
                            config_name: profile_bg.clone(),
                            auth_kind: "connected".to_string(),
                            auth_url: None,
                            message: message.clone(),
                            timestamp: Utc::now(),
                        });
                        on_audit(profile_bg.clone(), "connect".to_string(), "ok".to_string(), None);
                        info!(profile = %profile_bg, "OpenVPN3 connected");
                        break;
                    }
                    VpnBackendProbe::Error(reason) => {
                        let _ = mgr.backend.disconnect_session(&profile_bg, Some(&sess_bg)).await;
                        mgr.oauth_urls.lock().expect("oauth poisoned").remove(&profile_bg);
                        mgr.set_state(
                            &profile_bg,
                            VpnSessionState::Error,
                            None,
                            &reason,
                            timeout_secs,
                            false,
                        );
                        mgr.in_flight.lock().expect("in_flight poisoned").remove(&profile_bg);
                        mgr.emit_state(tx.as_ref());
                        on_auth_prompt(OpenVpn3AuthPrompt {
                            session_path: sess_bg.clone(),
                            config_name: profile_bg.clone(),
                            auth_kind: "failed".to_string(),
                            auth_url: None,
                            message: reason.clone(),
                            timestamp: Utc::now(),
                        });
                        on_audit(
                            profile_bg.clone(),
                            "connect".to_string(),
                            "error".to_string(),
                            Some(reason),
                        );
                        break;
                    }
                    VpnBackendProbe::Disconnected(reason) => {
                        mgr.oauth_urls.lock().expect("oauth poisoned").remove(&profile_bg);
                        mgr.set_state(
                            &profile_bg,
                            VpnSessionState::Disconnected,
                            None,
                            &reason,
                            timeout_secs,
                            false,
                        );
                        mgr.in_flight.lock().expect("in_flight poisoned").remove(&profile_bg);
                        mgr.emit_state(tx.as_ref());
                        break;
                    }
                    VpnBackendProbe::Connecting(msg) => {
                        mgr.set_state(
                            &profile_bg,
                            VpnSessionState::Connecting,
                            Some(sess_bg.clone()),
                            &msg,
                            timeout_secs,
                            false,
                        );
                        mgr.emit_state(tx.as_ref());
                    }
                }
            }
        });

        Ok(self
            .sessions
            .read()
            .expect("sessions lock poisoned")
            .get(&valid)
            .map(|e| e.info.clone())
            .expect("entry inserted"))
    }

    pub async fn cancel_connect(&self, profile: &str) -> SentinelResult<()> {
        let valid = validate_ovpn_profile_name(profile)?;
        let mut guard = self.sessions.write().expect("sessions lock poisoned");
        let Some(entry) = guard.get_mut(&valid) else {
            return Err(SentinelError::NotFound(format!(
                "no active connection attempt for '{valid}'"
            )));
        };
        if !matches!(
            entry.info.state,
            VpnSessionState::Connecting | VpnSessionState::AwaitingAuth
        ) {
            return Err(SentinelError::Validation(format!(
                "profile '{valid}' is not currently connecting"
            )));
        }
        entry.cancelled = true;
        entry.info.message = "Cancelling connection...".to_string();
        Ok(())
    }

    pub async fn disconnect_profile(
        &self,
        profile: &str,
        tx: Option<&mpsc::Sender<TelemetryEvent>>,
    ) -> SentinelResult<()> {
        let valid = validate_ovpn_profile_name(profile)?;
        *self.last_profile.write().expect("last_profile poisoned") = Some(valid.clone());
        let sess_path = {
            let mut guard = self.sessions.write().expect("sessions lock poisoned");
            if let Some(e) = guard.get_mut(&valid) {
                e.info.state = VpnSessionState::Disconnecting;
                e.info.message = "Disconnecting OpenVPN3 tunnel...".to_string();
                e.info.session_path.clone()
            } else {
                None
            }
        };
        self.emit_state(tx);

        let res = self
            .backend
            .disconnect_session(&valid, sess_path.as_deref())
            .await;

        self.oauth_urls.lock().expect("oauth poisoned").remove(&valid);
        self.in_flight.lock().expect("in_flight poisoned").remove(&valid);
        let mut guard = self.sessions.write().expect("sessions lock poisoned");
        if let Some(e) = guard.get_mut(&valid) {
            match &res {
                Ok(()) => {
                    e.info.state = VpnSessionState::Disconnected;
                    e.info.session_path = None;
                    e.info.since = None;
                    e.info.connected_secs = None;
                    e.info.oauth_pending = false;
                    e.info.message = "Disconnected".to_string();
                }
                Err(err) => {
                    e.info.state = VpnSessionState::Error;
                    e.info.message = err.to_string();
                }
            }
        }
        drop(guard);
        self.emit_state(tx);
        res
    }

    fn set_state(
        &self,
        profile: &str,
        state: VpnSessionState,
        session_path: Option<String>,
        message: &str,
        timeout_secs: u64,
        oauth_pending: bool,
    ) {
        let mut guard = self.sessions.write().expect("sessions lock poisoned");
        let entry = guard.entry(profile.to_string()).or_insert_with(|| ManagedEntry {
            info: VpnSessionInfo {
                profile: profile.to_string(),
                config_path: None,
                session_path: None,
                state,
                since: None,
                connected_secs: None,
                interface: None,
                local_ip: None,
                remote_ip: None,
                bytes_in: 0,
                bytes_out: 0,
                message: String::new(),
                timeout_remaining_secs: None,
                oauth_pending: false,
            },
            started_at: Some(Instant::now()),
            timeout_secs,
            cancelled: false,
        });
        entry.info.state = state;
        if session_path.is_some() {
            entry.info.session_path = session_path;
        }
        if state != VpnSessionState::Connected {
            entry.info.since = None;
            entry.info.connected_secs = None;
        }
        if matches!(state, VpnSessionState::Connecting) && entry.started_at.is_none() {
            entry.started_at = Some(Instant::now());
        }
        if matches!(
            state,
            VpnSessionState::Disconnected | VpnSessionState::Error | VpnSessionState::Connected
        ) {
            entry.started_at = None;
            entry.cancelled = false;
        }
        entry.timeout_secs = timeout_secs;
        entry.info.message = message.to_string();
        entry.info.oauth_pending = oauth_pending;
    }

    fn mark_connected(&self, profile: &str, sess_path: &str, message: &str) {
        let mut guard = self.sessions.write().expect("sessions lock poisoned");
        if let Some(entry) = guard.get_mut(profile) {
            entry.info.state = VpnSessionState::Connected;
            entry.info.session_path = Some(sess_path.to_string());
            entry.info.since = Some(Utc::now());
            entry.info.connected_secs = Some(0);
            entry.info.oauth_pending = false;
            entry.info.message = message.to_string();
            entry.started_at = None;
            entry.cancelled = false;
        }
    }

    fn is_cancelled(&self, profile: &str) -> bool {
        self.sessions
            .read()
            .expect("sessions lock poisoned")
            .get(profile)
            .map(|e| e.cancelled)
            .unwrap_or(false)
    }

    fn emit_state(&self, tx: Option<&mpsc::Sender<TelemetryEvent>>) {
        if let Some(sender) = tx {
            let list = self.list_sessions();
            let _ = sender.try_send(TelemetryEvent::VpnState(list));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct FakeBackend {
        steps: Mutex<VecDeque<VpnBackendProbe>>,
        disconnects: Mutex<u32>,
        fail_start: Mutex<bool>,
    }

    impl FakeBackend {
        fn new(steps: Vec<VpnBackendProbe>) -> Self {
            Self {
                steps: Mutex::new(VecDeque::from(steps)),
                disconnects: Mutex::new(0),
                fail_start: Mutex::new(false),
            }
        }
    }

    impl VpnDbusBackend for FakeBackend {
        fn list_profiles(&self) -> BoxFuture<'_, SentinelResult<Vec<String>>> {
            Box::pin(async { Ok(vec!["corp-oauth".to_string()]) })
        }

        fn start_session(&self, _profile: &str) -> BoxFuture<'_, SentinelResult<String>> {
            let fail = *self.fail_start.lock().unwrap();
            Box::pin(async move {
                if fail {
                    Err(SentinelError::Dbus("mock NewTunnel failure".into()))
                } else {
                    Ok("/net/openvpn/v3/sessions/test_1".into())
                }
            })
        }

        fn disconnect_session(
            &self,
            _profile: &str,
            _session_path: Option<&str>,
        ) -> BoxFuture<'_, SentinelResult<()>> {
            *self.disconnects.lock().unwrap() += 1;
            Box::pin(async { Ok(()) })
        }

        fn poll_or_wait_state<'a>(
            &'a self,
            _session_path: &'a str,
            _profile: &'a str,
            _wait: Duration,
        ) -> BoxFuture<'a, VpnBackendProbe> {
            let next = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(VpnBackendProbe::Connecting("still waiting".into()));
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                next
            })
        }
    }

    #[tokio::test]
    async fn state_machine_handles_oauth_connect_disconnect_cancel_and_error() {
        let backend = Arc::new(FakeBackend::new(vec![
            VpnBackendProbe::AwaitingOAuth {
                url: "https://auth.example.com/oauth2/start?state=1".into(),
                message: "Open browser".into(),
            },
            VpnBackendProbe::Connected("tunnel active".into()),
        ]));
        let mgr = Arc::new(VpnSessionManager::new(backend.clone()));
        let (tx, mut rx) = mpsc::channel(64);
        let audits = Arc::new(Mutex::new(Vec::new()));
        let audits_cb = Arc::clone(&audits);

        mgr.connect_profile(
            "corp-oauth",
            10,
            Some(tx.clone()),
            |_| {},
            move |p, a, o, _| {
                audits_cb.lock().unwrap().push((p, a, o));
            },
        )
        .await
        .unwrap();

        // Double click while in-flight rejected cleanly
        assert!(mgr
            .connect_profile("corp-oauth", 10, None, |_| {}, |_, _, _, _| {})
            .await
            .is_err());

        tokio::time::sleep(Duration::from_millis(120)).await;
        let list = mgr.list_sessions();
        assert_eq!(list[0].state, VpnSessionState::Connected);
        // OAuth URL cleared after connection
        assert!(mgr.get_oauth_url("corp-oauth").is_none());

        mgr.disconnect_profile("corp-oauth", Some(&tx)).await.unwrap();
        assert_eq!(mgr.list_sessions()[0].state, VpnSessionState::Disconnected);
        assert_eq!(audits.lock().unwrap().len(), 1);
        assert!(rx.try_recv().is_ok());

        // Cancel flow
        let slow_backend = Arc::new(FakeBackend::new(vec![VpnBackendProbe::Connecting("slow".into()); 10]));
        let mgr2 = Arc::new(VpnSessionManager::new(slow_backend.clone()));
        mgr2.connect_profile("lab-vpn", 10, None, |_| {}, |_, _, _, _| {})
            .await
            .unwrap();
        mgr2.cancel_connect("lab-vpn").await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(mgr2.list_sessions()[0].state, VpnSessionState::Disconnected);
        assert!(*slow_backend.disconnects.lock().unwrap() >= 1);

        // Error transition
        let err_backend = Arc::new(FakeBackend::new(vec![VpnBackendProbe::Error("auth refused".into())]));
        let mgr3 = Arc::new(VpnSessionManager::new(err_backend));
        mgr3.connect_profile("eu-gw", 10, None, |_| {}, |_, _, _, _| {})
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(mgr3.list_sessions()[0].state, VpnSessionState::Error);
    }
}
