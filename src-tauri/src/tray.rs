use std::sync::atomic::Ordering;

use chrono::{Duration, Utc};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

use skopra_core::{AlertSeverity, AlertState, FeatureId, UiNavigatePayload};

use crate::state::AppState;

const TRAY_ID: &str = "skopra-tray";

pub fn setup_system_tray(app: &AppHandle) -> tauri::Result<()> {
    let menu = build_tray_menu(app)?;
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("Skopra — Linux Observability")
        .show_menu_on_left_click(false);

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder
        .on_menu_event(|app, event| handle_tray_action(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

pub fn rebuild_tray_menu(app: &AppHandle) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

pub fn update_tray_critical_badge(app: &AppHandle, unacked_critical: usize) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let tip = if unacked_critical == 0 {
            "Skopra — Linux Observability".to_string()
        } else {
            format!("Skopra — {unacked_critical} critical alerts")
        };
        let _ = tray.set_tooltip(Some(&tip));
    }
}

fn build_tray_menu(app: &AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let state = app.state::<AppState>();
    let vpn_enabled = state.feature_manager.is_enabled(FeatureId::VpnManager);
    let last_vpn = if vpn_enabled {
        state.vpn_manager.last_profile()
    } else {
        None
    };

    let show_item = MenuItemBuilder::with_id("show", "Open Skopra").build(app)?;
    let pause_item = MenuItemBuilder::with_id("toggle_pause", "Pause / Resume Collection").build(app)?;
    let mute_1h = MenuItemBuilder::with_id("mute_1h", "Mute notifications (1h)").build(app)?;
    let mute_clear = MenuItemBuilder::with_id("mute_clear", "Unmute notifications").build(app)?;
    let lock_item = MenuItemBuilder::with_id("lock_now", "Lock Skopra (Ctrl+L)").build(app)?;
    let quit_item = MenuItemBuilder::with_id("quit", "Quit Skopra").build(app)?;

    let mut builder = MenuBuilder::new(app).items(&[&show_item, &pause_item]);
    if let Some(ref prof) = last_vpn {
        let label = format!("VPN: Connect / Disconnect {prof}");
        let vpn_item = MenuItemBuilder::with_id("vpn_quick", label).build(app)?;
        builder = builder.item(&vpn_item);
    }
    builder
        .items(&[&mute_1h, &mute_clear, &lock_item, &quit_item])
        .build()
}

fn handle_tray_action(app: &AppHandle, action_id: &str) {
    let state = app.state::<AppState>();
    match action_id {
        "show" => show_main_window(app),
        "toggle_pause" => {
            let next = !state.paused.load(Ordering::Relaxed);
            state.paused.store(next, Ordering::Relaxed);
            let _ = app.emit("telemetry://paused", next);
        }
        "mute_1h" => {
            state
                .notifier
                .set_mute_until(Some(Utc::now() + Duration::hours(1)));
        }
        "mute_clear" => {
            state.notifier.set_mute_until(None);
        }
        "vpn_quick" => {
            show_main_window(app);
            if state.auth_manager.is_unlocked() && state.feature_manager.is_enabled(FeatureId::VpnManager) {
                let _ = app.emit(
                    "telemetry://navigate",
                    UiNavigatePayload {
                        route: "/network".to_string(),
                        param: state.vpn_manager.last_profile(),
                    },
                );
            }
        }
        "lock_now" => {
            state.docker_streams.stop_all();
            state.vpn_manager.clear_sensitive_urls();
            state.auth_manager.lock();
            let _ = app.emit("telemetry://auth", state.auth_manager.status());
        }
        "quit" => {
            state.shutdown.store(true, Ordering::Relaxed);
            state.docker_streams.stop_all();
            state.supervisor.shutdown_all();
            app.exit(0);
        }
        _ => {}
    }
}

pub async fn compute_unacked_critical(state: &AppState) -> usize {
    state
        .alert_engine
        .lock()
        .await
        .list_alerts()
        .into_iter()
        .filter(|a| a.state == AlertState::Active && a.severity == AlertSeverity::Critical)
        .count()
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}
