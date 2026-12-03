use std::fs;
use std::path::PathBuf;

use sentinel_core::{SentinelError, SentinelResult};

const DESKTOP_FILENAME: &str = "ubuntu-sentinel.desktop";

pub fn autostart_file_path() -> SentinelResult<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| SentinelError::Config("HOME environment variable is not set".into()))?;
    let cfg_home = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    Ok(cfg_home.join("autostart").join(DESKTOP_FILENAME))
}

pub fn set_autostart_enabled(enabled: bool, start_minimized: bool) -> SentinelResult<bool> {
    let path = autostart_file_path()?;
    if enabled {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "/usr/bin/ubuntu-sentinel".to_string());
        let exec_line = if start_minimized {
            format!("\"{exe}\" --minimized")
        } else {
            format!("\"{exe}\"")
        };
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nVersion=1.0\nName=Strix\nComment=Linux Observability and Security Console\nExec={exec_line}\nIcon=ubuntu-sentinel\nTerminal=false\nCategories=System;Monitor;Security;\nX-GNOME-Autostart-enabled=true\n"
        );
        fs::write(&path, desktop)?;
        Ok(true)
    } else {
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(false)
    }
}
