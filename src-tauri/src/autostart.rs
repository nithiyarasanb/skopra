use std::fs;
use std::path::PathBuf;

use skopra_core::{SkopraError, SkopraResult};

const DESKTOP_FILENAME: &str = "skopra.desktop";

pub fn autostart_file_path() -> SkopraResult<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| SkopraError::Config("HOME environment variable is not set".into()))?;
    let cfg_home = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    Ok(cfg_home.join("autostart").join(DESKTOP_FILENAME))
}

pub fn set_autostart_enabled(enabled: bool, start_minimized: bool) -> SkopraResult<bool> {
    let path = autostart_file_path()?;
    if enabled {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "/usr/bin/skopra".to_string());
        let exec_line = if start_minimized {
            format!("\"{exe}\" --minimized")
        } else {
            format!("\"{exe}\"")
        };
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nVersion=1.0\nName=Skopra\nComment=Linux Observability and Security Console\nExec={exec_line}\nIcon=skopra\nTerminal=false\nCategories=System;Monitor;Security;\nX-GNOME-Autostart-enabled=true\n"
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
