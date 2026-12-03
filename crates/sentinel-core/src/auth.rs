use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::config::{ensure_private_dir, set_private_file_perms};
use crate::error::{SentinelError, SentinelResult};
use crate::models::{AuthLockState, AuthStatus};
use crate::validation::validate_password_policy;

const FREE_ATTEMPTS: u32 = 5;
const MAX_BACKOFF_SECS: u64 = 300;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthFileRecord {
    password_hash: String,
    failed_count: u32,
    locked_until_ts: Option<i64>,
}

impl std::fmt::Debug for AuthFileRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthFileRecord")
            .field("password_hash", &"[REDACTED]")
            .field("failed_count", &self.failed_count)
            .field("locked_until_ts", &self.locked_until_ts)
            .finish()
    }
}

struct AuthRuntimeState {
    session_token: Option<Zeroizing<[u8; 32]>>,
    last_activity: Instant,
    required: bool,
    idle_lock_minutes: u32,
    manually_locked: bool,
}

/// Manages local Argon2id app lock credentials, persisted exponential backoff, and in-memory session tokens.
pub struct AuthManager {
    auth_path: PathBuf,
    file_lock: Mutex<()>,
    runtime: RwLock<AuthRuntimeState>,
}

impl std::fmt::Debug for AuthManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthManager")
            .field("auth_path", &self.auth_path)
            .finish()
    }
}

impl AuthManager {
    pub fn new(auth_path: PathBuf, required: bool, idle_lock_minutes: u32) -> Self {
        Self {
            auth_path,
            file_lock: Mutex::new(()),
            runtime: RwLock::new(AuthRuntimeState {
                session_token: None,
                last_activity: Instant::now(),
                required,
                idle_lock_minutes,
                manually_locked: false,
            }),
        }
    }

    pub fn auth_path(&self) -> &Path {
        &self.auth_path
    }

    pub fn update_policy(&self, required: bool, idle_lock_minutes: u32) {
        let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
        rt.required = required;
        rt.idle_lock_minutes = idle_lock_minutes;
        if !required {
            rt.manually_locked = false;
        }
    }

    pub fn is_password_configured(&self) -> bool {
        self.auth_path.exists()
    }

    pub fn status(&self) -> AuthStatus {
        let _guard = self.file_lock.lock().expect("auth file lock poisoned");
        let rt = self.runtime.read().expect("auth runtime lock poisoned");
        let configured = self.auth_path.exists();

        if !configured {
            return AuthStatus {
                status: if rt.required {
                    AuthLockState::Unset
                } else if rt.manually_locked {
                    AuthLockState::Locked
                } else {
                    AuthLockState::Unlocked
                },
                retry_after_secs: 0,
                required: rt.required,
                idle_lock_minutes: rt.idle_lock_minutes,
            };
        }

        let retry_after_secs = match self.read_auth_file() {
            Ok(rec) => remaining_backoff_secs(rec.locked_until_ts),
            Err(err) => {
                warn!(%err, "failed reading auth.toml status");
                0
            }
        };

        let unlocked = if rt.required {
            rt.session_token.is_some()
        } else {
            !rt.manually_locked
        };

        AuthStatus {
            status: if unlocked {
                AuthLockState::Unlocked
            } else {
                AuthLockState::Locked
            },
            retry_after_secs,
            required: rt.required,
            idle_lock_minutes: rt.idle_lock_minutes,
        }
    }

    /// Sets the initial password when no `auth.toml` exists yet and unlocks the session.
    pub fn set_initial_password(&self, password: Zeroizing<String>) -> SentinelResult<AuthStatus> {
        validate_password_policy(&password)?;
        let _guard = self.file_lock.lock().expect("auth file lock poisoned");
        if self.auth_path.exists() {
            return Err(SentinelError::Validation(
                "local password is already configured; unlock and use Change Password instead"
                    .into(),
            ));
        }

        let password_hash = hash_password(password.as_bytes())?;
        let record = AuthFileRecord {
            password_hash,
            failed_count: 0,
            locked_until_ts: None,
        };
        self.write_auth_file_atomic(&record)?;

        {
            let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
            rt.session_token = Some(generate_session_token());
            rt.last_activity = Instant::now();
            rt.manually_locked = false;
        }
        info!(path = %self.auth_path.display(), "initialized local Strix app password");
        drop(_guard);
        Ok(self.status())
    }

    /// Verifies password with Argon2id and persisted exponential backoff, unlocking on success.
    pub fn login(&self, password: Zeroizing<String>) -> SentinelResult<AuthStatus> {
        let _guard = self.file_lock.lock().expect("auth file lock poisoned");
        if !self.auth_path.exists() {
            let rt = self.runtime.read().expect("auth runtime lock poisoned");
            if !rt.required && !rt.manually_locked {
                drop(rt);
                drop(_guard);
                return Ok(self.status());
            }
            return Err(SentinelError::Validation(
                "no password has been set yet; create a local password first".into(),
            ));
        }

        let mut record = self.read_auth_file()?;
        let wait = remaining_backoff_secs(record.locked_until_ts);
        if wait > 0 {
            return Err(SentinelError::AuthBackoff {
                retry_after_secs: wait,
            });
        }

        if !verify_hash(password.as_bytes(), &record.password_hash) {
            record.failed_count = record.failed_count.saturating_add(1);
            let penalty = compute_backoff_secs(record.failed_count);
            record.locked_until_ts = if penalty > 0 {
                Some(Utc::now().timestamp() + penalty as i64)
            } else {
                None
            };
            self.write_auth_file_atomic(&record)?;
            if penalty > 0 {
                return Err(SentinelError::AuthBackoff {
                    retry_after_secs: penalty,
                });
            }
            return Err(SentinelError::InvalidCredentials);
        }

        if record.failed_count != 0 || record.locked_until_ts.is_some() {
            record.failed_count = 0;
            record.locked_until_ts = None;
            self.write_auth_file_atomic(&record)?;
        }

        {
            let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
            rt.session_token = Some(generate_session_token());
            rt.last_activity = Instant::now();
            rt.manually_locked = false;
        }
        drop(_guard);
        Ok(self.status())
    }

    /// Verifies the current password without modifying session state (used before disabling required login).
    pub fn verify_current_password(&self, password: Zeroizing<String>) -> SentinelResult<()> {
        let _guard = self.file_lock.lock().expect("auth file lock poisoned");
        if !self.auth_path.exists() {
            return Err(SentinelError::Validation(
                "local password is not configured".into(),
            ));
        }
        let record = self.read_auth_file()?;
        let wait = remaining_backoff_secs(record.locked_until_ts);
        if wait > 0 {
            return Err(SentinelError::AuthBackoff {
                retry_after_secs: wait,
            });
        }
        if !verify_hash(password.as_bytes(), &record.password_hash) {
            return Err(SentinelError::InvalidCredentials);
        }
        Ok(())
    }

    /// Replaces the stored Argon2id hash after verifying the current password.
    pub fn change_password(
        &self,
        current_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
    ) -> SentinelResult<()> {
        self.require_session()?;
        validate_password_policy(&new_password)?;
        let _guard = self.file_lock.lock().expect("auth file lock poisoned");
        let mut record = self.read_auth_file()?;
        if !verify_hash(current_password.as_bytes(), &record.password_hash) {
            return Err(SentinelError::InvalidCredentials);
        }
        record.password_hash = hash_password(new_password.as_bytes())?;
        record.failed_count = 0;
        record.locked_until_ts = None;
        self.write_auth_file_atomic(&record)?;

        let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
        rt.session_token = Some(generate_session_token());
        rt.last_activity = Instant::now();
        info!("updated local Strix password");
        Ok(())
    }

    /// Locks the UI session and zeroizes the in-memory session token.
    pub fn lock(&self) {
        let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
        rt.session_token = None;
        rt.manually_locked = true;
    }

    /// Verifies an unlocked session and updates idle-lock activity timestamp.
    pub fn require_session(&self) -> SentinelResult<()> {
        let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
        if !rt.required && !rt.manually_locked {
            rt.last_activity = Instant::now();
            return Ok(());
        }
        if let Some(ref token) = rt.session_token {
            // Constant-time non-zero sanity check via subtle so token validity is uniform-time.
            let zero = [0u8; 32];
            if bool::from(token.as_slice().ct_eq(&zero)) {
                return Err(SentinelError::Locked);
            }
            rt.last_activity = Instant::now();
            Ok(())
        } else {
            Err(SentinelError::Locked)
        }
    }

    pub fn is_unlocked(&self) -> bool {
        let rt = self.runtime.read().expect("auth runtime lock poisoned");
        if !rt.required && !rt.manually_locked {
            true
        } else {
            rt.session_token.is_some()
        }
    }

    pub fn touch(&self) {
        let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
        if rt.session_token.is_some() {
            rt.last_activity = Instant::now();
        }
    }

    /// Locks the session if idle time exceeds `idle_lock_minutes`. Returns true when transition occurred.
    pub fn check_idle_timeout(&self) -> bool {
        let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
        if rt.idle_lock_minutes == 0 || !rt.required || rt.session_token.is_none() {
            return false;
        }
        let max_idle = Duration::from_secs(rt.idle_lock_minutes as u64 * 60);
        if rt.last_activity.elapsed() >= max_idle {
            rt.session_token = None;
            rt.manually_locked = true;
            return true;
        }
        false
    }

    #[cfg(test)]
    fn force_backdate_activity_for_test(&self, secs: u64) {
        let mut rt = self.runtime.write().expect("auth runtime lock poisoned");
        rt.last_activity = Instant::now() - Duration::from_secs(secs);
    }

    fn read_auth_file(&self) -> SentinelResult<AuthFileRecord> {
        let raw = fs::read_to_string(&self.auth_path).map_err(|e| {
            SentinelError::from_path_io(
                &self.auth_path.display().to_string(),
                e,
                "Check ownership and permissions of auth.toml",
            )
        })?;
        toml::from_str::<AuthFileRecord>(&raw)
            .map_err(|e| SentinelError::Config(format!("failed parsing auth.toml: {e}")))
    }

    fn write_auth_file_atomic(&self, record: &AuthFileRecord) -> SentinelResult<()> {
        if let Some(parent) = self.auth_path.parent() {
            ensure_private_dir(parent)?;
        }
        let serialized = toml::to_string_pretty(record)
            .map_err(|e| SentinelError::Config(format!("failed serializing auth.toml: {e}")))?;
        let tmp_path = self.auth_path.with_extension("toml.tmp");
        fs::write(&tmp_path, serialized)?;
        set_private_file_perms(&tmp_path);
        fs::rename(&tmp_path, &self.auth_path)?;
        set_private_file_perms(&self.auth_path);
        Ok(())
    }
}

fn argon2_instance() -> SentinelResult<Argon2<'static>> {
    let params = Params::new(65_536, 3, 1, None)
        .map_err(|e| SentinelError::Config(format!("invalid Argon2id params: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn hash_password(password: &[u8]) -> SentinelResult<String> {
    let salt = SaltString::generate(&mut ArgonOsRng);
    let argon2 = argon2_instance()?;
    argon2
        .hash_password(password, &salt)
        .map(|h| h.to_string())
        .map_err(|e| SentinelError::Config(format!("Argon2id password hashing failed: {e}")))
}

fn verify_hash(password: &[u8], phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    argon2_instance()
        .map(|a| a.verify_password(password, &parsed).is_ok())
        .unwrap_or(false)
}

fn generate_session_token() -> Zeroizing<[u8; 32]> {
    let mut buf = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *buf);
    buf
}

fn compute_backoff_secs(failed_count: u32) -> u64 {
    if failed_count <= FREE_ATTEMPTS {
        return 0;
    }
    let exp = (failed_count - FREE_ATTEMPTS - 1).min(10);
    let raw = 2u64.saturating_mul(1u64 << exp);
    raw.min(MAX_BACKOFF_SECS)
}

fn remaining_backoff_secs(locked_until_ts: Option<i64>) -> u64 {
    let Some(until) = locked_until_ts else {
        return 0;
    };
    let now = Utc::now().timestamp();
    if until > now {
        (until - now) as u64
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hashing_backoff_persistence_and_idle_lock() {
        let dir = std::env::temp_dir().join(format!("strix_auth_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let auth_path = dir.join("auth.toml");
        let mgr = AuthManager::new(auth_path.clone(), true, 10);

        assert_eq!(mgr.status().status, AuthLockState::Unset);
        assert!(matches!(mgr.require_session(), Err(SentinelError::Locked)));

        // Short password rejected
        assert!(mgr
            .set_initial_password(Zeroizing::new("short123".into()))
            .is_err());

        let status = mgr
            .set_initial_password(Zeroizing::new("correct-horse-battery-staple".into()))
            .expect("set initial password");
        assert_eq!(status.status, AuthLockState::Unlocked);
        assert!(mgr.require_session().is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Lock and fail 5 free attempts -> 6th triggers 2s backoff
        mgr.lock();
        assert_eq!(mgr.status().status, AuthLockState::Locked);
        for _ in 0..5 {
            assert!(matches!(
                mgr.login(Zeroizing::new("wrong-password-123".into())),
                Err(SentinelError::InvalidCredentials)
            ));
        }
        let sixth = mgr.login(Zeroizing::new("wrong-password-123".into()));
        assert!(matches!(
            sixth,
            Err(SentinelError::AuthBackoff {
                retry_after_secs: 2
            })
        ));

        // Simulate restart by loading fresh AuthManager from same auth.toml
        let restarted = AuthManager::new(auth_path.clone(), true, 10);
        assert_eq!(restarted.status().status, AuthLockState::Locked);
        assert!(restarted.status().retry_after_secs >= 1);

        // Wait or clear timestamp for login check using correct password once backoff lapses:
        let mut rec = restarted.read_auth_file().unwrap();
        rec.locked_until_ts = Some(Utc::now().timestamp() - 1);
        restarted.write_auth_file_atomic(&rec).unwrap();

        let unlocked = restarted
            .login(Zeroizing::new("correct-horse-battery-staple".into()))
            .expect("valid login");
        assert_eq!(unlocked.status, AuthLockState::Unlocked);

        // Change password
        restarted
            .change_password(
                Zeroizing::new("correct-horse-battery-staple".into()),
                Zeroizing::new("another-strong-passphrase-99".into()),
            )
            .expect("change password");

        // Idle lock trigger
        restarted.force_backdate_activity_for_test(605);
        assert!(restarted.check_idle_timeout());
        assert_eq!(restarted.status().status, AuthLockState::Locked);
        assert!(matches!(
            restarted.require_session(),
            Err(SentinelError::Locked)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
