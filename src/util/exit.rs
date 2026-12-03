//! Documented process exit codes (see README "Exit codes").

pub const GENERAL: i32 = 1;
pub const MULLVAD_MISSING: i32 = 2;
/// Restore ran but the resulting state could not be verified; the recovery
/// record was kept.
pub const RESTORE_UNVERIFIED: i32 = 3;
/// Another mullvadctl privacy-session holds the session lock.
pub const SESSION_CONFLICT: i32 = 4;
/// The tunnel did not reach the requested state before the deadline.
pub const TIMEOUT: i32 = 5;

/// Error carrying a specific exit code. Returned through `anyhow` and
/// unpacked in `main`.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct Exit {
    pub code: i32,
    pub message: String,
}

impl Exit {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
