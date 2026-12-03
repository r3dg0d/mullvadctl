//! Durable privacy-session recovery record.
//!
//! The record is written (atomically, mode 0600) *before* mullvadctl changes
//! any VPN or interface state, and is only removed once the restored state has
//! been read back from the daemon and matches what was saved.

pub mod machine;

use crate::mullvad::state::{RelayConstraints, TunnelState};
use crate::util::xdg::XdgPaths;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Prior state captured and persisted; nothing changed yet.
    Saved,
    /// About to (or currently trying to) change state.
    Connecting,
    /// Tunnel verified connected; waiting for the user to end the session.
    Active,
    /// Restoration in progress.
    Restoring,
    /// A restore attempt ran but the resulting state could not be verified.
    RestoreFailed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriorState {
    pub tunnel_state: TunnelState,
    /// `None` for records migrated from 0.1.x, which never captured it.
    pub relay: Option<RelayConstraints>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub schema_version: u32,
    pub session_id: String,
    pub started_at: String,
    pub updated_at: String,
    pub owner_pid: u32,
    pub phase: Phase,
    pub prior: PriorState,
    pub macrandom_invoked: bool,
    /// Human-readable reasons for the last failed restore, if any.
    #[serde(default)]
    pub restore_errors: Vec<String>,
}

/// Shape written by mullvadctl 0.1.x.
#[derive(Debug, Deserialize)]
struct LegacySession {
    started_at: String,
    previous_connected: bool,
    #[serde(default)]
    macrandom_invoked: bool,
}

#[derive(Debug)]
pub enum Loaded {
    Current(Box<SessionRecord>),
    /// A 0.1.x record: only the previous connection state is known.
    Legacy {
        started_at: String,
        previous_connected: bool,
        macrandom_invoked: bool,
    },
}

impl Loaded {
    /// Normalise into a current record so restore logic has one input shape.
    pub fn into_record(self) -> SessionRecord {
        match self {
            Loaded::Current(r) => *r,
            Loaded::Legacy {
                started_at,
                previous_connected,
                macrandom_invoked,
            } => SessionRecord {
                schema_version: SCHEMA_VERSION,
                session_id: format!("legacy-{started_at}"),
                updated_at: started_at.clone(),
                started_at,
                owner_pid: 0,
                phase: Phase::Active,
                prior: PriorState {
                    tunnel_state: if previous_connected {
                        TunnelState::Connected
                    } else {
                        TunnelState::Disconnected
                    },
                    relay: None,
                },
                macrandom_invoked,
                restore_errors: vec![],
            },
        }
    }
}

pub struct SessionStore {
    dir: PathBuf,
}

/// Holds the exclusive session lock for as long as it is alive. The lock is
/// released automatically by the kernel if the process dies, which is how a
/// crashed session is told apart from a live one.
#[derive(Debug)]
pub struct SessionLock {
    _file: File,
}

impl SessionStore {
    pub fn new(paths: &XdgPaths) -> Self {
        Self::at(paths.state_dir.clone())
    }

    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn record_path(&self) -> PathBuf {
        self.dir.join("privacy-session.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.dir.join("privacy-session.lock")
    }

    fn ensure_dir(&self) -> Result<()> {
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("create state dir {}", self.dir.display()))?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 700 {}", self.dir.display()))?;
        Ok(())
    }

    /// Take the exclusive session lock without blocking.
    /// Returns `Ok(None)` if another live mullvadctl process holds it.
    pub fn try_lock(&self) -> Result<Option<SessionLock>> {
        self.ensure_dir()?;
        let path = self.lock_path();
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc_o_nofollow())
            .open(&path)
            .with_context(|| format!("open lock {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(SessionLock { _file: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("lock {}", path.display()))
            }
        }
    }

    /// Atomically replace the record: write a private temp file, fsync, rename,
    /// fsync the directory.
    pub fn save(&self, _lock: &SessionLock, record: &SessionRecord) -> Result<()> {
        self.ensure_dir()?;
        let path = self.record_path();
        let tmp = self
            .dir
            .join(format!(".privacy-session.{}.tmp", std::process::id()));
        let data = serde_json::to_vec_pretty(record)?;
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc_o_nofollow())
                .open(&tmp)
                .with_context(|| format!("create {}", tmp.display()))?;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("rename into {}", path.display()));
        }
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("fsync {}", self.dir.display()))?;
        Ok(())
    }

    pub fn load(&self) -> Result<Option<Loaded>> {
        let path = self.record_path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
        };
        if !meta.file_type().is_file() {
            bail!(
                "{} is not a regular file; refusing to read it",
                path.display()
            );
        }
        let data = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        parse_record(&data)
            .map(Some)
            .with_context(|| format!("parse {}", path.display()))
    }

    pub fn clear(&self, _lock: &SessionLock) -> Result<()> {
        let path = self.record_path();
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
        }
    }
}

pub fn parse_record(data: &str) -> Result<Loaded> {
    let v: serde_json::Value = serde_json::from_str(data).context("invalid JSON")?;
    match v.get("schema_version").and_then(|x| x.as_u64()) {
        Some(n) if n == u64::from(SCHEMA_VERSION) => Ok(Loaded::Current(Box::new(serde_json::from_value(v)?))),
        Some(n) => bail!(
            "session record schema {n} is not supported by this mullvadctl (expects {SCHEMA_VERSION}); \
             inspect it manually"
        ),
        None => {
            let l: LegacySession = serde_json::from_value(v).context("unrecognised session record")?;
            Ok(Loaded::Legacy {
                started_at: l.started_at,
                previous_connected: l.previous_connected,
                macrandom_invoked: l.macrandom_invoked,
            })
        }
    }
}

const fn libc_o_nofollow() -> i32 {
    // O_NOFOLLOW on Linux (all architectures Rust supports here use 0o400000).
    0o400000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mullvad::state::LocationConstraint;

    pub(crate) fn sample(phase: Phase) -> SessionRecord {
        SessionRecord {
            schema_version: SCHEMA_VERSION,
            session_id: "t".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            owner_pid: 1,
            phase,
            prior: PriorState {
                tunnel_state: TunnelState::Disconnected,
                relay: Some(RelayConstraints {
                    location: LocationConstraint::Country {
                        country: "se".into(),
                    },
                    multihop: None,
                }),
            },
            macrandom_invoked: false,
            restore_errors: vec![],
        }
    }

    #[test]
    fn save_load_roundtrip_private_and_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::at(dir.path().join("state"));
        let lock = store.try_lock().unwrap().unwrap();
        let rec = sample(Phase::Active);
        store.save(&lock, &rec).unwrap();
        let mode = fs::metadata(store.record_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        match store.load().unwrap().unwrap() {
            Loaded::Current(r) => assert_eq!(*r, rec),
            other => panic!("unexpected {other:?}"),
        }
        // No temp files left behind.
        let names: Vec<_> = fs::read_dir(dir.path().join("state"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
        store.clear(&lock).unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn second_lock_is_refused_while_first_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let a = SessionStore::at(dir.path().to_path_buf());
        let b = SessionStore::at(dir.path().to_path_buf());
        let held = a.try_lock().unwrap();
        assert!(held.is_some());
        assert!(b.try_lock().unwrap().is_none());
        drop(held);
        assert!(b.try_lock().unwrap().is_some());
    }

    #[test]
    fn legacy_and_unknown_records() {
        let legacy = r#"{"started_at":"x","previous_relay":null,"previous_connected":false,
            "previous_public_ip":null,"macrandom_invoked":true,"notes":[]}"#;
        match parse_record(legacy).unwrap() {
            Loaded::Legacy {
                previous_connected,
                macrandom_invoked,
                ..
            } => {
                assert!(!previous_connected);
                assert!(macrandom_invoked);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(parse_record(r#"{"schema_version":99}"#).is_err());
        assert!(parse_record("not json").is_err());
    }

    #[test]
    fn refuses_symlinked_record() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::at(dir.path().to_path_buf());
        let target = dir.path().join("elsewhere.json");
        fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, store.record_path()).unwrap();
        assert!(store.load().is_err());
    }
}
