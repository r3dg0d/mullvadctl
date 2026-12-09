//! Small atomic JSON storage helpers (XDG config/state files).
//! Files are written as 0600 through a temp file + rename; directories are
//! created 0700; symlinked targets are refused.

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

// O_NOFOLLOW from libc: its value is architecture-specific (0o400000 on
// x86-64, 0o100000 on aarch64), so it must not be hard-coded.
const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod 700 {}", dir.display()))
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let dir = path.parent().context("path has no parent")?;
    ensure_private_dir(dir)?;
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "{} is a symlink; refusing to write through it",
            path.display()
        );
    }
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("data"),
        std::process::id()
    ));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(&serde_json::to_vec_pretty(value)?)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename into {}", path.display()));
    }
    let _ = File::open(dir).and_then(|d| d.sync_all());
    Ok(())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    };
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&data)
        .map(Some)
        .with_context(|| format!("parse {}", path.display()))
}

/// One entry in the connection history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub time: String,
    /// "state" (observed tunnel state change) or "action" (something mullvadctl did).
    pub kind: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct History {
    pub schema_version: u32,
    pub entries: Vec<HistoryEntry>,
}

pub const HISTORY_SCHEMA: u32 = 1;

pub struct Retention {
    pub max_entries: usize,
    pub max_age_days: i64,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_entries: 1000,
            max_age_days: 90,
        }
    }
}

pub fn load_history(path: &Path) -> Result<History> {
    match read_json::<History>(path)? {
        None => Ok(History {
            schema_version: HISTORY_SCHEMA,
            entries: vec![],
        }),
        Some(h) if h.schema_version == HISTORY_SCHEMA => Ok(h),
        Some(h) => bail!(
            "history schema {} is not supported (expected {HISTORY_SCHEMA})",
            h.schema_version
        ),
    }
}

/// Append one entry, apply retention, write atomically.
pub fn append_history(path: &Path, entry: HistoryEntry, keep: &Retention) -> Result<()> {
    let mut h = load_history(path)?;
    h.entries.push(entry);
    let cutoff = chrono::Utc::now() - chrono::Duration::days(keep.max_age_days);
    h.entries
        .retain(|e| chrono::DateTime::parse_from_rfc3339(&e.time).map_or(true, |t| t >= cutoff));
    if h.entries.len() > keep.max_entries {
        let drop = h.entries.len() - keep.max_entries;
        h.entries.drain(..drop);
    }
    write_json(path, &h)
}

#[cfg(test)]
mod tests {
    #[test]
    fn o_nofollow_refuses_a_symlink_on_this_architecture() {
        use std::os::unix::fs::OpenOptionsExt;
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&link)
            .expect_err("O_NOFOLLOW must refuse to open through a symlink");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    }

    use super::*;

    fn entry(time: &str, state: &str) -> HistoryEntry {
        HistoryEntry {
            time: time.into(),
            kind: "state".into(),
            state: state.into(),
            relay: None,
            city: None,
            country: None,
            detail: None,
        }
    }

    #[test]
    fn json_roundtrip_private_and_refuses_symlink() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub/fav.json");
        write_json(&p, &vec!["se-got-wg-001"]).unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(p.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let v: Vec<String> = read_json(&p).unwrap().unwrap();
        assert_eq!(v, vec!["se-got-wg-001"]);
        let link = d.path().join("sub/link.json");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(write_json(&link, &1).is_err());
        assert!(read_json::<i32>(&link).is_err());
    }

    #[test]
    fn history_retention_by_count_and_age() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("history.json");
        let keep = Retention {
            max_entries: 3,
            max_age_days: 30,
        };
        append_history(&p, entry("2000-01-01T00:00:00Z", "old"), &keep).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        for s in ["a", "b", "c", "d"] {
            append_history(&p, entry(&now, s), &keep).unwrap();
        }
        let h = load_history(&p).unwrap();
        let states: Vec<_> = h.entries.iter().map(|e| e.state.as_str()).collect();
        assert_eq!(states, vec!["b", "c", "d"]);
    }

    #[test]
    fn unknown_history_schema_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("history.json");
        fs::write(&p, r#"{"schema_version":9,"entries":[]}"#).unwrap();
        assert!(load_history(&p).is_err());
    }
}
