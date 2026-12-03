//! Connection history: tunnel state changes recorded by `watch`, and
//! actions taken by mullvadctl (connect, rotate, profile, session).

use crate::mullvad::state::TunnelStatus;
use crate::util::output::OutputOpts;
use crate::util::store::{self, HistoryEntry, Retention};
use crate::util::xdg::XdgPaths;
use anyhow::Result;
use std::path::PathBuf;

pub fn path(paths: &XdgPaths) -> PathBuf {
    paths.state_dir.join("history.json")
}

pub fn record(
    paths: &XdgPaths,
    kind: &str,
    state: &str,
    st: Option<&TunnelStatus>,
    detail: Option<String>,
) {
    let e = HistoryEntry {
        time: chrono::Utc::now().to_rfc3339(),
        kind: kind.into(),
        state: state.into(),
        relay: st.and_then(|s| s.hostname.clone()),
        city: st.and_then(|s| s.city.clone()),
        country: st.and_then(|s| s.country.clone()),
        detail,
    };
    // History is best effort: a failure to record must never break the action.
    if let Err(err) = store::append_history(&path(paths), e, &Retention::default()) {
        tracing::warn!("could not record history: {err:#}");
    }
}

pub fn run(out: &OutputOpts, paths: &XdgPaths, limit: usize) -> Result<()> {
    let mut h = store::load_history(&path(paths))?;
    let skip = h.entries.len().saturating_sub(limit);
    h.entries.drain(..skip);
    h.entries.reverse(); // newest first
    out.emit_or_human(&h, || {
        if h.entries.is_empty() {
            return "No history yet. `mullvadctl watch` records tunnel state changes.".into();
        }
        h.entries
            .iter()
            .map(|e| {
                format!(
                    "{}  {:<6} {:<13} {}{}",
                    &e.time[..19.min(e.time.len())],
                    e.kind,
                    e.state,
                    e.relay.as_deref().unwrap_or(""),
                    e.detail
                        .as_deref()
                        .map(|d| format!("  ({d})"))
                        .unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    })
}
