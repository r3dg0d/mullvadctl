//! `watch`: event-driven tunnel state monitoring.
//!
//! Runs `mullvad status listen` (which prints when the daemon's state
//! changes) and, for every printed line, re-reads the authoritative state
//! with `mullvad status --json`. Each actual change is printed (one JSON
//! object per line with --json), recorded in history and optionally sent as
//! a desktop notification. No polling: if `listen` is unavailable the
//! command fails instead of falling back to a timer.

use super::history;
use crate::mullvad::backend::{CliMullvad, Mullvad};
use crate::mullvad::client;
use crate::mullvad::state::TunnelStatus;
use crate::util::output::OutputOpts;
use crate::util::xdg::XdgPaths;
use anyhow::{Context, Result};
use serde::Serialize;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

#[derive(Serialize)]
pub struct Event<'a> {
    pub schema: &'static str,
    pub time: String,
    pub previous: Option<&'a str>,
    pub status: &'a TunnelStatus,
}

fn notify(st: &TunnelStatus) {
    let Some(bin) = client::which("notify-send") else {
        return;
    };
    let body = match (&st.hostname, &st.city) {
        (Some(h), Some(c)) => format!("{h} · {c}"),
        _ => String::new(),
    };
    let title = format!("Mullvad {}", st.state.label());
    let _ = client::run_bounded(
        &bin,
        &["--app-name=mullvadctl", "--icon=network-vpn", &title, &body],
        Duration::from_secs(5),
    );
}

pub fn run(
    out: &OutputOpts,
    paths: &XdgPaths,
    do_notify: bool,
    max_events: Option<usize>,
) -> Result<()> {
    let bin = client::find_mullvad()?;
    let m = CliMullvad;
    let stop = Arc::new(AtomicBool::new(false));
    {
        let s = stop.clone();
        let _ = ctrlc::set_handler(move || s.store(true, Ordering::SeqCst));
    }
    let mut child = Command::new(&bin)
        .args(["status", "listen"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start `mullvad status listen`")?;
    let stdout = child.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel::<Option<String>>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line.ok()).is_err() {
                return;
            }
        }
        let _ = tx.send(None);
    });

    let mut last: Option<String> = None;
    let mut emitted = 0usize;
    let emit = |st: TunnelStatus, last: &mut Option<String>| -> Result<bool> {
        let label = st.state.label().to_string();
        if last.as_deref() == Some(label.as_str()) {
            return Ok(false);
        }
        let ev = Event {
            schema: "mullvadctl.event/v1",
            time: chrono::Utc::now().to_rfc3339(),
            previous: last.as_deref(),
            status: &st,
        };
        if out.json {
            println!("{}", serde_json::to_string(&ev)?);
        } else if !out.quiet {
            println!(
                "{}  {}  {}",
                &ev.time[..19],
                label,
                st.hostname.as_deref().unwrap_or("")
            );
        }
        if last.is_some() {
            history::record(paths, "state", &label, Some(&st), None);
            if do_notify {
                notify(&st);
            }
        }
        *last = Some(label);
        Ok(true)
    };
    // Initial state.
    if let Ok(st) = m.status() {
        emit(st, &mut last)?;
    }
    let result = loop {
        if stop.load(Ordering::SeqCst) {
            break Ok(());
        }
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(_line)) => {
                if let Ok(st) = m.status() {
                    if emit(st, &mut last)? {
                        emitted += 1;
                        if max_events.is_some_and(|n| emitted >= n) {
                            break Ok(());
                        }
                    }
                }
            }
            Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err(anyhow::anyhow!(
                    "`mullvad status listen` exited; is the Mullvad daemon running?"
                ))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    result
}
