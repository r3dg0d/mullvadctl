use crate::mullvad::backend::CliMullvad;
use crate::mullvad::client;
use crate::session::machine::{self, StartOptions, WaitOutcome, WaitPolicy};
use crate::session::SessionStore;
use crate::util::config::AppConfig;
use crate::util::exit::{self, Exit};
use crate::util::output::OutputOpts;
use crate::util::xdg::XdgPaths;
use anyhow::Result;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Serialize)]
struct SessionPlan {
    status: &'static str,
    steps: Vec<String>,
}

pub fn run(out: &OutputOpts, cfg: &AppConfig, paths: &XdgPaths, dry_run: bool) -> Result<()> {
    let store = SessionStore::new(paths);
    let m = CliMullvad;

    if dry_run {
        let mut steps = vec![
            "read tunnel state (mullvad status --json) and relay constraints (mullvad relay get)"
                .into(),
            format!(
                "write recovery record to {} (mode 0600)",
                store.record_path().display()
            ),
        ];
        if cfg.use_macrandom {
            steps.push(
                client::run_macrandom_if_present(true)?
                    .unwrap_or_else(|| "macrandom not installed — would skip".into()),
            );
        }
        steps.push(format!(
            "mullvad connect, then wait up to {}s for a verified 'connected' state",
            cfg.connect_timeout_secs()
        ));
        steps.push("on Ctrl+C / SIGTERM: restore relay constraints and tunnel state, verify, then remove the record".into());
        let plan = SessionPlan {
            status: "dry-run",
            steps,
        };
        return out.emit_or_human(&plan, || {
            let mut s = String::from("privacy-session (dry-run) would:\n");
            for st in &plan.steps {
                s.push_str(&format!("- {st}\n"));
            }
            s
        });
    }

    let Some(lock) = store.try_lock()? else {
        return Err(Exit::new(
            exit::SESSION_CONFLICT,
            "another mullvadctl privacy-session is running; end it with Ctrl+C in that terminal",
        )
        .into());
    };

    // Register before changing anything so an interrupt during connect still
    // leads to a restore.
    let stop = Arc::new(AtomicBool::new(false));
    {
        let s = stop.clone();
        ctrlc::set_handler(move || s.store(true, Ordering::SeqCst))?;
    }

    let policy = WaitPolicy {
        timeout: Duration::from_secs(cfg.connect_timeout_secs()),
        ..WaitPolicy::default()
    };
    let mac = || -> Result<String> {
        Ok(client::run_macrandom_if_present(false)?
            .unwrap_or_else(|| "not installed — skipped".into()))
    };
    let report = machine::start(
        &m,
        &store,
        &lock,
        StartOptions {
            policy,
            cancel: &stop,
            macrandom: if cfg.use_macrandom { Some(&mac) } else { None },
        },
    )?;

    let connected = matches!(report.connect, WaitOutcome::Reached { .. });
    out.emit_or_human(&report, || {
        let mut s = String::new();
        for n in &report.notes {
            s.push_str(&format!("- {n}\n"));
        }
        match &report.connect {
            WaitOutcome::Reached { status } => {
                s.push_str(&format!(
                    "privacy-session active: connected to {} ({}, {})\n",
                    status.hostname.as_deref().unwrap_or("unknown relay"),
                    status.city.as_deref().unwrap_or("?"),
                    status.country.as_deref().unwrap_or("?"),
                ));
                s.push_str(match status.mullvad_exit_ip {
                    Some(true) => "- Mullvad daemon reports a Mullvad exit IP\n",
                    Some(false) => {
                        "- WARNING: Mullvad daemon reports this is NOT a Mullvad exit IP\n"
                    }
                    None => "- exit IP not yet verified by the Mullvad daemon\n",
                });
                s.push_str("Press Ctrl+C to end the session and restore…");
            }
            WaitOutcome::TimedOut { .. } => {
                s.push_str("tunnel did not connect in time — restoring prior state…")
            }
            WaitOutcome::Cancelled { .. } => s.push_str("cancelled — restoring prior state…"),
        }
        s
    })?;

    if connected {
        while !stop.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(200));
        }
        out.print_human("Ending privacy-session — restoring…");
    }

    let rec = match store.load()? {
        Some(l) => l.into_record(),
        None => anyhow::bail!("recovery record disappeared during the session"),
    };
    let restored = machine::restore(&m, &store, &lock, rec, policy)?;
    out.emit_or_human(&restored, || super::restore::render(&restored))?;
    if !restored.verified {
        return Err(Exit::new(
            exit::RESTORE_UNVERIFIED,
            format!(
                "restore could not be verified; recovery record kept at {}. Fix the issues above and run `mullvadctl restore`.",
                store.record_path().display()
            ),
        )
        .into());
    }
    if !connected {
        return Err(Exit::new(
            exit::TIMEOUT,
            "privacy-session did not start: tunnel never verified connected",
        )
        .into());
    }
    Ok(())
}
