use crate::mullvad::backend::CliMullvad;
use crate::session::machine::{self, RestoreReport, WaitPolicy};
use crate::session::{Loaded, SessionStore};
use crate::util::config::AppConfig;
use crate::util::exit::{self, Exit};
use crate::util::output::OutputOpts;
use crate::util::xdg::XdgPaths;
use anyhow::Result;
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize)]
struct Nothing {
    verified: bool,
    record: Option<()>,
    message: &'static str,
}

#[derive(Serialize)]
struct Plan<'a> {
    dry_run: bool,
    record: &'a crate::session::SessionRecord,
    steps: Vec<String>,
}

pub fn render(r: &RestoreReport) -> String {
    let mut s = String::from("restore:\n");
    for a in &r.actions {
        s.push_str(&format!("- {a}\n"));
    }
    for e in &r.errors {
        s.push_str(&format!("- ERROR: {e}\n"));
    }
    if r.verified {
        s.push_str("- verified: tunnel state and relay constraints match the saved session; record removed\n");
    } else {
        s.push_str("- NOT verified: recovery record kept for another attempt\n");
    }
    s
}

pub fn run(out: &OutputOpts, cfg: &AppConfig, paths: &XdgPaths, dry_run: bool) -> Result<()> {
    let store = SessionStore::new(paths);
    let Some(lock) = store.try_lock()? else {
        return Err(Exit::new(
            exit::SESSION_CONFLICT,
            "a privacy-session is still running in another process; end it with Ctrl+C there (it restores on exit)",
        )
        .into());
    };
    let Some(loaded) = store.load()? else {
        // Never "restore" blindly: without a record we don't know the prior state.
        let n = Nothing {
            verified: true,
            record: None,
            message:
                "no privacy-session record found; nothing to restore (VPN state left unchanged)",
        };
        return out.emit_or_human(&n, || n.message.to_string());
    };
    let legacy = matches!(loaded, Loaded::Legacy { .. });
    let rec = loaded.into_record();

    if dry_run {
        let mut steps = Vec::new();
        if let Some(r) = &rec.prior.relay {
            steps.push(format!("ensure relay location is {:?}", r.location));
        }
        steps.push(format!(
            "ensure tunnel is {}",
            rec.prior.tunnel_state.label()
        ));
        steps.push("read back state; remove the record only if it matches".into());
        if legacy {
            steps.push(
                "record is from mullvadctl 0.1.x: relay constraints were never captured".into(),
            );
        }
        let p = Plan {
            dry_run: true,
            record: &rec,
            steps,
        };
        return out.emit_or_human(&p, || {
            let mut s = format!(
                "restore (dry-run) for session {} [{:?}]:\n",
                rec.session_id, rec.phase
            );
            for st in &p.steps {
                s.push_str(&format!("- would {st}\n"));
            }
            s
        });
    }

    let policy = WaitPolicy {
        timeout: Duration::from_secs(cfg.connect_timeout_secs()),
        ..WaitPolicy::default()
    };
    let report = machine::restore(&CliMullvad, &store, &lock, rec, policy)?;
    out.emit_or_human(&report, || render(&report))?;
    if !report.verified {
        return Err(Exit::new(
            exit::RESTORE_UNVERIFIED,
            format!(
                "restore not verified; record kept at {}",
                store.record_path().display()
            ),
        )
        .into());
    }
    Ok(())
}
