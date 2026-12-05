//! privacy-session state machine.
//!
//! ```text
//!   (none) ──capture──▶ Saved ──▶ Connecting ──verified──▶ Active
//!                         │            │ timeout/cancel       │ Ctrl+C / SIGTERM
//!                         ▼            ▼                      ▼
//!                      Restoring ◀─────┴──────────────────────┘
//!                         │ verified            │ not verified
//!                         ▼                     ▼
//!                   record removed        RestoreFailed (record kept)
//! ```
//!
//! Every phase change is persisted before the action it describes.

use super::{Phase, PriorState, SessionLock, SessionRecord, SessionStore, SCHEMA_VERSION};
use crate::mullvad::backend::Mullvad;
use crate::mullvad::state::{RelayConstraints, TunnelState, TunnelStatus};
use anyhow::{bail, Result};
use chrono::Utc;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct WaitPolicy {
    pub timeout: Duration,
    pub interval: Duration,
}

impl Default for WaitPolicy {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            interval: Duration::from_millis(250),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum WaitOutcome {
    Reached {
        status: TunnelStatus,
    },
    TimedOut {
        last: Option<TunnelStatus>,
        last_error: Option<String>,
    },
    Cancelled {
        last: Option<TunnelStatus>,
    },
}

/// Poll the daemon until `want` holds, the deadline passes, or `cancel` is set.
/// Transitional and error states are observed, not treated as final: the
/// daemon may still be retrying.
pub fn wait_for(
    m: &dyn Mullvad,
    want: &TunnelState,
    policy: WaitPolicy,
    cancel: Option<&AtomicBool>,
) -> WaitOutcome {
    let deadline = Instant::now() + policy.timeout;
    let mut last = None;
    let mut last_error = None;
    loop {
        match m.status() {
            Ok(st) if &st.state == want => return WaitOutcome::Reached { status: st },
            Ok(st) => last = Some(st),
            Err(e) => last_error = Some(format!("{e:#}")),
        }
        if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            return WaitOutcome::Cancelled { last };
        }
        if Instant::now() >= deadline {
            return WaitOutcome::TimedOut { last, last_error };
        }
        thread::sleep(policy.interval);
    }
}

fn now() -> String {
    Utc::now().to_rfc3339()
}

fn persist(
    store: &SessionStore,
    lock: &SessionLock,
    rec: &mut SessionRecord,
    phase: Phase,
) -> Result<()> {
    rec.phase = phase;
    rec.updated_at = now();
    store.save(lock, rec)
}

#[derive(Debug, Serialize)]
pub struct StartReport {
    pub record: SessionRecord,
    pub connect: WaitOutcome,
    pub notes: Vec<String>,
}

pub struct StartOptions<'a> {
    pub policy: WaitPolicy,
    pub cancel: &'a AtomicBool,
    /// Called after the record (with `macrandom_invoked = true`) is on disk.
    pub macrandom: Option<&'a dyn Fn() -> Result<String>>,
}

/// Capture prior state, persist it, then connect and verify.
///
/// On return the record is on disk in phase `Active` (if the tunnel verified
/// connected) or `Connecting` (if it did not — the caller must restore).
pub fn start(
    m: &dyn Mullvad,
    store: &SessionStore,
    lock: &SessionLock,
    opts: StartOptions<'_>,
) -> Result<StartReport> {
    if store.load()?.is_some() {
        bail!(
            "a previous privacy-session was not restored ({}). Run `mullvadctl restore` first.",
            store.record_path().display()
        );
    }
    let before = m.status()?;
    if !matches!(
        before.state,
        TunnelState::Connected | TunnelState::Disconnected
    ) {
        bail!(
            "tunnel is currently '{}'; wait for it to settle before starting a session",
            before.state.label()
        );
    }
    let relay = m.relay_constraints()?;
    let mut rec = SessionRecord {
        schema_version: SCHEMA_VERSION,
        session_id: format!(
            "{}-{}",
            Utc::now().format("%Y%m%dT%H%M%S"),
            std::process::id()
        ),
        started_at: now(),
        updated_at: now(),
        owner_pid: std::process::id(),
        phase: Phase::Saved,
        prior: PriorState {
            tunnel_state: before.state.clone(),
            relay: Some(relay),
        },
        macrandom_invoked: false,
        restore_errors: vec![],
    };
    store.save(lock, &rec)?;

    let mut notes = Vec::new();
    if let Some(run) = opts.macrandom {
        rec.macrandom_invoked = true;
        store.save(lock, &rec)?;
        match run() {
            Ok(msg) => notes.push(format!("macrandom: {}", msg.trim())),
            Err(e) => notes.push(format!("macrandom failed (continuing): {e:#}")),
        }
    }

    persist(store, lock, &mut rec, Phase::Connecting)?;
    let connect = if before.is_connected() {
        notes.push("tunnel was already connected; leaving it connected".into());
        WaitOutcome::Reached { status: before }
    } else {
        match m.connect() {
            Ok(()) => wait_for(m, &TunnelState::Connected, opts.policy, Some(opts.cancel)),
            Err(e) => WaitOutcome::TimedOut {
                last: None,
                last_error: Some(format!("{e:#}")),
            },
        }
    };
    if matches!(connect, WaitOutcome::Reached { .. }) {
        persist(store, lock, &mut rec, Phase::Active)?;
    }
    Ok(StartReport {
        record: rec,
        connect,
        notes,
    })
}

#[derive(Debug, Serialize)]
pub struct RestoreReport {
    /// True only when the final state was read back and matches the record.
    pub verified: bool,
    pub actions: Vec<String>,
    pub errors: Vec<String>,
    pub final_status: Option<TunnelStatus>,
    pub final_relay: Option<RelayConstraints>,
    pub record_cleared: bool,
}

/// Restore the state captured in `rec` and verify it. The record is removed
/// only on verified success; otherwise it is kept in phase `RestoreFailed`.
pub fn restore(
    m: &dyn Mullvad,
    store: &SessionStore,
    lock: &SessionLock,
    mut rec: SessionRecord,
    policy: WaitPolicy,
) -> Result<RestoreReport> {
    persist(store, lock, &mut rec, Phase::Restoring)?;
    let mut actions = Vec::new();
    let mut errors = Vec::new();

    // 1. Relay constraints (only if captured and actually changed).
    if let Some(want) = &rec.prior.relay {
        match m.relay_constraints() {
            Ok(cur) if cur.location == want.location => {}
            Ok(_) => match want.location.restore_args() {
                Some(args) => match m.set_relay(&args) {
                    Ok(()) => actions.push(format!("ran: mullvad {}", args.join(" "))),
                    Err(e) => errors.push(format!("restoring relay location failed: {e:#}")),
                },
                None => errors.push(format!(
                    "relay location changed but the saved constraint {:?} cannot be restored automatically; \
                     set it with `mullvad relay set location`",
                    want.location
                )),
            },
            Err(e) => errors.push(format!("reading relay constraints failed: {e:#}")),
        }
    } else {
        actions.push(
            "relay constraints were not captured by this record (legacy); left unchanged".into(),
        );
    }

    // 2. Tunnel state.
    let target = rec.prior.tunnel_state.clone();
    let current = m.status();
    match (&target, &current) {
        (_, Err(e)) => errors.push(format!("reading tunnel state failed: {e:#}")),
        (t, Ok(st)) if &st.state == t => actions.push(format!("tunnel already {}", t.label())),
        (TunnelState::Disconnected, Ok(_)) => match m.disconnect() {
            Ok(()) => actions.push("ran: mullvad disconnect".into()),
            Err(e) => errors.push(format!("mullvad disconnect failed: {e:#}")),
        },
        (TunnelState::Connected, Ok(_)) => match m.connect() {
            Ok(()) => actions.push("ran: mullvad connect".into()),
            Err(e) => errors.push(format!("mullvad connect failed: {e:#}")),
        },
        (other, Ok(_)) => errors.push(format!(
            "saved tunnel state '{}' is not a state mullvadctl can reproduce",
            other.label()
        )),
    }

    // 3. Verify by reading back.
    let mut final_status = None;
    if matches!(target, TunnelState::Connected | TunnelState::Disconnected) {
        match wait_for(m, &target, policy, None) {
            WaitOutcome::Reached { status } => final_status = Some(status),
            WaitOutcome::TimedOut { last, last_error } => {
                errors.push(format!(
                    "tunnel did not reach '{}' within {}s (last observed: {})",
                    target.label(),
                    policy.timeout.as_secs(),
                    last.as_ref()
                        .map(|s| s.state.label().to_string())
                        .or(last_error)
                        .unwrap_or_else(|| "nothing".into())
                ));
                final_status = last;
            }
            WaitOutcome::Cancelled { last } => final_status = last,
        }
    }
    let final_relay = match m.relay_constraints() {
        Ok(cur) => {
            if let Some(want) = &rec.prior.relay {
                if cur.location != want.location
                    && !errors.iter().any(|e| e.contains("relay location"))
                {
                    errors.push(format!(
                        "relay location after restore is {:?}, expected {:?}",
                        cur.location, want.location
                    ));
                }
            }
            Some(cur)
        }
        Err(e) => {
            errors.push(format!("verifying relay constraints failed: {e:#}"));
            None
        }
    };

    if rec.macrandom_invoked {
        actions.push(
            format!(
                "macrandom was invoked for this session; run `{}` to return interfaces to their original MAC addresses",
                crate::mullvad::client::MACRANDOM_RESTORE_HINT
            ),
        );
    }

    let verified = errors.is_empty();
    let record_cleared = if verified {
        store.clear(lock)?;
        true
    } else {
        rec.restore_errors = errors.clone();
        persist(store, lock, &mut rec, Phase::RestoreFailed)?;
        false
    };
    Ok(RestoreReport {
        verified,
        actions,
        errors,
        final_status,
        final_relay,
        record_cleared,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mullvad::state::LocationConstraint;
    use crate::session::Loaded;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    /// Simulated daemon. `connect`/`disconnect` move through a transitional
    /// state for `lag` polls before settling (or never, if `stuck`).
    struct Fake {
        state: RefCell<TunnelState>,
        pending: RefCell<VecDeque<TunnelState>>,
        location: RefCell<LocationConstraint>,
        lag: usize,
        stuck: bool,
        fail_disconnect: bool,
        fail_status: RefCell<usize>,
        calls: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(state: TunnelState) -> Self {
            Self {
                state: RefCell::new(state),
                pending: RefCell::new(VecDeque::new()),
                location: RefCell::new(LocationConstraint::City {
                    country: "us".into(),
                    city: "lax".into(),
                }),
                lag: 2,
                stuck: false,
                fail_disconnect: false,
                fail_status: RefCell::new(0),
                calls: RefCell::new(vec![]),
            }
        }
        fn transition(&self, via: TunnelState, to: TunnelState) {
            let mut p = self.pending.borrow_mut();
            p.clear();
            for _ in 0..self.lag {
                p.push_back(via.clone());
            }
            if !self.stuck {
                p.push_back(to);
            }
        }
    }

    impl Mullvad for Fake {
        fn status(&self) -> Result<TunnelStatus> {
            self.calls.borrow_mut().push("status".into());
            if *self.fail_status.borrow() > 0 {
                *self.fail_status.borrow_mut() -= 1;
                bail!("daemon unavailable");
            }
            if let Some(next) = self.pending.borrow_mut().pop_front() {
                *self.state.borrow_mut() = next;
            }
            Ok(TunnelStatus {
                state: self.state.borrow().clone(),
                hostname: None,
                city: None,
                country: None,
                ipv4: None,
                ipv6: None,
                mullvad_exit_ip: None,
                locked_down: None,
            })
        }
        fn relay_constraints(&self) -> Result<RelayConstraints> {
            Ok(RelayConstraints {
                location: self.location.borrow().clone(),
                multihop: Some("disabled".into()),
            })
        }
        fn connect(&self) -> Result<()> {
            self.calls.borrow_mut().push("connect".into());
            self.transition(TunnelState::Connecting, TunnelState::Connected);
            Ok(())
        }
        fn disconnect(&self) -> Result<()> {
            self.calls.borrow_mut().push("disconnect".into());
            if self.fail_disconnect {
                bail!("permission denied");
            }
            self.transition(TunnelState::Disconnecting, TunnelState::Disconnected);
            Ok(())
        }
        fn set_relay(&self, args: &[String]) -> Result<()> {
            self.calls.borrow_mut().push(args.join(" "));
            *self.location.borrow_mut() = match args.len() {
                4 => LocationConstraint::Country {
                    country: args[3].clone(),
                },
                5 => LocationConstraint::City {
                    country: args[3].clone(),
                    city: args[4].clone(),
                },
                _ => bail!("unexpected"),
            };
            Ok(())
        }
    }

    fn fast() -> WaitPolicy {
        WaitPolicy {
            timeout: Duration::from_millis(200),
            interval: Duration::from_millis(1),
        }
    }

    fn setup() -> (tempfile::TempDir, SessionStore, SessionLock) {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::at(dir.path().to_path_buf());
        let lock = store.try_lock().unwrap().unwrap();
        (dir, store, lock)
    }

    fn opts(cancel: &AtomicBool) -> StartOptions<'_> {
        StartOptions {
            policy: fast(),
            cancel,
            macrandom: None,
        }
    }

    fn load(store: &SessionStore) -> SessionRecord {
        match store.load().unwrap().unwrap() {
            Loaded::Current(r) => *r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn start_waits_through_connecting_then_restore_verifies_and_clears() {
        let (_d, store, lock) = setup();
        let m = Fake::new(TunnelState::Disconnected);
        let cancel = AtomicBool::new(false);
        let rep = start(&m, &store, &lock, opts(&cancel)).unwrap();
        assert!(matches!(rep.connect, WaitOutcome::Reached { .. }));
        assert_eq!(load(&store).phase, Phase::Active);

        // Something else changed the relay location during the session.
        *m.location.borrow_mut() = LocationConstraint::Country {
            country: "se".into(),
        };
        let r = restore(&m, &store, &lock, load(&store), fast()).unwrap();
        assert!(r.verified, "{:?}", r.errors);
        assert!(r.record_cleared);
        assert!(store.load().unwrap().is_none());
        assert_eq!(*m.state.borrow(), TunnelState::Disconnected);
        assert!(m
            .calls
            .borrow()
            .contains(&"relay set location us lax".to_string()));
    }

    #[test]
    fn record_is_persisted_before_any_mutation() {
        let (_d, store, lock) = setup();
        let m = Fake::new(TunnelState::Disconnected);
        let cancel = AtomicBool::new(false);
        let seen = RefCell::new(None);
        let mac = || {
            *seen.borrow_mut() = Some(load(&store));
            Ok("ok".to_string())
        };
        start(
            &m,
            &store,
            &lock,
            StartOptions {
                policy: fast(),
                cancel: &cancel,
                macrandom: Some(&mac),
            },
        )
        .unwrap();
        let at_macrandom = seen.borrow().clone().expect("macrandom ran");
        assert!(at_macrandom.macrandom_invoked);
        assert_eq!(at_macrandom.prior.tunnel_state, TunnelState::Disconnected);
        // connect happened after macrandom
        assert!(!m.calls.borrow().is_empty());
    }

    #[test]
    fn failed_restore_keeps_record_and_is_not_reported_as_success() {
        let (_d, store, lock) = setup();
        let mut m = Fake::new(TunnelState::Disconnected);
        m.fail_disconnect = true;
        let cancel = AtomicBool::new(false);
        start(&m, &store, &lock, opts(&cancel)).unwrap();
        let r = restore(&m, &store, &lock, load(&store), fast()).unwrap();
        assert!(!r.verified);
        assert!(!r.record_cleared);
        let rec = load(&store);
        assert_eq!(rec.phase, Phase::RestoreFailed);
        assert!(!rec.restore_errors.is_empty());

        // A later retry that succeeds clears it.
        m.fail_disconnect = false;
        let r2 = restore(&m, &store, &lock, rec, fast()).unwrap();
        assert!(r2.verified, "{:?}", r2.errors);
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn connect_timeout_is_reported_and_leaves_connecting_record() {
        let (_d, store, lock) = setup();
        let mut m = Fake::new(TunnelState::Disconnected);
        m.stuck = true;
        let cancel = AtomicBool::new(false);
        let rep = start(&m, &store, &lock, opts(&cancel)).unwrap();
        assert!(matches!(rep.connect, WaitOutcome::TimedOut { .. }));
        assert_eq!(load(&store).phase, Phase::Connecting);
    }

    #[test]
    fn cancel_during_connect_stops_waiting() {
        let (_d, store, lock) = setup();
        let mut m = Fake::new(TunnelState::Disconnected);
        m.stuck = true;
        let cancel = AtomicBool::new(true);
        let rep = start(&m, &store, &lock, opts(&cancel)).unwrap();
        assert!(matches!(rep.connect, WaitOutcome::Cancelled { .. }));
    }

    #[test]
    fn refuses_to_start_over_unrestored_record_or_in_transition() {
        let (_d, store, lock) = setup();
        let m = Fake::new(TunnelState::Disconnected);
        let cancel = AtomicBool::new(false);
        start(&m, &store, &lock, opts(&cancel)).unwrap();
        assert!(start(&m, &store, &lock, opts(&cancel)).is_err());

        let (_d2, store2, lock2) = setup();
        let m2 = Fake::new(TunnelState::Connecting);
        let err = start(&m2, &store2, &lock2, opts(&cancel)).unwrap_err();
        assert!(format!("{err}").contains("settle"));
        assert!(store2.load().unwrap().is_none());
    }

    #[test]
    fn previously_connected_session_is_left_connected() {
        let (_d, store, lock) = setup();
        let m = Fake::new(TunnelState::Connected);
        let cancel = AtomicBool::new(false);
        start(&m, &store, &lock, opts(&cancel)).unwrap();
        let r = restore(&m, &store, &lock, load(&store), fast()).unwrap();
        assert!(r.verified);
        assert!(!m
            .calls
            .borrow()
            .iter()
            .any(|c| c == "disconnect" || c == "connect"));
    }

    #[test]
    fn transient_status_errors_are_tolerated_during_wait() {
        let m = Fake::new(TunnelState::Connected);
        *m.fail_status.borrow_mut() = 3;
        let out = wait_for(&m, &TunnelState::Connected, fast(), None);
        assert!(matches!(out, WaitOutcome::Reached { .. }));
    }

    #[test]
    fn unrestorable_relay_constraint_fails_honestly() {
        let (_d, store, lock) = setup();
        let m = Fake::new(TunnelState::Disconnected);
        *m.location.borrow_mut() = LocationConstraint::Other {
            raw: "custom list X".into(),
        };
        let cancel = AtomicBool::new(false);
        start(&m, &store, &lock, opts(&cancel)).unwrap();
        *m.location.borrow_mut() = LocationConstraint::Country {
            country: "de".into(),
        };
        let r = restore(&m, &store, &lock, load(&store), fast()).unwrap();
        assert!(!r.verified);
        assert!(r
            .errors
            .iter()
            .any(|e| e.contains("cannot be restored automatically")));
        assert_eq!(load(&store).phase, Phase::RestoreFailed);
    }
}
