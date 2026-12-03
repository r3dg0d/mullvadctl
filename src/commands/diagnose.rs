//! `diagnose`: read-only reconnection and configuration diagnostics.
//! Builds on `status` and adds relay-constraint sanity, recent connection
//! flapping from history, and relay-list format checks.

use super::status::{self, ExitCheck};
use crate::mullvad::backend::CliMullvad;
use crate::mullvad::features;
use crate::mullvad::relays::RelayList;
use crate::mullvad::state::LocationConstraint;
use crate::net::check::{read_dns_resolvers, PublicIpInfo};
use crate::report::{Confidence, Finding, Severity, Status};
use crate::session::SessionStore;
use crate::util::output::OutputOpts;
use crate::util::store::{self, HistoryEntry};
use crate::util::xdg::XdgPaths;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};

/// Relays matching the current location constraint (None = cannot tell).
pub fn constraint_matches(loc: &LocationConstraint, list: &RelayList) -> Option<usize> {
    let n = |f: &dyn Fn(&crate::mullvad::relays::Relay) -> bool| {
        list.relays.iter().filter(|r| r.active && f(r)).count()
    };
    Some(match loc {
        LocationConstraint::Any => n(&|_| true),
        LocationConstraint::Country { country } => n(&|r| r.country_code == *country),
        LocationConstraint::City { country, city } => {
            n(&|r| r.country_code == *country && r.city_code == *city)
        }
        LocationConstraint::Hostname { hostname, .. } => n(&|r| r.hostname == *hostname),
        LocationConstraint::Other { .. } => return None,
    })
}

/// State changes in the window; frequent changes suggest reconnect loops.
pub fn flaps(entries: &[HistoryEntry], since: DateTime<Utc>) -> (usize, usize) {
    let recent: Vec<_> = entries
        .iter()
        .filter(|e| {
            e.kind == "state" && DateTime::parse_from_rfc3339(&e.time).is_ok_and(|t| t >= since)
        })
        .collect();
    (
        recent.len(),
        recent.iter().filter(|e| e.state == "error").count(),
    )
}

pub fn extra_findings(
    loc: Option<&LocationConstraint>,
    list: Option<&RelayList>,
    hist: &[HistoryEntry],
    now: DateTime<Utc>,
) -> Vec<Finding> {
    let mut f = Vec::new();
    match (loc, list) {
        (Some(loc), Some(list)) => {
            if list.unparsed > 0 {
                f.push(
                    Finding::new(
                        "relays.format",
                        "relays",
                        Severity::AttentionRecommended,
                        format!(
                            "{} line(s) of `mullvad relay list` were not understood",
                            list.unparsed
                        ),
                    )
                    .status(Status::Unverified)
                    .hint("The Mullvad CLI output format may have changed; update mullvadctl."),
                );
            }
            match constraint_matches(loc, list) {
                Some(0) => f.push(Finding::new("relays.no_match", "relays", Severity::ConfigurationIssue, "The relay location constraint matches no available relay")
                    .evidence("mullvad relay get / relay list", format!("{loc:?}"))
                    .hint("Pick another location: `mullvadctl relay list` then `mullvad relay set location …`.")),
                Some(n) => f.push(Finding::new("relays.match", "relays", Severity::Informational, format!("{n} relay(s) match the location constraint"))
                    .evidence("mullvad relay get / relay list", format!("{loc:?}"))),
                None => f.push(Finding::new("relays.match", "relays", Severity::Informational, "Location constraint not understood by mullvadctl (custom list?)")
                    .status(Status::Unverified)),
            }
        }
        _ => f.push(
            Finding::new(
                "relays.unavailable",
                "relays",
                Severity::AttentionRecommended,
                "Relay constraints or relay list could not be read",
            )
            .status(Status::Unavailable),
        ),
    }
    let (changes, errors) = flaps(hist, now - Duration::minutes(30));
    if hist.is_empty() {
        f.push(
            Finding::new(
                "history.empty",
                "history",
                Severity::Informational,
                "No connection history; run `mullvadctl watch` to record state changes",
            )
            .status(Status::Unavailable),
        );
    } else if changes >= 6 || errors >= 2 {
        f.push(Finding::new("history.flapping", "history", Severity::AttentionRecommended, format!("{changes} state change(s) and {errors} error(s) in the last 30 minutes"))
            .confidence(Confidence::Medium)
            .evidence("mullvadctl history", format!("{changes} changes, {errors} errors"))
            .hint("Try another relay or location; check `mullvad status -v` for the error cause; on unstable networks consider enabling anti-censorship/obfuscation in the Mullvad app."));
    }
    f
}

pub fn run(out: &OutputOpts, paths: &XdgPaths) -> Result<()> {
    let feats = features::read();
    let loc = feats.relay.as_ref().map(|r| r.location.clone());
    let list = super::relay::load_relays().ok();
    let recovery = SessionStore::new(paths)
        .load()
        .map(|r| r.is_some())
        .unwrap_or(false);
    let mut rep = status::build(
        &CliMullvad,
        feats,
        read_dns_resolvers(),
        recovery,
        ExitCheck::default(),
        &PublicIpInfo::default,
    );
    rep.operation.kind = "diagnose".into();
    let hist = store::load_history(&super::history::path(paths))
        .map(|h| h.entries)
        .unwrap_or_default();
    rep.findings.extend(extra_findings(
        loc.as_ref(),
        list.as_ref(),
        &hist,
        Utc::now(),
    ));
    out.emit_or_human(&rep, || status::render(&rep))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mullvad::relays;

    fn list() -> RelayList {
        relays::parse("Sweden (se)\n\tGothenburg (got) @ 1°N, 2°E\n\t\tse-got-wg-001 (192.0.2.1, 2001:db8::1) - hosted by x (rented)\n")
    }

    fn ev(mins_ago: i64, state: &str) -> HistoryEntry {
        HistoryEntry {
            time: (Utc::now() - Duration::minutes(mins_ago)).to_rfc3339(),
            kind: "state".into(),
            state: state.into(),
            relay: None,
            city: None,
            country: None,
            detail: None,
        }
    }

    #[test]
    fn constraint_matching() {
        let l = list();
        assert_eq!(
            constraint_matches(
                &LocationConstraint::Country {
                    country: "se".into()
                },
                &l
            ),
            Some(1)
        );
        assert_eq!(
            constraint_matches(
                &LocationConstraint::City {
                    country: "se".into(),
                    city: "sto".into()
                },
                &l
            ),
            Some(0)
        );
        assert_eq!(
            constraint_matches(&LocationConstraint::Other { raw: "x".into() }, &l),
            None
        );
        let f = extra_findings(
            Some(&LocationConstraint::City {
                country: "se".into(),
                city: "sto".into(),
            }),
            Some(&l),
            &[],
            Utc::now(),
        );
        assert!(f
            .iter()
            .any(|x| x.id == "relays.no_match" && x.severity == Severity::ConfigurationIssue));
    }

    #[test]
    fn flapping_detected_only_in_window() {
        let mut h: Vec<_> = (0..6)
            .map(|i| {
                ev(
                    i,
                    if i % 2 == 0 {
                        "connected"
                    } else {
                        "connecting"
                    },
                )
            })
            .collect();
        h.push(ev(120, "error"));
        let f = extra_findings(
            Some(&LocationConstraint::Any),
            Some(&list()),
            &h,
            Utc::now(),
        );
        assert!(f.iter().any(|x| x.id == "history.flapping"));
        let calm = vec![ev(1, "connected"), ev(200, "error"), ev(201, "error")];
        let f = extra_findings(
            Some(&LocationConstraint::Any),
            Some(&list()),
            &calm,
            Utc::now(),
        );
        assert!(!f.iter().any(|x| x.id == "history.flapping"));
    }
}
