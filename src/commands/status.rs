//! `status` / `report` / `check`: one privsec.report/v1 document built from
//! the Mullvad daemon's own state. Nothing external is contacted unless
//! exit verification is requested, and then only while connected (unless
//! explicitly allowed) and only to the configured Mullvad check endpoint.

use crate::mullvad::backend::{CliMullvad, Mullvad};
use crate::mullvad::features::{self, Features};
use crate::mullvad::state::{TunnelState, TunnelStatus};
use crate::net::check::{fetch_public_ip, read_dns_resolvers, DnsInfo, PublicIpInfo};
use crate::report::{self, Confidence, ErrorEntry, Finding, Report, Severity, Status};
use crate::session::SessionStore;
use crate::util::config::AppConfig;
use crate::util::output::OutputOpts;
use crate::util::xdg::XdgPaths;
use anyhow::Result;
use chrono::Utc;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Default)]
pub struct ExitCheck {
    /// Ask the configured endpoint (default am.i.mullvad.net) for the exit IP.
    pub verify: bool,
    /// Also when the tunnel is not connected (reveals the real IP to that endpoint).
    pub allow_disconnected: bool,
}

#[derive(Debug, Serialize)]
pub struct Details {
    pub tunnel: Option<TunnelStatus>,
    pub features: Features,
    pub dns: DnsInfo,
    /// Present only when exit verification ran.
    pub exit_check: Option<PublicIpInfo>,
    /// A privacy-session recovery record exists (restore pending).
    pub recovery_pending: bool,
}

pub fn build(
    m: &dyn Mullvad,
    feats: Features,
    dns: DnsInfo,
    recovery_pending: bool,
    exit: ExitCheck,
    verify_fn: &dyn Fn() -> PublicIpInfo,
) -> Report<Details> {
    let started = Utc::now();
    let mut findings = Vec::new();
    let mut errors = Vec::new();
    let tunnel = match m.status() {
        Ok(t) => Some(t),
        Err(e) => {
            errors.push(ErrorEntry {
                code: "daemon_unavailable".into(),
                message: format!("{e:#}"),
            });
            findings.push(
                Finding::new(
                    "vpn.state_unavailable",
                    "vpn",
                    Severity::AttentionRecommended,
                    "Mullvad tunnel state could not be read",
                )
                .status(Status::Unavailable)
                .evidence("mullvad status --json", format!("{e:#}")),
            );
            None
        }
    };

    if let Some(t) = &tunnel {
        let obs = format!(
            "state={}; relay={}; location={}{}",
            t.state.label(),
            t.hostname.as_deref().unwrap_or("none"),
            t.city.as_deref().unwrap_or("?"),
            t.country
                .as_deref()
                .map(|c| format!(", {c}"))
                .unwrap_or_default()
        );
        let (sev, title) = match &t.state {
            TunnelState::Connected => match t.mullvad_exit_ip {
                Some(false) => (
                    Severity::ConfigurationIssue,
                    "Connected, but the daemon reports a non-Mullvad exit IP",
                ),
                _ => (Severity::Informational, "Mullvad tunnel connected"),
            },
            TunnelState::Connecting | TunnelState::Disconnecting => {
                (Severity::AttentionRecommended, "Tunnel is changing state")
            }
            TunnelState::Error => (Severity::ConfigurationIssue, "Mullvad is in an error state"),
            TunnelState::Disconnected => (
                Severity::AttentionRecommended,
                "Mullvad tunnel is disconnected",
            ),
            TunnelState::Unknown(_) => (Severity::AttentionRecommended, "Unknown tunnel state"),
        };
        findings.push(
            Finding::new("vpn.state", "vpn", sev, title)
                .evidence("mullvad status --json", obs)
                .limitation("Tunnel state alone does not prove DNS, IPv6 or WebRTC behaviour."),
        );
        if t.is_connected() {
            let (st, txt) = match t.mullvad_exit_ip {
                Some(true) => (Status::Observed, "daemon reports a Mullvad exit IP"),
                Some(false) => (
                    Status::Observed,
                    "daemon reports the exit IP is NOT Mullvad's",
                ),
                None => (
                    Status::Unverified,
                    "daemon has not verified the exit IP yet",
                ),
            };
            findings.push(
                Finding::new("vpn.exit_verdict", "vpn", Severity::Informational, txt)
                    .status(st)
                    .evidence("mullvad status --json (mullvad_exit_ip)", txt),
            );
        }
        if t.locked_down == Some(true) && !t.is_connected() {
            findings.push(
                Finding::new(
                    "vpn.blocking",
                    "vpn",
                    Severity::Informational,
                    "Traffic is currently blocked by Mullvad (lockdown or error state)",
                )
                .evidence("mullvad status --json (locked_down)", "true"),
            );
        }
    }

    match feats.lockdown_mode {
        Some(false) => findings.push(
            Finding::new("vpn.lockdown_off", "vpn", Severity::AttentionRecommended, "Lockdown mode is off: traffic flows outside the tunnel when disconnected")
                .evidence("mullvad lockdown-mode get", "off")
                .hint("Enable it with `mullvad lockdown-mode set on` (or in the Mullvad app) if you need fail-closed networking."),
        ),
        Some(true) => findings.push(
            Finding::new("vpn.lockdown_on", "vpn", Severity::Informational, "Lockdown mode is on").evidence("mullvad lockdown-mode get", "on"),
        ),
        None => findings.push(
            Finding::new("vpn.lockdown_unknown", "vpn", Severity::AttentionRecommended, "Lockdown mode could not be read").status(Status::Unavailable),
        ),
    }
    if feats.auto_connect == Some(false) {
        findings.push(
            Finding::new(
                "vpn.autoconnect_off",
                "vpn",
                Severity::Informational,
                "Auto-connect is off",
            )
            .evidence("mullvad auto-connect get", "off")
            .hint("`mullvad auto-connect set on` connects at login."),
        );
    }
    if feats.lan_sharing == Some(true) {
        findings.push(
            Finding::new(
                "vpn.lan_sharing",
                "vpn",
                Severity::Informational,
                "Local network sharing is allowed",
            )
            .evidence("mullvad lan get", "allow")
            .limitation("Devices on the local network can reach this machine while connected."),
        );
    }
    if recovery_pending {
        findings.push(
            Finding::new(
                "session.recovery_pending",
                "session",
                Severity::AttentionRecommended,
                "A privacy-session was not restored",
            )
            .evidence("mullvadctl state", "privacy-session.json exists")
            .hint("Run `mullvadctl restore` (or --dry-run first)."),
        );
    }

    let mut exit_check = None;
    if exit.verify {
        let connected = tunnel.as_ref().is_some_and(|t| t.is_connected());
        if connected || exit.allow_disconnected {
            let info = verify_fn();
            let f = match (&info.error, info.mullvad_exit_ip) {
                (Some(e), _) => Finding::new(
                    "vpn.exit_check",
                    "vpn",
                    Severity::AttentionRecommended,
                    "Exit IP check failed",
                )
                .status(Status::Unavailable)
                .evidence(&info.source, e.clone()),
                (None, Some(true)) => Finding::new(
                    "vpn.exit_check",
                    "vpn",
                    Severity::Informational,
                    "External check confirms a Mullvad exit IP",
                )
                .evidence(&info.source, "mullvad_exit_ip=true"),
                (None, Some(false)) => Finding::new(
                    "vpn.exit_check",
                    "vpn",
                    Severity::ConfigurationIssue,
                    "External check: traffic is NOT leaving through Mullvad",
                )
                .evidence(&info.source, "mullvad_exit_ip=false"),
                (None, None) => Finding::new(
                    "vpn.exit_check",
                    "vpn",
                    Severity::AttentionRecommended,
                    "Exit IP checked, but the endpoint does not say whether it is Mullvad's",
                )
                .status(Status::Unverified)
                .confidence(Confidence::Medium)
                .evidence(&info.source, "no mullvad_exit_ip field"),
            };
            findings.push(f.limitation("One HTTPS request from this machine; it does not test DNS, IPv6 or per-app routing."));
            exit_check = Some(info);
        } else {
            findings.push(
                Finding::new("vpn.exit_check", "vpn", Severity::Informational, "Exit IP not checked while disconnected")
                    .status(Status::Unavailable)
                    .evidence("mullvadctl", "skipped: checking while disconnected would send your real IP to the check endpoint")
                    .hint("Use --allow-disconnected-check to check anyway."),
            );
        }
    }

    let state = if tunnel.is_none() {
        "unavailable"
    } else if feats.unavailable.is_empty() {
        "succeeded"
    } else {
        "partial"
    };
    for u in &feats.unavailable {
        errors.push(ErrorEntry {
            code: "setting_unavailable".into(),
            message: u.clone(),
        });
    }
    Report {
        schema: report::SCHEMA,
        tool: "mullvadctl",
        version: env!("CARGO_PKG_VERSION"),
        operation: report::operation("status", started),
        state,
        findings,
        limitations: vec![
            "mullvadctl reads the official Mullvad client; it does not implement or replace the tunnel, kill switch or lockdown.".into(),
            "A connected tunnel is not proof of anonymity.".into(),
            "Resolver heuristics read /etc/resolv.conf only; use dnscheck for DNS analysis.".into(),
        ],
        errors,
        details: Details { tunnel, features: feats, dns, exit_check, recovery_pending },
    }
}

pub fn run(out: &OutputOpts, cfg: &AppConfig, paths: &XdgPaths, exit: ExitCheck) -> Result<()> {
    let store = SessionStore::new(paths);
    let recovery = store.load().map(|r| r.is_some()).unwrap_or(false);
    let url = cfg.ip_check_url.clone();
    let rep = build(
        &CliMullvad,
        features::read(),
        read_dns_resolvers(),
        recovery,
        exit,
        &|| fetch_public_ip(url.as_deref()),
    );
    out.emit_or_human(&rep, || render(&rep))
}

pub fn render(rep: &Report<Details>) -> String {
    let mut s = String::new();
    if let Some(t) = &rep.details.tunnel {
        s.push_str(&format!("State:    {}\n", t.state.label()));
        if let Some(h) = &t.hostname {
            s.push_str(&format!("Relay:    {h}\n"));
        }
        if let (Some(c), Some(co)) = (&t.city, &t.country) {
            s.push_str(&format!("Location: {c}, {co}\n"));
        }
    }
    let f = &rep.details.features;
    let yn = |v: Option<bool>| v.map_or("unknown", |b| if b { "on" } else { "off" });
    s.push_str(&format!(
        "Lockdown: {}   Auto-connect: {}   LAN sharing: {}\n",
        yn(f.lockdown_mode),
        yn(f.auto_connect),
        yn(f.lan_sharing)
    ));
    s.push_str(&format!(
        "Quantum resistance: {}   DAITA: {}   DNS blocking: {}\n",
        f.quantum_resistance.as_deref().unwrap_or("unknown"),
        yn(f.daita),
        if f.dns_blocking.is_empty() {
            "none".into()
        } else {
            f.dns_blocking.join(", ")
        }
    ));
    if let Some(ip) = rep.details.exit_check.as_ref().and_then(|e| e.ip.as_ref()) {
        s.push_str(&format!("Exit IP (external check): {ip}\n"));
    }
    s.push('\n');
    for x in &rep.findings {
        let st = match x.status {
            Status::Observed => "",
            Status::Unavailable => " [unavailable]",
            Status::Unverified => " [unverified]",
        };
        let sev = match x.severity {
            Severity::Informational => "info",
            Severity::AttentionRecommended => "attention",
            Severity::ConfigurationIssue => "ISSUE",
        };
        s.push_str(&format!("[{sev}] {}{st}\n", x.title));
        for h in &x.remediation_hints {
            s.push_str(&format!("       hint: {h}\n"));
        }
    }
    s.push_str("\nmullvadctl is a companion helper — Mullvad owns tunnel security.");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mullvad::state::RelayConstraints;
    use anyhow::bail;
    use std::cell::Cell;

    struct M(Option<TunnelState>, Option<bool>);
    impl Mullvad for M {
        fn status(&self) -> Result<TunnelStatus> {
            let Some(s) = self.0.clone() else {
                bail!("daemon down")
            };
            Ok(TunnelStatus {
                state: s,
                hostname: Some("se-got-wg-001".into()),
                city: Some("Gothenburg".into()),
                country: Some("Sweden".into()),
                ipv4: Some("192.0.2.9".into()),
                ipv6: None,
                mullvad_exit_ip: self.1,
                locked_down: Some(false),
            })
        }
        fn relay_constraints(&self) -> Result<RelayConstraints> {
            bail!("n/a")
        }
        fn connect(&self) -> Result<()> {
            bail!("n/a")
        }
        fn disconnect(&self) -> Result<()> {
            bail!("n/a")
        }
        fn set_relay(&self, _: &[String]) -> Result<()> {
            bail!("n/a")
        }
    }

    fn feats(lockdown: Option<bool>) -> Features {
        Features {
            lockdown_mode: lockdown,
            ..Default::default()
        }
    }

    fn ids(r: &Report<Details>) -> Vec<&str> {
        r.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn disconnected_never_contacts_the_endpoint_by_default() {
        let called = Cell::new(false);
        let r = build(
            &M(Some(TunnelState::Disconnected), Some(false)),
            feats(Some(false)),
            DnsInfo::default(),
            false,
            ExitCheck {
                verify: true,
                allow_disconnected: false,
            },
            &|| {
                called.set(true);
                PublicIpInfo::default()
            },
        );
        assert!(!called.get());
        let f = r
            .findings
            .iter()
            .find(|f| f.id == "vpn.exit_check")
            .unwrap();
        assert_eq!(f.status, Status::Unavailable);
        assert!(ids(&r).contains(&"vpn.lockdown_off"));
        assert!(r.details.exit_check.is_none());
    }

    #[test]
    fn no_verification_unless_requested() {
        let called = Cell::new(false);
        build(
            &M(Some(TunnelState::Connected), Some(true)),
            feats(Some(true)),
            DnsInfo::default(),
            false,
            ExitCheck::default(),
            &|| {
                called.set(true);
                PublicIpInfo::default()
            },
        );
        assert!(!called.get());
    }

    #[test]
    fn connected_with_external_mismatch_is_an_issue() {
        let r = build(
            &M(Some(TunnelState::Connected), Some(true)),
            feats(Some(true)),
            DnsInfo::default(),
            false,
            ExitCheck {
                verify: true,
                allow_disconnected: false,
            },
            &|| PublicIpInfo {
                mullvad_exit_ip: Some(false),
                source: "fake".into(),
                ..Default::default()
            },
        );
        let f = r
            .findings
            .iter()
            .find(|f| f.id == "vpn.exit_check")
            .unwrap();
        assert_eq!(f.severity, Severity::ConfigurationIssue);
        assert_eq!(r.state, "succeeded");
    }

    #[test]
    fn daemon_down_is_unavailable_not_disconnected() {
        let r = build(
            &M(None, None),
            feats(None),
            DnsInfo::default(),
            true,
            ExitCheck::default(),
            &PublicIpInfo::default,
        );
        assert_eq!(r.state, "unavailable");
        assert!(ids(&r).contains(&"vpn.state_unavailable"));
        assert!(ids(&r).contains(&"vpn.lockdown_unknown"));
        assert!(ids(&r).contains(&"session.recovery_pending"));
        assert!(!ids(&r).contains(&"vpn.state"));
    }

    #[test]
    fn unverified_daemon_exit_verdict() {
        let r = build(
            &M(Some(TunnelState::Connected), None),
            feats(Some(true)),
            DnsInfo::default(),
            false,
            ExitCheck::default(),
            &PublicIpInfo::default,
        );
        let f = r
            .findings
            .iter()
            .find(|f| f.id == "vpn.exit_verdict")
            .unwrap();
        assert_eq!(f.status, Status::Unverified);
    }
}
