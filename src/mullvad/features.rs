//! Read-only view of the official Mullvad client's security-relevant
//! settings. Each value is `None` when the CLI did not report it, so the UI
//! can show "unknown" instead of guessing. The WireGuard public key printed
//! by `mullvad tunnel get` is deliberately ignored.

use super::client;
use super::state::{parse_relay_get, RelayConstraints};
use serde::Serialize;

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct Features {
    /// "Block traffic when the VPN is disconnected" (lockdown mode).
    pub lockdown_mode: Option<bool>,
    pub auto_connect: Option<bool>,
    pub lan_sharing: Option<bool>,
    pub quantum_resistance: Option<String>,
    pub daita: Option<bool>,
    pub ipv6_in_tunnel: Option<bool>,
    pub custom_dns: Option<bool>,
    /// Mullvad DNS content blocking (ads, trackers, malware, …) that is on.
    pub dns_blocking: Vec<String>,
    pub relay: Option<RelayConstraints>,
    /// Commands that failed, with the reason.
    pub unavailable: Vec<String>,
}

fn value_after(raw: &str, label: &str) -> Option<String> {
    raw.lines().find_map(|l| {
        let t = l.trim();
        t.strip_prefix(label)
            .map(|rest| rest.trim_start_matches(':').trim().to_string())
    })
}

fn yes_no(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "allow" | "enabled" => Some(true),
        "off" | "false" | "no" | "block" | "disabled" => Some(false),
        _ => None,
    }
}

pub fn parse(
    lockdown: Option<&str>,
    autoconnect: Option<&str>,
    lan: Option<&str>,
    tunnel: Option<&str>,
    dns: Option<&str>,
) -> Features {
    let mut f = Features {
        lockdown_mode: lockdown.and_then(|s| s.rsplit(':').next().and_then(yes_no)),
        auto_connect: autoconnect.and_then(|s| s.rsplit(':').next().and_then(yes_no)),
        lan_sharing: lan.and_then(|s| s.rsplit(':').next().and_then(yes_no)),
        ..Default::default()
    };
    if let Some(t) = tunnel {
        f.quantum_resistance = value_after(t, "Quantum resistance");
        f.daita = value_after(t, "DAITA").as_deref().and_then(yes_no);
        f.ipv6_in_tunnel = value_after(t, "IPv6").as_deref().and_then(yes_no);
    }
    if let Some(d) = dns {
        f.custom_dns = value_after(d, "Custom DNS").as_deref().and_then(yes_no);
        for line in d.lines() {
            if let Some((k, v)) = line.trim().split_once(':') {
                if let Some(what) = k.trim().strip_prefix("Block ") {
                    if yes_no(v) == Some(true) {
                        f.dns_blocking.push(what.to_string());
                    }
                }
            }
        }
    }
    f
}

/// Query the live daemon (read-only commands only).
pub fn read() -> Features {
    let mut unavailable = Vec::new();
    let mut get = |args: &[&str]| match client::run_mullvad_ok(args) {
        Ok(s) => Some(s),
        Err(e) => {
            unavailable.push(format!("mullvad {}: {e:#}", args.join(" ")));
            None
        }
    };
    let lockdown = get(&["lockdown-mode", "get"]);
    let auto = get(&["auto-connect", "get"]);
    let lan = get(&["lan", "get"]);
    let tunnel = get(&["tunnel", "get"]);
    let dns = get(&["dns", "get"]);
    let relay = get(&["relay", "get"]);
    let mut f = parse(
        lockdown.as_deref(),
        auto.as_deref(),
        lan.as_deref(),
        tunnel.as_deref(),
        dns.as_deref(),
    );
    f.relay = relay.as_deref().map(parse_relay_get);
    f.unavailable = unavailable;
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_outputs() {
        let tunnel = "WireGuard options\n    MTU:                    unset\n    Quantum resistance:     on\n    DAITA:                  false\n    Public key:             SECRETKEY=\n    Allowed IPs:            0.0.0.0/0, ::/0\nGeneric options\n    IPv6:                   on\n";
        let dns = "Custom DNS: no\nBlock ads: true\nBlock trackers: false\nBlock malware: true\n";
        let f = parse(
            Some("Block traffic when the VPN is disconnected: off"),
            Some("Autoconnect: on"),
            Some("Local network sharing setting: allow"),
            Some(tunnel),
            Some(dns),
        );
        assert_eq!(f.lockdown_mode, Some(false));
        assert_eq!(f.auto_connect, Some(true));
        assert_eq!(f.lan_sharing, Some(true));
        assert_eq!(f.quantum_resistance.as_deref(), Some("on"));
        assert_eq!(f.daita, Some(false));
        assert_eq!(f.ipv6_in_tunnel, Some(true));
        assert_eq!(f.custom_dns, Some(false));
        assert_eq!(f.dns_blocking, vec!["ads", "malware"]);
        assert!(!format!("{f:?}").contains("SECRETKEY"));
    }

    #[test]
    fn missing_outputs_are_unknown() {
        let f = parse(None, Some("garbage"), None, None, None);
        assert_eq!(f.lockdown_mode, None);
        assert_eq!(f.auto_connect, None);
        assert!(f.dns_blocking.is_empty());
    }
}
