//! Structured views of the official Mullvad CLI state.
//!
//! Tunnel state comes from `mullvad status --json` (stable, machine readable).
//! Relay constraints come from `mullvad relay get`, which has no JSON mode; the
//! parser only accepts shapes it fully understands and keeps everything else as
//! `Other(raw)` so callers never "restore" a constraint they guessed at.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Connected,
    Connecting,
    Disconnected,
    Disconnecting,
    Error,
    Unknown(String),
}

impl TunnelState {
    fn from_wire(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "connected" => Self::Connected,
            "connecting" => Self::Connecting,
            "disconnected" => Self::Disconnected,
            "disconnecting" => Self::Disconnecting,
            "error" => Self::Error,
            other => Self::Unknown(other.to_string()),
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Connected => "connected",
            Self::Connecting => "connecting",
            Self::Disconnected => "disconnected",
            Self::Disconnecting => "disconnecting",
            Self::Error => "error",
            Self::Unknown(s) => s,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub state: TunnelState,
    /// Relay hostname reported by the daemon (connected/connecting only).
    pub hostname: Option<String>,
    pub city: Option<String>,
    pub country: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// Mullvad daemon's own verdict on whether the visible IP is a Mullvad exit.
    pub mullvad_exit_ip: Option<bool>,
    pub locked_down: Option<bool>,
}

impl TunnelStatus {
    pub fn is_connected(&self) -> bool {
        self.state == TunnelState::Connected
    }
}

/// Parse the output of `mullvad status --json`.
pub fn parse_status_json(raw: &str) -> Result<TunnelStatus> {
    let v: serde_json::Value =
        serde_json::from_str(raw.trim()).context("mullvad status --json returned invalid JSON")?;
    let state = v
        .get("state")
        .and_then(|s| s.as_str())
        .context("mullvad status --json: missing \"state\"")?;
    let details = v.get("details");
    let loc = details.and_then(|d| d.get("location"));
    let s = |key: &str| {
        loc.and_then(|l| l.get(key))
            .and_then(|x| x.as_str())
            .map(str::to_string)
    };
    Ok(TunnelStatus {
        state: TunnelState::from_wire(state),
        hostname: s("hostname"),
        city: s("city"),
        country: s("country"),
        ipv4: s("ipv4"),
        ipv6: s("ipv6"),
        mullvad_exit_ip: loc
            .and_then(|l| l.get("mullvad_exit_ip"))
            .and_then(|x| x.as_bool()),
        locked_down: details
            .and_then(|d| d.get("locked_down"))
            .and_then(|x| x.as_bool()),
    })
}

/// Relay location constraint as reported by `mullvad relay get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LocationConstraint {
    Any,
    Country {
        country: String,
    },
    City {
        country: String,
        city: String,
    },
    Hostname {
        country: String,
        city: String,
        hostname: String,
    },
    /// A shape this version does not understand (custom lists, future formats).
    Other {
        raw: String,
    },
}

impl LocationConstraint {
    /// Arguments for `mullvad relay set location …` that reproduce this
    /// constraint, or `None` if it cannot be reproduced safely.
    pub fn restore_args(&self) -> Option<Vec<String>> {
        let base = ["relay", "set", "location"].map(String::from).to_vec();
        let tail: Vec<String> = match self {
            Self::Country { country } => vec![country.clone()],
            Self::City { country, city } => vec![country.clone(), city.clone()],
            Self::Hostname { hostname, .. } => vec![hostname.clone()],
            Self::Any | Self::Other { .. } => return None,
        };
        Some([base, tail].concat())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConstraints {
    pub location: LocationConstraint,
    /// `Multihop state:` line, if present (`enabled` / `disabled`).
    pub multihop: Option<String>,
}

fn is_code(s: &str, len: std::ops::RangeInclusive<usize>) -> bool {
    len.contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.contains('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn parse_location(value: &str) -> LocationConstraint {
    let v = value.trim();
    let other = || LocationConstraint::Other { raw: v.to_string() };
    if v.eq_ignore_ascii_case("any") {
        return LocationConstraint::Any;
    }
    if let Some(rest) = v.strip_prefix("country ") {
        let c = rest.trim();
        return if is_code(c, 2..=3) {
            LocationConstraint::Country {
                country: c.to_string(),
            }
        } else {
            other()
        };
    }
    if let Some(rest) = v.strip_prefix("city ") {
        // "city <city>, <country>" or "city <city>, <country>, hostname <host>"
        let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
        match parts.as_slice() {
            [city, country] if is_code(city, 3..=4) && is_code(country, 2..=3) => {
                return LocationConstraint::City {
                    country: country.to_string(),
                    city: city.to_string(),
                };
            }
            [city, country, host] if is_code(city, 3..=4) && is_code(country, 2..=3) => {
                if let Some(h) = host.strip_prefix("hostname ").map(str::trim) {
                    if is_hostname(h) {
                        return LocationConstraint::Hostname {
                            country: country.to_string(),
                            city: city.to_string(),
                            hostname: h.to_string(),
                        };
                    }
                }
            }
            _ => {}
        }
        return other();
    }
    other()
}

/// Parse `mullvad relay get`. Only the first `Location:` line (the generic
/// constraint, not the multihop entry) is used.
pub fn parse_relay_get(raw: &str) -> RelayConstraints {
    let mut location = None;
    let mut multihop = None;
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Location:") {
            if location.is_none() {
                location = Some(parse_location(rest));
            }
        } else if let Some(rest) = t.strip_prefix("Multihop state:") {
            multihop = Some(rest.trim().to_string());
        }
    }
    RelayConstraints {
        location: location.unwrap_or(LocationConstraint::Other {
            raw: "<no Location line>".into(),
        }),
        multihop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_json_disconnected() {
        let raw = r#"{"state":"disconnected","details":{"location":{"ipv4":"192.0.2.10","ipv6":null,
            "mullvad_exit_ip":false,"hostname":null,"city":"Example City","country":"Exampleland"},
            "locked_down":false}}"#;
        let st = parse_status_json(raw).unwrap();
        assert_eq!(st.state, TunnelState::Disconnected);
        assert_eq!(st.mullvad_exit_ip, Some(false));
        assert_eq!(st.locked_down, Some(false));
        assert!(!st.is_connected());
    }

    #[test]
    fn status_json_connected_and_transitional() {
        let raw = r#"{"state":"connected","details":{"location":{"hostname":"se-got-wg-001",
            "mullvad_exit_ip":true,"ipv4":"198.51.100.7"}}}"#;
        let st = parse_status_json(raw).unwrap();
        assert!(st.is_connected());
        assert_eq!(st.hostname.as_deref(), Some("se-got-wg-001"));
        let c = parse_status_json(r#"{"state":"connecting"}"#).unwrap();
        assert_eq!(c.state, TunnelState::Connecting);
        let e = parse_status_json(r#"{"state":"error","details":{}}"#).unwrap();
        assert_eq!(e.state, TunnelState::Error);
        let u = parse_status_json(r#"{"state":"weird"}"#).unwrap();
        assert_eq!(u.state, TunnelState::Unknown("weird".into()));
    }

    #[test]
    fn status_json_rejects_garbage() {
        assert!(parse_status_json("Disconnected").is_err());
        assert!(parse_status_json(r#"{"details":{}}"#).is_err());
    }

    #[test]
    fn relay_get_city() {
        let raw = "Generic constraints\n    Location:               city lax, us\n    Provider(s):            any\nWireGuard constraints\n    Multihop state:         disabled\n    Multihop entry:         country us\n";
        let c = parse_relay_get(raw);
        assert_eq!(
            c.location,
            LocationConstraint::City {
                country: "us".into(),
                city: "lax".into()
            }
        );
        assert_eq!(c.multihop.as_deref(), Some("disabled"));
        assert_eq!(
            c.location.restore_args().unwrap(),
            vec!["relay", "set", "location", "us", "lax"]
        );
    }

    #[test]
    fn relay_get_country_any_hostname_other() {
        let loc = |s: &str| parse_relay_get(&format!("Location: {s}\n")).location;
        assert_eq!(
            loc("country se"),
            LocationConstraint::Country {
                country: "se".into()
            }
        );
        assert_eq!(loc("any"), LocationConstraint::Any);
        assert_eq!(
            loc("city got, se, hostname se-got-wg-004"),
            LocationConstraint::Hostname {
                country: "se".into(),
                city: "got".into(),
                hostname: "se-got-wg-004".into()
            }
        );
        // Unknown shapes are never guessed at.
        let o = loc("custom list Favourites");
        assert!(matches!(o, LocationConstraint::Other { .. }));
        assert!(o.restore_args().is_none());
        assert!(LocationConstraint::Any.restore_args().is_none());
        // Shell metacharacters never become arguments.
        assert!(matches!(
            loc("country se; rm -rf"),
            LocationConstraint::Other { .. }
        ));
        assert!(matches!(
            parse_relay_get("").location,
            LocationConstraint::Other { .. }
        ));
    }
}
