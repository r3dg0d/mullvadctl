//! `relay list | favorites | latency`.

use crate::mullvad::client;
use crate::mullvad::relays::{self, Filter, Relay};
use crate::util::config::AppConfig;
use crate::util::exit::{self, Exit};
use crate::util::output::OutputOpts;
use crate::util::store;
use crate::util::xdg::XdgPaths;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Favorites {
    pub schema_version: u32,
    /// Location specs: "se", "se got" or a relay hostname.
    pub locations: Vec<String>,
}

pub fn favorites_path(paths: &XdgPaths) -> PathBuf {
    paths.config_dir.join("favorites.json")
}

pub fn load_favorites(paths: &XdgPaths) -> Result<Favorites> {
    Ok(
        store::read_json(&favorites_path(paths))?.unwrap_or(Favorites {
            schema_version: 1,
            locations: vec![],
        }),
    )
}

#[derive(Serialize)]
struct CityGroup {
    code: String,
    name: String,
    relays: usize,
}
#[derive(Serialize)]
struct CountryGroup {
    code: String,
    name: String,
    relays: usize,
    cities: Vec<CityGroup>,
}

#[derive(Serialize)]
struct ListOut<'a> {
    schema_version: u32,
    count: usize,
    unparsed_lines: usize,
    countries: Vec<CountryGroup>,
    relays: Vec<RelayOut<'a>>,
}
#[derive(Serialize)]
struct RelayOut<'a> {
    #[serde(flatten)]
    relay: &'a Relay,
    favorite: bool,
}

pub fn load_relays() -> Result<relays::RelayList> {
    Ok(relays::parse(&client::run_mullvad_ok(&["relay", "list"])?))
}

pub fn is_favorite(favs: &Favorites, r: &Relay) -> bool {
    favs.locations.iter().any(|f| {
        let t: Vec<&str> = f.split_whitespace().collect();
        match t.as_slice() {
            [h] if h.contains('-') => *h == r.hostname,
            [c] => *c == r.country_code,
            [c, city] => *c == r.country_code && *city == r.city_code,
            _ => false,
        }
    })
}

fn groups(list: &[&Relay]) -> Vec<CountryGroup> {
    let mut m: BTreeMap<(String, String), BTreeMap<(String, String), usize>> = BTreeMap::new();
    for r in list {
        *m.entry((r.country.clone(), r.country_code.clone()))
            .or_default()
            .entry((r.city.clone(), r.city_code.clone()))
            .or_default() += 1;
    }
    m.into_iter()
        .map(|((name, code), cities)| CountryGroup {
            relays: cities.values().sum(),
            cities: cities
                .into_iter()
                .map(|((name, code), relays)| CityGroup { code, name, relays })
                .collect(),
            code,
            name,
        })
        .collect()
}

pub fn list(
    out: &OutputOpts,
    paths: &XdgPaths,
    filter: &Filter,
    favorites_only: bool,
) -> Result<()> {
    let all = load_relays()?;
    let favs = load_favorites(paths)?;
    let sel: Vec<&Relay> = all
        .relays
        .iter()
        .filter(|r| filter.matches(r) && (!favorites_only || is_favorite(&favs, r)))
        .collect();
    let res = ListOut {
        schema_version: 1,
        count: sel.len(),
        unparsed_lines: all.unparsed,
        countries: groups(&sel),
        relays: sel
            .iter()
            .map(|r| RelayOut {
                relay: r,
                favorite: is_favorite(&favs, r),
            })
            .collect(),
    };
    out.emit_or_human(&res, || {
        let mut s = format!(
            "{} relay(s) in {} countr(y/ies)\n",
            res.count,
            res.countries.len()
        );
        for r in &res.relays {
            let own = match r.relay.owned {
                Some(true) => "owned",
                Some(false) => "rented",
                None => "?",
            };
            s.push_str(&format!(
                "{} {:<16} {}, {} · {} ({own})\n",
                if r.favorite { "★" } else { " " },
                r.relay.hostname,
                r.relay.city,
                r.relay.country,
                r.relay.provider.as_deref().unwrap_or("-")
            ));
        }
        if res.unparsed_lines > 0 {
            s.push_str(&format!(
                "warning: {} line(s) of `mullvad relay list` were not understood\n",
                res.unparsed_lines
            ));
        }
        s
    })
}

/// Validate and normalise a location spec against the live relay list.
pub fn validate_location(spec: &str, all: &relays::RelayList) -> Result<String> {
    let t: Vec<String> = spec.split_whitespace().map(|x| x.to_lowercase()).collect();
    let ok = match t.as_slice() {
        [h] if h.contains('-') => all.relays.iter().any(|r| r.hostname == *h),
        [c] => all.relays.iter().any(|r| r.country_code == *c),
        [c, city] => all
            .relays
            .iter()
            .any(|r| r.country_code == *c && r.city_code == *city),
        _ => false,
    };
    if !ok {
        bail!("'{spec}' is not a known country code, \"country city\" pair, or relay hostname");
    }
    Ok(t.join(" "))
}

pub fn favorite(
    out: &OutputOpts,
    paths: &XdgPaths,
    add: Option<String>,
    remove: Option<String>,
) -> Result<()> {
    let mut favs = load_favorites(paths)?;
    if let Some(spec) = add {
        let spec = validate_location(&spec, &load_relays()?)?;
        if !favs.locations.contains(&spec) {
            favs.locations.push(spec);
        }
        store::write_json(&favorites_path(paths), &favs)?;
    } else if let Some(spec) = remove {
        let spec = spec.to_lowercase();
        let before = favs.locations.len();
        favs.locations.retain(|f| *f != spec);
        if favs.locations.len() == before {
            bail!("'{spec}' is not a favorite");
        }
        store::write_json(&favorites_path(paths), &favs)?;
    }
    out.emit_or_human(&favs, || {
        if favs.locations.is_empty() {
            "No favorites.".into()
        } else {
            favs.locations.join("\n")
        }
    })
}

#[derive(Serialize)]
pub struct Latency {
    pub hostname: String,
    pub ipv4: Option<String>,
    /// Average ICMP round-trip time; `None` when no reply was received.
    pub avg_ms: Option<f64>,
    pub loss_percent: Option<f64>,
    pub error: Option<String>,
}

#[derive(Serialize)]
struct LatencyOut {
    schema_version: u32,
    measured_while: String,
    note: String,
    results: Vec<Latency>,
}

pub fn parse_ping(out: &str) -> (Option<f64>, Option<f64>) {
    let loss = out
        .split(',')
        .find(|p| p.contains("packet loss"))
        .and_then(|p| p.trim().split('%').next())
        .and_then(|n| n.trim().parse().ok());
    let avg = out
        .lines()
        .find(|l| l.contains("min/avg/max"))
        .and_then(|l| l.split('=').nth(1))
        .and_then(|v| v.trim().split('/').nth(1))
        .and_then(|a| a.parse().ok());
    (avg, loss)
}

pub fn latency(
    out: &OutputOpts,
    cfg: &AppConfig,
    filter: &Filter,
    limit: usize,
    yes: bool,
    dry_run: bool,
) -> Result<()> {
    if !(yes || cfg.allow_relay_ping) {
        return Err(Exit::new(
            exit::GENERAL,
            "relay latency sends ICMP pings from this machine to Mullvad relay servers; pass --yes (or set allow_relay_ping = true) to allow it",
        )
        .into());
    }
    let all = load_relays()?;
    let picked: Vec<&Relay> = all
        .relays
        .iter()
        .filter(|r| filter.matches(r) && r.ipv4.is_some())
        .take(limit.clamp(1, 20))
        .collect();
    let state = client::run_mullvad_ok(&["status", "--json"])
        .ok()
        .and_then(|s| crate::mullvad::state::parse_status_json(&s).ok())
        .map_or("unknown".to_string(), |s| s.state.label().to_string());
    if dry_run {
        let names: Vec<_> = picked.iter().map(|r| r.hostname.as_str()).collect();
        return out.emit_or_human(&names, || format!("would ping: {}", names.join(", ")));
    }
    let ping = client::which("ping").ok_or_else(|| anyhow::anyhow!("`ping` not found"))?;
    let mut results = Vec::new();
    for r in picked {
        let ip = r.ipv4.clone().unwrap_or_default();
        let res = client::run_bounded(
            &ping,
            &["-n", "-q", "-c", "3", "-W", "2", &ip],
            Duration::from_secs(10),
        );
        let l = match res {
            Ok(o) => {
                let (avg, loss) = parse_ping(&o.stdout);
                Latency {
                    hostname: r.hostname.clone(),
                    ipv4: Some(ip),
                    avg_ms: avg,
                    loss_percent: loss,
                    error: avg.is_none().then(|| "no reply".into()),
                }
            }
            Err(e) => Latency {
                hostname: r.hostname.clone(),
                ipv4: Some(ip),
                avg_ms: None,
                loss_percent: None,
                error: Some(format!("{e:#}")),
            },
        };
        results.push(l);
    }
    let res = LatencyOut {
        schema_version: 1,
        note: if state == "connected" {
            "Measured while connected: pings traverse the current tunnel, so values include the current relay's path.".into()
        } else {
            "Measured from this connection; real VPN latency also depends on routing inside the tunnel.".into()
        },
        measured_while: state,
        results,
    };
    out.emit_or_human(&res, || {
        let mut s = String::new();
        for r in &res.results {
            match r.avg_ms {
                Some(ms) => s.push_str(&format!("{:<16} {:>7.1} ms\n", r.hostname, ms)),
                None => s.push_str(&format!(
                    "{:<16}       — ({})\n",
                    r.hostname,
                    r.error.as_deref().unwrap_or("?")
                )),
            }
        }
        s.push_str(&res.note);
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_output() {
        let o = "--- 192.0.2.1 ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\nrtt min/avg/max/mdev = 21.101/22.452/24.010/1.2 ms\n";
        assert_eq!(parse_ping(o), (Some(22.452), Some(0.0)));
        let lost = "3 packets transmitted, 0 received, 100% packet loss, time 2050ms\n";
        assert_eq!(parse_ping(lost), (None, Some(100.0)));
    }

    #[test]
    fn favorites_match_locations() {
        let list = relays::parse("Sweden (se)\n\tGothenburg (got) @ 1°N, 2°E\n\t\tse-got-wg-001 (192.0.2.1, 2001:db8::1) - hosted by x (rented)\n");
        let r = &list.relays[0];
        let f = |l: &str| {
            is_favorite(
                &Favorites {
                    schema_version: 1,
                    locations: vec![l.into()],
                },
                r,
            )
        };
        assert!(f("se") && f("se got") && f("se-got-wg-001"));
        assert!(!f("de") && !f("se sto"));
        assert_eq!(validate_location("SE GOT", &list).unwrap(), "se got");
        assert!(validate_location("xx", &list).is_err());
        assert!(validate_location("se got extra", &list).is_err());
    }
}
