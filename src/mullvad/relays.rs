//! Parser for `mullvad relay list`.
//!
//! Supports the current format (Mullvad 2025+):
//!
//! ```text
//! Sweden (se)
//! <TAB>Gothenburg (got) @ 57.70887°N, 11.97456°W
//! <TAB><TAB>se-got-wg-001 (192.0.2.1, 2001:db8::1) - hosted by 31173 (Mullvad-owned)
//! ```
//!
//! and the legacy format (`se-got-wg-001 (Active) using WireGuard, hosted by …`).
//! Lines that match neither are counted in `unparsed` rather than dropped
//! silently, so a future format change is visible.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Relay {
    pub hostname: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub city_code: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub provider: Option<String>,
    /// `true` = Mullvad-owned server, `false` = rented, `None` = not reported.
    pub owned: Option<bool>,
    /// Legacy format only; the current format lists available relays.
    pub active: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct RelayList {
    pub relays: Vec<Relay>,
    pub unparsed: usize,
}

fn code_in_parens(s: &str) -> Option<(&str, &str)> {
    let s = s.trim();
    let open = s.rfind('(')?;
    let close = s[open..].find(')')? + open;
    let name = s[..open].trim();
    let code = s[open + 1..close].trim();
    if name.is_empty() || code.is_empty() || !code.chars().all(|c| c.is_ascii_lowercase()) {
        return None;
    }
    Some((name, code))
}

/// "57.70887°N, 11.97456°W" → (57.70887, 11.97456). Mullvad prints signed
/// numbers followed by a hemisphere letter; the sign is authoritative.
fn coords(s: &str) -> (Option<f64>, Option<f64>) {
    let mut it = s.split(',').map(|p| {
        p.trim()
            .trim_end_matches(|c: char| c.is_ascii_alphabetic())
            .trim_end_matches('°')
            .parse::<f64>()
            .ok()
    });
    (it.next().flatten(), it.next().flatten())
}

fn is_hostname(s: &str) -> bool {
    s.len() >= 5
        && s.contains('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn parse_relay_line(line: &str) -> Option<Relay> {
    let t = line.trim();
    let (host, rest) = t.split_once(' ')?;
    if !is_hostname(host) {
        return None;
    }
    let rest = rest.trim();
    let mut r = Relay {
        hostname: host.to_string(),
        country: String::new(),
        country_code: String::new(),
        city: String::new(),
        city_code: String::new(),
        latitude: None,
        longitude: None,
        ipv4: None,
        ipv6: None,
        provider: None,
        owned: None,
        active: true,
    };
    // Legacy: "(Active) using WireGuard, hosted by X"
    if let Some(after) = rest
        .strip_prefix("(Active)")
        .or(rest.strip_prefix("(Inactive)"))
    {
        r.active = rest.starts_with("(Active)");
        if let Some(p) = after.split("hosted by").nth(1) {
            r.provider = Some(p.trim().trim_end_matches(')').trim().to_string());
        }
        return Some(r);
    }
    // Current: "(ipv4, ipv6) - hosted by PROVIDER (rented|Mullvad-owned)"
    let inner = rest.strip_prefix('(')?;
    let (addrs, tail) = inner.split_once(')')?;
    let mut parts = addrs.split(',').map(str::trim);
    r.ipv4 = parts.next().filter(|s| s.contains('.')).map(str::to_string);
    r.ipv6 = parts.next().filter(|s| s.contains(':')).map(str::to_string);
    if let Some(h) = tail.split("hosted by").nth(1) {
        let h = h.trim();
        match h.rfind('(') {
            Some(i) => {
                r.provider = Some(h[..i].trim().to_string()).filter(|p| !p.is_empty());
                r.owned = match h[i..].trim_matches(|c| c == '(' || c == ')') {
                    "Mullvad-owned" => Some(true),
                    "rented" => Some(false),
                    _ => None,
                };
            }
            None => r.provider = Some(h.to_string()),
        }
    }
    Some(r)
}

pub fn parse(raw: &str) -> RelayList {
    let mut out = RelayList::default();
    let (mut country, mut cc) = (String::new(), String::new());
    let (mut city, mut cic) = (String::new(), String::new());
    let (mut lat, mut lon) = (None, None);
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let tabs = line.chars().take_while(|c| *c == '\t').count();
        if let Some(mut r) = parse_relay_line(line) {
            r.country.clone_from(&country);
            r.country_code.clone_from(&cc);
            r.city.clone_from(&city);
            r.city_code.clone_from(&cic);
            r.latitude = lat;
            r.longitude = lon;
            out.relays.push(r);
            continue;
        }
        let (head, coord) = match line.split_once(" @ ") {
            Some((h, c)) => (h, Some(c)),
            None => (line, None),
        };
        match code_in_parens(head) {
            Some((name, code)) if indent == 0 && code.len() == 2 => {
                country = name.to_string();
                cc = code.to_string();
                city.clear();
                cic.clear();
            }
            Some((name, code)) if (tabs == 1 || indent > 0) && code.len() >= 3 => {
                city = name.to_string();
                cic = code.to_string();
                (lat, lon) = coord.map_or((None, None), coords);
            }
            _ => out.unparsed += 1,
        }
    }
    out
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub country: Option<String>,
    pub city: Option<String>,
    pub provider: Option<String>,
    pub owned_only: bool,
    pub search: Option<String>,
}

impl Filter {
    pub fn matches(&self, r: &Relay) -> bool {
        let eq = |want: &Option<String>, code: &str, name: &str| {
            want.as_ref().is_none_or(|w| {
                let w = w.to_lowercase();
                code == w || name.to_lowercase().contains(&w)
            })
        };
        r.active
            && eq(&self.country, &r.country_code, &r.country)
            && eq(&self.city, &r.city_code, &r.city)
            && self.provider.as_ref().is_none_or(|p| {
                r.provider
                    .as_ref()
                    .is_some_and(|x| x.to_lowercase().contains(&p.to_lowercase()))
            })
            && (!self.owned_only || r.owned == Some(true))
            && self.search.as_ref().is_none_or(|q| {
                let q = q.to_lowercase();
                [
                    &r.hostname,
                    &r.country,
                    &r.city,
                    &r.country_code,
                    &r.city_code,
                ]
                .iter()
                .any(|f| f.to_lowercase().contains(&q))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CURRENT: &str = "Albania (al)\n\tTirana (tia) @ 41.32795°N, 19.81902°W\n\t\tal-tia-wg-001 (192.0.2.1, 2001:db8::1) - hosted by iRegister (rented)\n\nSweden (se)\n\tGothenburg (got) @ 57.70887°N, 11.97456°W\n\t\tse-got-wg-001 (192.0.2.2, 2001:db8::2) - hosted by 31173 (Mullvad-owned)\n\t\tse-got-wg-002 (192.0.2.3, 2001:db8::3) - hosted by 31173 (Mullvad-owned)\nArgentina (ar)\n\tBuenos Aires (bue) @ -34.47456°N, -58.66452°W\n\t\tar-bue-wg-001 (192.0.2.4, 2001:db8::4) - hosted by DataPacket (rented)\n";

    #[test]
    fn parses_current_format() {
        let l = parse(CURRENT);
        assert_eq!(l.relays.len(), 4);
        assert_eq!(l.unparsed, 0);
        let r = &l.relays[1];
        assert_eq!(r.hostname, "se-got-wg-001");
        assert_eq!(
            (r.country_code.as_str(), r.city_code.as_str()),
            ("se", "got")
        );
        assert_eq!(r.city, "Gothenburg");
        assert_eq!(r.ipv4.as_deref(), Some("192.0.2.2"));
        assert_eq!(r.ipv6.as_deref(), Some("2001:db8::2"));
        assert_eq!(r.provider.as_deref(), Some("31173"));
        assert_eq!(r.owned, Some(true));
        assert_eq!(l.relays[0].owned, Some(false));
        assert_eq!(r.latitude, Some(57.70887));
        let ar = &l.relays[3];
        assert_eq!(ar.city, "Buenos Aires");
        assert_eq!(ar.latitude, Some(-34.47456));
    }

    #[test]
    fn parses_legacy_format() {
        let raw = "Sweden (se)\n  Gothenburg (got)\n      se-got-wg-001 (Active) using WireGuard, hosted by 31173\n      se-got-wg-002 (Inactive) using WireGuard, hosted by 31173\n";
        let l = parse(raw);
        assert_eq!(l.relays.len(), 2);
        assert!(l.relays[0].active && !l.relays[1].active);
        assert_eq!(l.relays[0].provider.as_deref(), Some("31173"));
        assert_eq!(l.relays[0].city_code, "got");
    }

    #[test]
    fn unknown_lines_are_counted_not_dropped() {
        let l = parse("Sweden (se)\n\tsomething new\n");
        assert_eq!(l.unparsed, 1);
    }

    #[test]
    fn filters() {
        let l = parse(CURRENT);
        let f = |f: Filter| l.relays.iter().filter(|r| f.matches(r)).count();
        assert_eq!(
            f(Filter {
                country: Some("se".into()),
                ..Default::default()
            }),
            2
        );
        assert_eq!(
            f(Filter {
                country: Some("swe".into()),
                ..Default::default()
            }),
            2
        );
        assert_eq!(
            f(Filter {
                owned_only: true,
                ..Default::default()
            }),
            2
        );
        assert_eq!(
            f(Filter {
                provider: Some("datapacket".into()),
                ..Default::default()
            }),
            1
        );
        assert_eq!(
            f(Filter {
                search: Some("buenos".into()),
                ..Default::default()
            }),
            1
        );
        assert_eq!(
            f(Filter {
                city: Some("tia".into()),
                ..Default::default()
            }),
            1
        );
    }
}
