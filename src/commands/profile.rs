//! `profile list | apply <name> | revert`: named relay-location presets.
//!
//! Applying previews the change, needs confirmation (`--yes` when not on a
//! terminal), saves the previous constraint first, and verifies the result
//! by reading `mullvad relay get` back. `revert` restores the saved value
//! the same way. Profiles never touch lockdown, DNS or account settings.

use super::history;
use super::relay::{load_relays, validate_location};
use crate::mullvad::backend::{CliMullvad, Mullvad};
use crate::mullvad::state::LocationConstraint;
use crate::util::exit::{self, Exit};
use crate::util::output::OutputOpts;
use crate::util::store;
use crate::util::xdg::XdgPaths;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    /// "se", "se got" or a relay hostname.
    pub location: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Profiles {
    pub schema_version: u32,
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Previous {
    schema_version: u32,
    saved_at: String,
    profile: String,
    location: LocationConstraint,
}

/// Turn a validated spec into a constraint mullvad can set and read back.
pub fn spec_to_constraint(spec: &str) -> Result<LocationConstraint> {
    let t: Vec<&str> = spec.split_whitespace().collect();
    Ok(match t.as_slice() {
        [h] if h.contains('-') => {
            let mut p = h.splitn(3, '-');
            let (c, city) = (p.next().unwrap_or_default(), p.next().unwrap_or_default());
            LocationConstraint::Hostname {
                country: c.into(),
                city: city.into(),
                hostname: (*h).into(),
            }
        }
        [c] => LocationConstraint::Country {
            country: (*c).into(),
        },
        [c, city] => LocationConstraint::City {
            country: (*c).into(),
            city: (*city).into(),
        },
        _ => bail!("invalid location '{spec}'"),
    })
}

fn confirm(out: &OutputOpts, prompt: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if out.json || !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    eprint!("{prompt} [y/N] ");
    std::io::stderr().flush()?;
    let mut l = String::new();
    std::io::stdin().lock().read_line(&mut l)?;
    Ok(matches!(l.trim(), "y" | "Y" | "yes"))
}

#[derive(Serialize)]
struct ApplyOut {
    profile: String,
    from: LocationConstraint,
    to: LocationConstraint,
    applied: bool,
    verified: bool,
    dry_run: bool,
}

pub fn list(out: &OutputOpts, paths: &XdgPaths) -> Result<()> {
    let p = load(paths)?;
    out.emit_or_human(&p, || {
        if p.profiles.is_empty() {
            return format!("No profiles. Add them to {} as {{\"schema_version\":1,\"profiles\":{{\"nordic\":{{\"location\":\"se\"}}}}}}", path(paths).display());
        }
        p.profiles.iter().map(|(n, x)| format!("{n:<16} {:<18} {}", x.location, x.description)).collect::<Vec<_>>().join("\n")
    })
}

fn path(paths: &XdgPaths) -> std::path::PathBuf {
    paths.config_dir.join("profiles.json")
}
fn prev_path(paths: &XdgPaths) -> std::path::PathBuf {
    paths.state_dir.join("profile-previous.json")
}

pub fn load(paths: &XdgPaths) -> Result<Profiles> {
    let p: Profiles = store::read_json(&path(paths))?.unwrap_or(Profiles {
        schema_version: 1,
        profiles: BTreeMap::new(),
    });
    if p.schema_version != 1 {
        bail!("profiles.json schema {} is not supported", p.schema_version);
    }
    Ok(p)
}

fn set_and_verify(m: &dyn Mullvad, want: &LocationConstraint) -> Result<bool> {
    let args = want
        .restore_args()
        .context("this location cannot be set by mullvadctl")?;
    m.set_relay(&args)?;
    Ok(m.relay_constraints()?.location == *want)
}

pub fn apply(
    out: &OutputOpts,
    paths: &XdgPaths,
    name: &str,
    yes: bool,
    dry_run: bool,
) -> Result<()> {
    apply_with(out, paths, name, yes, dry_run, &CliMullvad, &|s| {
        validate_location(s, &load_relays()?)
    })
}

pub fn apply_with(
    out: &OutputOpts,
    paths: &XdgPaths,
    name: &str,
    yes: bool,
    dry_run: bool,
    m: &dyn Mullvad,
    validate: &dyn Fn(&str) -> Result<String>,
) -> Result<()> {
    let profiles = load(paths)?;
    let prof = profiles
        .profiles
        .get(name)
        .with_context(|| format!("no profile named '{name}' (see `mullvadctl profile list`)"))?;
    let to = spec_to_constraint(&validate(&prof.location)?)?;
    let from = m.relay_constraints()?.location;
    let mut res = ApplyOut {
        profile: name.into(),
        from: from.clone(),
        to: to.clone(),
        applied: false,
        verified: false,
        dry_run,
    };
    if from == to || dry_run {
        res.verified = from == to;
        return out.emit_or_human(&res, || {
            if from == to {
                format!("Profile '{name}' is already active.")
            } else {
                format!("Would change relay location: {from:?} → {to:?}")
            }
        });
    }
    if from.restore_args().is_none() && !matches!(from, LocationConstraint::Any) {
        out.warn(&format!(
            "the current constraint {from:?} cannot be restored automatically by `profile revert`"
        ));
    }
    if !confirm(
        out,
        &format!("Change relay location {from:?} → {to:?}? The tunnel may reconnect."),
        yes,
    )? {
        return Err(Exit::new(
            exit::GENERAL,
            "not confirmed (pass --yes when not on a terminal); nothing changed",
        )
        .into());
    }
    store::write_json(
        &prev_path(paths),
        &Previous {
            schema_version: 1,
            saved_at: chrono::Utc::now().to_rfc3339(),
            profile: name.into(),
            location: from,
        },
    )?;
    res.applied = true;
    res.verified = set_and_verify(m, &to)?;
    history::record(
        paths,
        "action",
        if res.verified {
            "profile_applied"
        } else {
            "profile_unverified"
        },
        None,
        Some(format!("profile {name}")),
    );
    out.emit_or_human(&res, || {
        format!(
            "Profile '{name}' {}.",
            if res.verified {
                "applied and verified"
            } else {
                "applied but NOT verified — check `mullvad relay get`"
            }
        )
    })?;
    if !res.verified {
        return Err(Exit::new(
            exit::RESTORE_UNVERIFIED,
            "relay constraint after apply does not match the profile",
        )
        .into());
    }
    Ok(())
}

pub fn revert(out: &OutputOpts, paths: &XdgPaths, yes: bool, dry_run: bool) -> Result<()> {
    revert_with(out, paths, yes, dry_run, &CliMullvad)
}

pub fn revert_with(
    out: &OutputOpts,
    paths: &XdgPaths,
    yes: bool,
    dry_run: bool,
    m: &dyn Mullvad,
) -> Result<()> {
    let Some(prev) = store::read_json::<Previous>(&prev_path(paths))? else {
        return out.emit_or_human(
            &serde_json::json!({"reverted": false, "reason": "nothing to revert"}),
            || "Nothing to revert.".into(),
        );
    };
    if prev.location.restore_args().is_none() {
        bail!("the saved constraint {:?} cannot be set automatically; set it with `mullvad relay set location`", prev.location);
    }
    if dry_run {
        return out.emit_or_human(&prev, || {
            format!(
                "Would restore relay location {:?} (saved before profile '{}')",
                prev.location, prev.profile
            )
        });
    }
    if !confirm(
        out,
        &format!("Restore relay location {:?}?", prev.location),
        yes,
    )? {
        return Err(Exit::new(exit::GENERAL, "not confirmed; nothing changed").into());
    }
    if set_and_verify(m, &prev.location)? {
        std::fs::remove_file(prev_path(paths)).ok();
        history::record(
            paths,
            "action",
            "profile_reverted",
            None,
            Some(format!("from profile {}", prev.profile)),
        );
        out.emit_or_human(
            &serde_json::json!({"reverted": true, "verified": true, "location": prev.location}),
            || "Reverted and verified.".into(),
        )
    } else {
        Err(Exit::new(exit::RESTORE_UNVERIFIED, "revert ran but `mullvad relay get` does not show the saved constraint; saved record kept").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mullvad::state::{RelayConstraints, TunnelStatus};
    use std::cell::RefCell;

    struct Fake(RefCell<LocationConstraint>, bool);
    impl Mullvad for Fake {
        fn status(&self) -> Result<TunnelStatus> {
            bail!("n/a")
        }
        fn relay_constraints(&self) -> Result<RelayConstraints> {
            Ok(RelayConstraints {
                location: self.0.borrow().clone(),
                multihop: None,
            })
        }
        fn connect(&self) -> Result<()> {
            Ok(())
        }
        fn disconnect(&self) -> Result<()> {
            Ok(())
        }
        fn set_relay(&self, args: &[String]) -> Result<()> {
            if self.1 {
                return Ok(());
            } // daemon ignores the change
            *self.0.borrow_mut() = spec_to_constraint(&args[3..].join(" "))?;
            Ok(())
        }
    }

    fn paths(d: &std::path::Path) -> XdgPaths {
        XdgPaths {
            config_dir: d.join("cfg"),
            cache_dir: d.join("cache"),
            state_dir: d.join("state"),
            data_dir: d.join("data"),
        }
    }
    fn out() -> OutputOpts {
        OutputOpts {
            json: true,
            quiet: true,
            verbose: false,
        }
    }

    fn setup(d: &std::path::Path) -> XdgPaths {
        let p = paths(d);
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "nordic".to_string(),
            Profile {
                location: "se got".into(),
                description: String::new(),
            },
        );
        store::write_json(
            &p.config_dir.join("profiles.json"),
            &Profiles {
                schema_version: 1,
                profiles,
            },
        )
        .unwrap();
        p
    }

    #[test]
    fn apply_saves_previous_verifies_and_reverts() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path());
        let m = Fake(
            RefCell::new(LocationConstraint::Country {
                country: "us".into(),
            }),
            false,
        );
        apply_with(
            &out(),
            &p,
            "nordic",
            true,
            false,
            &m,
            &|s| Ok(s.to_string()),
        )
        .unwrap();
        assert_eq!(
            *m.0.borrow(),
            LocationConstraint::City {
                country: "se".into(),
                city: "got".into()
            }
        );
        assert!(prev_path(&p).exists());
        revert_with(&out(), &p, true, false, &m).unwrap();
        assert_eq!(
            *m.0.borrow(),
            LocationConstraint::Country {
                country: "us".into()
            }
        );
        assert!(!prev_path(&p).exists());
    }

    #[test]
    fn unconfirmed_or_dry_run_changes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path());
        let m = Fake(
            RefCell::new(LocationConstraint::Country {
                country: "us".into(),
            }),
            false,
        );
        assert!(apply_with(&out(), &p, "nordic", false, false, &m, &|s| Ok(
            s.to_string()
        ))
        .is_err());
        apply_with(
            &out(),
            &p,
            "nordic",
            false,
            true,
            &m,
            &|s| Ok(s.to_string()),
        )
        .unwrap();
        assert_eq!(
            *m.0.borrow(),
            LocationConstraint::Country {
                country: "us".into()
            }
        );
        assert!(!prev_path(&p).exists());
    }

    #[test]
    fn unverified_apply_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path());
        let m = Fake(
            RefCell::new(LocationConstraint::Country {
                country: "us".into(),
            }),
            true,
        );
        let e = apply_with(
            &out(),
            &p,
            "nordic",
            true,
            false,
            &m,
            &|s| Ok(s.to_string()),
        )
        .unwrap_err();
        assert!(e
            .downcast_ref::<Exit>()
            .is_some_and(|x| x.code == exit::RESTORE_UNVERIFIED));
    }

    #[test]
    fn spec_parsing() {
        assert_eq!(
            spec_to_constraint("se").unwrap(),
            LocationConstraint::Country {
                country: "se".into()
            }
        );
        assert!(matches!(
            spec_to_constraint("se-got-wg-001").unwrap(),
            LocationConstraint::Hostname { .. }
        ));
        assert!(spec_to_constraint("a b c").is_err());
    }
}
