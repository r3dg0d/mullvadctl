//! Narrow interface over the official Mullvad CLI so session logic can be
//! tested without touching a real VPN connection.

use super::client;
use super::state::{parse_relay_get, parse_status_json, RelayConstraints, TunnelStatus};
use anyhow::Result;

pub trait Mullvad {
    fn status(&self) -> Result<TunnelStatus>;
    fn relay_constraints(&self) -> Result<RelayConstraints>;
    /// Ask the daemon to connect. Must not block until connected.
    fn connect(&self) -> Result<()>;
    fn disconnect(&self) -> Result<()>;
    /// Run `mullvad <args>` for a relay-constraint change (args pre-validated).
    fn set_relay(&self, args: &[String]) -> Result<()>;
}

/// Real backend: shells out to `mullvad` with bounded execution time.
pub struct CliMullvad;

impl Mullvad for CliMullvad {
    fn status(&self) -> Result<TunnelStatus> {
        parse_status_json(&client::run_mullvad_ok(&["status", "--json"])?)
    }

    fn relay_constraints(&self) -> Result<RelayConstraints> {
        Ok(parse_relay_get(&client::run_mullvad_ok(&["relay", "get"])?))
    }

    fn connect(&self) -> Result<()> {
        client::run_mullvad_ok(&["connect"]).map(|_| ())
    }

    fn disconnect(&self) -> Result<()> {
        client::run_mullvad_ok(&["disconnect"]).map(|_| ())
    }

    fn set_relay(&self, args: &[String]) -> Result<()> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        client::run_mullvad_ok(&refs).map(|_| ())
    }
}
