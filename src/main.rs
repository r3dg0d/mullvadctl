mod commands;
mod mullvad;
mod net;
mod report;
mod session;
mod util;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use std::io;
use std::path::PathBuf;
use util::config::AppConfig;
use util::output::OutputOpts;
use util::xdg::XdgPaths;

#[derive(Parser, Debug)]
#[command(
    name = "mullvadctl",
    author = "r3dg0d",
    version,
    about = "Companion helper for the official Mullvad CLI — never replaces or weakens Mullvad security",
    long_about = "mullvadctl shells out to the official `mullvad` binary and adds convenience \
status/check/report/privacy-session workflows.\n\n\
This is NOT a VPN client and must not be used as a substitute for Mullvad."
)]
struct Cli {
    /// Emit machine-readable JSON
    #[arg(long, global = true)]
    json: bool,

    /// Verbose logging
    #[arg(long, short = 'v', global = true)]
    verbose: bool,

    /// Suppress non-essential output
    #[arg(long, short = 'q', global = true)]
    quiet: bool,

    /// Path to config file (JSON or simple key=value)
    #[arg(long, global = true, env = "MULLVADCTL_CONFIG")]
    config: Option<PathBuf>,

    /// Show what would happen without making changes
    #[arg(long, global = true)]
    dry_run: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Tunnel state and Mullvad security settings (privsec.report/v1 with --json).
    /// Contacts nothing external unless --verify-exit is given.
    Status {
        #[command(flatten)]
        exit: ExitArgs,
    },
    /// Same as `status --verify-exit`: also ask am.i.mullvad.net whether the
    /// exit IP is Mullvad's (skipped while disconnected)
    Check {
        /// Check even while disconnected (reveals your real IP to the endpoint)
        #[arg(long)]
        allow_disconnected_check: bool,
    },
    /// Alias of `status` (kept for compatibility)
    Report {
        #[command(flatten)]
        exit: ExitArgs,
    },
    /// Read-only diagnostics: settings, relay-constraint sanity, reconnect loops
    Diagnose,
    /// Connect via official mullvad CLI
    Connect {
        /// Country code or name (e.g. se)
        #[arg(long)]
        country: Option<String>,
        /// Prefer any/closest location (fastest approximation)
        #[arg(long)]
        fastest: bool,
    },
    /// Rotate to a random or fastest relay
    Rotate {
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        fastest: bool,
    },
    /// Restore and verify the state saved by an interrupted privacy-session
    Restore,
    /// Save VPN state, connect and verify, then restore and verify on Ctrl+C/SIGTERM
    #[command(name = "privacy-session")]
    PrivacySession,
    /// Browse relays, manage favorites, measure latency
    #[command(args_conflicts_with_subcommands = true)]
    Relay {
        #[command(subcommand)]
        action: Option<RelayCmd>,
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Tunnel state changes and mullvadctl actions, newest first
    History {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Follow tunnel state changes (event-driven; one JSON object per line with --json)
    Watch {
        /// Send a desktop notification on every change
        #[arg(long)]
        notify: bool,
        /// Stop after this many changes
        #[arg(long, hide = true)]
        max_events: Option<usize>,
    },
    /// Named relay-location presets (config: profiles.json)
    Profile {
        #[command(subcommand)]
        action: ProfileCmd,
    },
    /// Generate shell completions
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(clap::Args, Debug, Default)]
struct ExitArgs {
    /// Ask the check endpoint (default am.i.mullvad.net) for the exit IP
    #[arg(long)]
    verify_exit: bool,
    /// With --verify-exit: also check while disconnected (reveals your real IP to the endpoint)
    #[arg(long, requires = "verify_exit")]
    allow_disconnected_check: bool,
}

#[derive(clap::Args, Debug, Default, Clone)]
struct FilterArgs {
    #[arg(long)]
    country: Option<String>,
    #[arg(long)]
    city: Option<String>,
    #[arg(long)]
    provider: Option<String>,
    /// Only Mullvad-owned servers
    #[arg(long)]
    owned: bool,
    /// Free-text search over hostname, country and city
    #[arg(long)]
    search: Option<String>,
}

impl FilterArgs {
    fn to_filter(&self) -> mullvad::relays::Filter {
        mullvad::relays::Filter {
            country: self.country.clone(),
            city: self.city.clone(),
            provider: self.provider.clone(),
            owned_only: self.owned,
            search: self.search.clone(),
        }
    }
}

#[derive(Subcommand, Debug)]
enum RelayCmd {
    /// List relays (default)
    List {
        #[command(flatten)]
        filter: FilterArgs,
        /// Only favorites
        #[arg(long)]
        favorites: bool,
    },
    /// Show, add or remove favorite locations ("se", "se got", or a hostname)
    Favorites {
        #[arg(long, conflicts_with = "remove")]
        add: Option<String>,
        #[arg(long)]
        remove: Option<String>,
    },
    /// Ping matching relays (sends ICMP to Mullvad servers; needs --yes)
    Latency {
        #[command(flatten)]
        filter: FilterArgs,
        #[arg(long, default_value_t = 5)]
        limit: usize,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ProfileCmd {
    /// List profiles
    List,
    /// Apply a profile's relay location (previewed, confirmed, verified)
    Apply {
        name: String,
        #[arg(long)]
        yes: bool,
    },
    /// Restore the relay location saved before the last apply
    Revert {
        #[arg(long)]
        yes: bool,
    },
}

fn init_tracing(verbose: bool, quiet: bool) {
    let level = if quiet {
        "error"
    } else if verbose {
        "debug"
    } else {
        "info"
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)),
        )
        .with_writer(std::io::stderr)
        .try_init();
}

fn main() {
    if let Err(e) = real_main() {
        if let Some(x) = e.downcast_ref::<util::exit::Exit>() {
            eprintln!("error: {}", x.message);
            std::process::exit(x.code);
        }
        eprintln!("error: {e:#}");
        std::process::exit(util::exit::GENERAL);
    }
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.verbose, cli.quiet);

    let out = OutputOpts {
        json: cli.json,
        quiet: cli.quiet,
        verbose: cli.verbose,
    };

    if let Commands::Completions { shell } = cli.command {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "mullvadctl", &mut io::stdout());
        return Ok(());
    }

    // All other commands need mullvad present (except we still fail clearly)
    if !matches!(cli.command, Commands::Completions { .. }) {
        // find early for clear error (completions already returned)
        if let Err(e) = mullvad::client::find_mullvad() {
            // allow --help already handled by clap; for dry-run of docs we still error
            // Completions handled above.
            eprintln!("{e:#}");
            // For unit tests / environments without mullvad, still exit non-zero as required
            std::process::exit(util::exit::MULLVAD_MISSING);
        }
    }

    let paths = XdgPaths::new()?;
    let cfg_path = cli
        .config
        .clone()
        .unwrap_or_else(|| paths.default_config_file());
    let cfg = AppConfig::load(Some(&cfg_path))?;

    let ex = |e: &ExitArgs| commands::status::ExitCheck {
        verify: e.verify_exit,
        allow_disconnected: e.allow_disconnected_check,
    };
    match cli.command {
        Commands::Status { exit } | Commands::Report { exit } => {
            commands::status::run(&out, &cfg, &paths, ex(&exit))?
        }
        Commands::Check {
            allow_disconnected_check,
        } => commands::status::run(
            &out,
            &cfg,
            &paths,
            commands::status::ExitCheck {
                verify: true,
                allow_disconnected: allow_disconnected_check,
            },
        )?,
        Commands::Diagnose => commands::diagnose::run(&out, &paths)?,
        Commands::Connect { country, fastest } => {
            commands::connect::run(&out, &cfg, country.as_deref(), fastest, cli.dry_run, &paths)?
        }
        Commands::Rotate { country, fastest } => {
            commands::rotate::run(&out, &cfg, country.as_deref(), fastest, cli.dry_run, &paths)?
        }
        Commands::Restore => commands::restore::run(&out, &cfg, &paths, cli.dry_run)?,
        Commands::PrivacySession => {
            commands::privacy_session::run(&out, &cfg, &paths, cli.dry_run)?
        }
        Commands::Relay { action, filter } => match action {
            None => commands::relay::list(&out, &paths, &filter.to_filter(), false)?,
            Some(RelayCmd::List { filter, favorites }) => {
                commands::relay::list(&out, &paths, &filter.to_filter(), favorites)?
            }
            Some(RelayCmd::Favorites { add, remove }) => {
                commands::relay::favorite(&out, &paths, add, remove)?
            }
            Some(RelayCmd::Latency { filter, limit, yes }) => {
                commands::relay::latency(&out, &cfg, &filter.to_filter(), limit, yes, cli.dry_run)?
            }
        },
        Commands::History { limit } => commands::history::run(&out, &paths, limit)?,
        Commands::Watch { notify, max_events } => {
            commands::watch::run(&out, &paths, notify, max_events)?
        }
        Commands::Profile { action } => match action {
            ProfileCmd::List => commands::profile::list(&out, &paths)?,
            ProfileCmd::Apply { name, yes } => {
                commands::profile::apply(&out, &paths, &name, yes, cli.dry_run)?
            }
            ProfileCmd::Revert { yes } => {
                commands::profile::revert(&out, &paths, yes, cli.dry_run)?
            }
        },
        Commands::Completions { .. } => unreachable!(),
    }
    Ok(())
}
