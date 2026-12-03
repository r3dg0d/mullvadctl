# mullvadctl

**Companion CLI helper for [Mullvad VPN](https://mullvad.net/)** — convenience wrappers around the official `mullvad` binary plus public IP / DNS checks.

> **Important:** `mullvadctl` does **not** replace, reimplement, or weaken Mullvad security.  
> All tunnel cryptography, kill-switch, and lockdown behaviour remain owned by the official Mullvad client.  
> If the `mullvad` binary is missing, this tool refuses to pretend it can protect you.

Owner: **r3dg0d** · License: **MIT**

## Features

| Command | Purpose |
|---------|---------|
| `status` | VPN state, relay, exit IP, country/city/ASN (when available), DNS, IPv6, WG/kill-switch/lockdown hints |
| `connect` | `connect`, `connect --country se`, `connect --fastest` |
| `rotate` | Random or fastest/any relay rotation |
| `check` | Connectivity + public IP before/after-style verification + DNS leak **heuristics** |
| `report` | OPSEC-style informational network report |
| `restore` | Restore and verify the state saved by an interrupted `privacy-session` |
| `privacy-session` | Save state → optional `macrandom` → connect → verify → restore and verify on Ctrl+C / SIGTERM |
| `status` / `report` | Tunnel state and Mullvad security settings as `privsec.report/v1`; **no external requests** |
| `check` | `status` + ask am.i.mullvad.net whether the exit IP is Mullvad's — **only while connected** |
| `diagnose` | read-only: settings, relay-constraint sanity, reconnect loops from history |
| `relay [list]` | browse relays by country/city/provider/ownership/search, with favorites |
| `relay favorites` | add/remove favorite locations |
| `relay latency --yes` | opt-in ICMP latency to matching relays |
| `history` | tunnel state changes (recorded by `watch`) and mullvadctl actions |
| `watch [--notify]` | event-driven state changes (`mullvad status listen`), optional desktop notifications |
| `profile list\|apply\|revert` | named relay-location presets, previewed, confirmed, verified, reversible |

Global flags: `--json` `--verbose` `--quiet` `--config` `--dry-run` `--help` `--version`

## Requirements

- Official **Mullvad VPN** app / CLI (`mullvad` on `PATH`)  
  Install: https://mullvad.net/download/vpn/linux
- Linux (primary target)
- Optional: [`macrandom`](https://github.com/r3dg0d/macrandom) for MAC randomisation during `privacy-session`

## Install

```bash
cargo install --path .
# or
nix build
```

## Usage

```bash
mullvadctl status
mullvadctl connect --country se
mullvadctl connect --fastest
mullvadctl rotate
mullvadctl check --json
mullvadctl report
mullvadctl relay --country se --city got
mullvadctl privacy-session
mullvadctl restore
mullvadctl completions bash > ~/.local/share/bash-completion/completions/mullvadctl
```

### Config (XDG)

Default config path: `$XDG_CONFIG_HOME/mullvadctl/config.toml`  
(or `~/.config/mullvadctl/config.toml`)

```toml
preferred_country = "se"
prefer_fastest = false
use_macrandom = true
# ip_check_url = "https://am.i.mullvad.net/json"
connect_timeout = 30   # seconds to wait for connected/disconnected (1–300)
allow_relay_ping = false  # let `relay latency` run without --yes
```

JSON configs are also accepted.

State for privacy sessions: `$XDG_STATE_HOME/mullvadctl/privacy-session.json`
(directory mode 0700, file mode 0600, written atomically).

### How privacy-session recovery works

1. Takes an exclusive lock (`privacy-session.lock`). A second session, or a
   `restore` while a session is live, is refused (exit 4).
2. Reads the tunnel state (`mullvad status --json`) and relay location
   constraint (`mullvad relay get`) and writes them to the recovery record
   **before** changing anything (including before `macrandom`).
3. Runs `mullvad connect` and polls until the daemon reports `connected`, up to
   `connect_timeout`. `connecting`/`error` states are waited through, not
   treated as success. No third-party IP service is contacted; the exit-IP
   verdict comes from the Mullvad daemon's own status.
4. On Ctrl+C or SIGTERM (also during the connect wait) it restores the relay
   location and tunnel state, then **reads them back**. The record is removed
   only if the read-back matches. Otherwise it is kept (phase
   `restore_failed`, with reasons) and the command exits 3.
5. If the process is killed, the record stays. Run `mullvadctl restore` to
   finish the recovery; use `--dry-run` to preview it.

Limits: relay constraints mullvadctl does not understand (for example
custom lists) are never guessed at. If one changes during a session, restore
reports it and you set it with `mullvad relay set location`. When
`macrandom` was used, run `macrandom restore` to get your original MAC
addresses back. Records from mullvadctl 0.1.x are migrated, but they only
know the previous connected/disconnected state.

Favorites: `$XDG_CONFIG_HOME/mullvadctl/favorites.json`; profiles:
`$XDG_CONFIG_HOME/mullvadctl/profiles.json`
(`{"schema_version":1,"profiles":{"nordic":{"location":"se","description":"…"}}}`);
history: `$XDG_STATE_HOME/mullvadctl/history.json` (last 1000 entries / 90 days).
All files 0600 in 0700 directories, written atomically.

Machine-readable interfaces for UIs are documented in [docs/json.md](docs/json.md).

### Exit codes

| code | meaning |
|---|---|
| 0 | success (for `restore`: state verified, or no record to restore) |
| 1 | general error |
| 2 | `mullvad` CLI not found |
| 3 | restore ran but could not be verified; recovery record kept |
| 4 | another privacy-session holds the session lock |
| 5 | tunnel did not reach the requested state before the deadline |

## Security model (honest)

- Shells out to `mullvad` — never talks WireGuard keys itself
- No external requests by default. `status` reads the Mullvad daemon only
  (the daemon's own `mullvad_exit_ip` verdict). `check` / `--verify-exit`
  make one request to `ip_check_url` (default `https://am.i.mullvad.net/json`,
  no third-party fallback) and only while connected, unless
  `--allow-disconnected-check`. `relay latency` pings relays only with `--yes`.
- DNS “leak” findings are **heuristics**, not proofs
- Does not disable Mullvad lockdown/kill-switch
- Fail closed when `mullvad` is absent (clear install message, exit code 2)

## Development

```bash
cargo test
cargo build --release
cargo run -- --help
```

Integration paths that need a live Mullvad daemon are skipped/fail clearly when `mullvad` is absent. Parser unit tests do not require Mullvad.

## Disclaimer

This is a helper for operators who already use Mullvad. It is not a VPN product.
