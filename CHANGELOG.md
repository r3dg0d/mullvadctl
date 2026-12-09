# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- On aarch64, private state files (session record, history, favourites) were
  opened without symlink protection: `O_NOFOLLOW` was hard-coded with its
  x86-64 value. The `lstat` pre-check still refused plain symlinks, but a
  symlink swapped in between the check and the open was followed. Now
  `libc::O_NOFOLLOW`, with a direct test; CI tests on ARM64.
- Update serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659) and serde to 1.0.230. Lockfile-only change.

### Fixed
- `privacy-session` with `use_macrandom = true` ran `macrandom randomize`
  without an interface, which macrandom always rejected (0.1.x) and which
  0.2 also refuses without `--yes`. It now runs `macrandom --yes randomize
  --all` (macrandom verifies each change and rolls back on failure) and the
  restore hint is `macrandom restore --all`. Requires macrandom >= 0.2.

## [0.2.0] - 2026-12-03

### Fixed
- `relay` and `rotate` were broken on current Mullvad releases: the relay list
  format changed (coordinates on city lines, addresses and ownership on relay
  lines) and the parser matched nothing, so `rotate` always failed with "no
  active relays". New parser supports both formats and reports unparsed lines.
- `status`, `check` and `report` contacted am.i.mullvad.net — falling back to
  the third-party ifconfig.co — on every run, including while disconnected,
  sending the user's real IP. `status` now uses only the daemon; external
  verification is opt-in, Mullvad-endpoint only, and skipped while
  disconnected unless explicitly allowed.
- Status parsing moved from human text to `mullvad status --json`.

### Added
- `privsec.report/v1` output for `status`/`report`/`check`, with structured
  `details` for UIs (tunnel, Mullvad feature settings, DNS, recovery state).
- Official feature inspection: lockdown mode, auto-connect, LAN sharing,
  quantum resistance, DAITA, IPv6, custom DNS / DNS blocking, relay
  constraints (the WireGuard public key is never read into output).
- `diagnose`: relay-constraint sanity (constraint matching no relay),
  reconnect-loop detection from history, relay-list format check.
- `relay list` filters (`--owned`, `--search`, `--favorites`) with a
  country/city summary, `relay favorites`, opt-in `relay latency`.
- `history` (retention 1000 / 90 days) and event-driven `watch` with
  optional desktop notifications.
- `profile list|apply|revert`: named relay-location presets, previewed,
  confirmed, verified by read-back, reversible.
- `allow_relay_ping` config; `docs/json.md` for widget integration.

### Changed
- `check` is now `status --verify-exit`; `report` is an alias of `status`.
  Their JSON shapes changed to `privsec.report/v1`.


### Fixed
- `privacy-session` now persists the recovery record before any state change,
  including before invoking `macrandom`.
- Recovery record now captures the relay location constraint; `restore`
  re-applies it if it changed.
- `restore` no longer clears the recovery record or reports success when
  restoration failed. Success requires reading back matching state.
- Replaced the fixed 2-second connect sleep with bounded polling of
  `mullvad status --json` that waits through `connecting`/`error` states.
- Ctrl+C/SIGTERM handler is installed before connecting, so interrupting a
  pending connect still restores.
- Concurrent sessions and `restore` racing a live session are refused through
  an exclusive lock file.
- Recovery record written atomically with 0600 permissions; symlinked records
  are refused.
- `restore` without a record no longer runs `mullvad disconnect` blindly.
- `privacy-session` no longer contacts a third-party IP service before
  connecting.
- All `mullvad` invocations are bounded by a 20 s timeout and the child is
  reaped on timeout.

### Added
- `connect_timeout` config option.
- Documented exit codes (3 restore unverified, 4 session conflict, 5 timeout).
- Versioned recovery record (schema 2) with migration from 0.1.x records.
- End-to-end session tests against a simulated `mullvad` CLI.

### Changed
- Minimum supported Rust version is now 1.89 (uses `File::try_lock`).

## [0.1.0] - 2026-09-21

### Added
- Initial release of `mullvadctl`
- Companion CLI helper for Mullvad VPN — never replaces or weakens Mullvad security
- Global flags: `--json`, `--verbose`, `--quiet`, `--config`, `--dry-run`
- Shell completions via `completions` subcommand
- XDG Base Directory support for config/cache/state
- Nix flake for reproducible builds
- GitHub Actions CI
