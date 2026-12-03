# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
