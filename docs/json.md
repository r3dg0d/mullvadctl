# mullvadctl JSON interfaces

All commands accept `--json`. Every command is non-interactive when given
`--yes` where it changes something. Nothing below contacts a third party
unless stated.

## `mullvadctl --json status` — `privsec.report/v1`

Read-only, daemon only. `details` carries UI state:

```json
{
  "schema": "privsec.report/v1", "tool": "mullvadctl", "version": "0.2.0",
  "operation": { "id": "…", "kind": "status", "started_at": "…", "finished_at": "…", "duration_ms": 41 },
  "state": "succeeded",                 // succeeded | partial | unavailable (daemon down)
  "findings": [ { "id": "vpn.state", "severity": "attention_recommended", "status": "observed", … } ],
  "limitations": ["…"],
  "details": {
    "tunnel": {                         // null when the daemon is unavailable
      "state": "connected",             // connected | connecting | disconnected | disconnecting | error | {"unknown": "…"}
      "hostname": "se-got-wg-001", "city": "Gothenburg", "country": "Sweden",
      "ipv4": "…", "ipv6": null,
      "mullvad_exit_ip": true,          // daemon's own verdict; null = not verified yet
      "locked_down": false
    },
    "features": {
      "lockdown_mode": false, "auto_connect": false, "lan_sharing": true,
      "quantum_resistance": "on", "daita": false, "ipv6_in_tunnel": true,
      "custom_dns": false, "dns_blocking": ["ads"],
      "relay": { "location": { "kind": "city", "country": "se", "city": "got" }, "multihop": "disabled" },
      "unavailable": []                 // commands that failed
    },
    "dns": { "resolvers": ["…"], "notes": ["…"] },
    "exit_check": null,                 // filled only with --verify-exit
    "recovery_pending": false           // an unrestored privacy-session exists
  }
}
```

Finding ids: `vpn.state`, `vpn.state_unavailable`, `vpn.exit_verdict`,
`vpn.blocking`, `vpn.lockdown_off|on|unknown`, `vpn.autoconnect_off`,
`vpn.lan_sharing`, `vpn.exit_check`, `session.recovery_pending`.

`--verify-exit` adds one HTTPS request to `ip_check_url` (default
`https://am.i.mullvad.net/json`) **only while connected**; while
disconnected it adds an `unavailable` finding instead, unless
`--allow-disconnected-check`. `check` = `status --verify-exit`.

## `mullvadctl --json diagnose`

Same envelope (`operation.kind = "diagnose"`) plus findings
`relays.match|no_match|format|unavailable` and `history.empty|flapping`.

## `mullvadctl --json relay [list] [--country CC] [--city CODE] [--provider P] [--owned] [--search TEXT] [--favorites]`

```json
{ "schema_version": 1, "count": 7, "unparsed_lines": 0,
  "countries": [ { "code": "se", "name": "Sweden", "relays": 7,
                   "cities": [ { "code": "got", "name": "Gothenburg", "relays": 7 } ] } ],
  "relays": [ { "hostname": "se-got-wg-001", "country": "Sweden", "country_code": "se",
                "city": "Gothenburg", "city_code": "got", "latitude": 57.7, "longitude": 11.9,
                "ipv4": "…", "ipv6": "…", "provider": "31173", "owned": true,
                "active": true, "favorite": false } ] }
```

## `mullvadctl --json relay favorites [--add SPEC | --remove SPEC]`

`{ "schema_version": 1, "locations": ["se", "se got", "se-got-wg-001"] }` —
specs are validated against the relay list.

## `mullvadctl --json relay latency [filters] [--limit N] --yes`

Sends 3 ICMP pings per relay (opt-in). `{ "schema_version": 1,
"measured_while": "disconnected", "note": "…", "results": [ { "hostname",
"ipv4", "avg_ms": 22.4 | null, "loss_percent", "error" } ] }`

## `mullvadctl --json history [--limit N]`

`{ "schema_version": 1, "entries": [ { "time", "kind": "state"|"action",
"state", "relay", "city", "country", "detail" } ] }` newest first.

## `mullvadctl --json watch [--notify]`

Long-running; prints one line per change:
`{ "schema": "mullvadctl.event/v1", "time", "previous": "connecting" | null, "status": <tunnel> }`.
The first line is the current state. Exits non-zero if `mullvad status
listen` stops (daemon gone).

## Actions

| command | effect | confirmation |
|---|---|---|
| `connect [--country CC]`, `rotate` | relay set + connect | none (existing behaviour) |
| `profile apply NAME` | set relay location from `profiles.json`, verified | prompt / `--yes`; `--dry-run` previews |
| `profile revert` | restore location saved before the last apply | prompt / `--yes` |
| `privacy-session` / `restore` | see README | — |

Exit codes: 0 ok, 1 error / not confirmed, 2 mullvad CLI missing,
3 restore or apply not verified, 4 session lock conflict, 5 timeout.
