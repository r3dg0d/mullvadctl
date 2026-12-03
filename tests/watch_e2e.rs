//! `watch` against a fake `mullvad`: `status listen` emits change lines and
//! `status --json` returns the next state from a script, so the binary's
//! event loop, de-duplication and history recording are exercised.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
case "$1 $2" in
  "status --json")
    n=$(cat "$d/n"); echo $((n+1)) > "$d/n"
    st=$(sed -n "$((n+1))p" "$d/states"); [ -z "$st" ] && st=$(tail -n1 "$d/states")
    printf '{"state":"%s","details":{"location":{"hostname":"se-got-wg-001","city":"Gothenburg","country":"Sweden"}}}\n' "$st";;
  "status listen")
    for i in 1 2 3 4 5; do echo "Tunnel state changed"; sleep 0.2; done; sleep 5;;
  *) exit 64;;
esac
"#;

#[test]
fn watch_emits_changes_once_and_records_history() {
    let d = tempfile::tempdir().unwrap();
    let bin = d.path().join("bin");
    fs::create_dir(&bin).unwrap();
    fs::write(bin.join("mullvad"), FAKE).unwrap();
    fs::set_permissions(bin.join("mullvad"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(d.path().join("n"), "0\n").unwrap();
    // initial, then: same (deduplicated), connecting, connected, connected
    fs::write(
        d.path().join("states"),
        "disconnected\ndisconnected\nconnecting\nconnected\nconnected\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mullvadctl"))
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("FAKE_DIR", d.path())
        .env("XDG_STATE_HOME", d.path().join("state"))
        .env("XDG_CONFIG_HOME", d.path().join("cfg"))
        .args(["--json", "watch", "--max-events", "2"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let states: Vec<_> = lines
        .iter()
        .map(|v| v["status"]["state"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        states,
        vec!["disconnected", "connecting", "connected"],
        "initial + 2 changes, no duplicates"
    );
    assert_eq!(lines[1]["previous"], "disconnected");
    assert_eq!(lines[0]["schema"], "mullvadctl.event/v1");
    let hist: serde_json::Value =
        serde_json::from_slice(&fs::read(d.path().join("state/mullvadctl/history.json")).unwrap())
            .unwrap();
    let recorded: Vec<_> = hist["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        recorded,
        vec!["connecting", "connected"],
        "initial state is not a change"
    );
}

#[test]
fn watch_fails_clearly_when_listen_exits() {
    let d = tempfile::tempdir().unwrap();
    let bin = d.path().join("bin");
    fs::create_dir(&bin).unwrap();
    fs::write(
        bin.join("mullvad"),
        "#!/bin/sh\n[ \"$2\" = --json ] && echo '{\"state\":\"disconnected\"}'\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(bin.join("mullvad"), fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_mullvadctl"))
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("XDG_STATE_HOME", d.path().join("state"))
        .args(["watch"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("status listen"));
}
