//! End-to-end privacy-session tests against a fake `mullvad` CLI.
//! The fake keeps daemon state in files and models a connect lag, so the
//! real binary's signal handling, persistence and verification are exercised
//! without touching a real VPN.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_MULLVAD_DIR"
state=$(cat "$d/state")
case "$1 $2" in
  "status --json")
    if [ "$state" = connecting ]; then
      n=$(cat "$d/lag"); if [ "$n" -le 0 ]; then echo connected > "$d/state"; state=connected; else echo $((n-1)) > "$d/lag"; fi
    fi
    printf '{"state":"%s","details":{"location":{"hostname":"xx-yyy-wg-001","mullvad_exit_ip":true}}}\n' "$state";;
  "relay get") printf 'Generic constraints\n    Location:               %s\nWireGuard constraints\n    Multihop state:         disabled\n' "$(cat "$d/location")";;
  "relay set")
    shift 3; if [ $# -eq 1 ]; then echo "country $1" > "$d/location"; else echo "city $2, $1" > "$d/location"; fi;;
  connect*) [ -f "$d/fail_connect" ] && { echo nope >&2; exit 1; }; echo connecting > "$d/state";;
  disconnect*) [ -f "$d/fail_disconnect" ] && { echo "permission denied" >&2; exit 1; }; echo disconnected > "$d/state";;
  *) echo "fake: unsupported $*" >&2; exit 64;;
esac
echo "$*" >> "$d/calls"
"#;

struct Env {
    _tmp: tempfile::TempDir,
    daemon: PathBuf,
    bin: PathBuf,
    state_home: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        let daemon = tmp.path().join("daemon");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&daemon).unwrap();
        let fake = bin.join("mullvad");
        fs::write(&fake, FAKE).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(daemon.join("state"), "disconnected\n").unwrap();
        fs::write(daemon.join("location"), "city lax, us\n").unwrap();
        fs::write(daemon.join("lag"), "2\n").unwrap();
        let state_home = tmp.path().join("state");
        Env {
            daemon,
            bin,
            state_home,
            _tmp: tmp,
        }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_mullvadctl"));
        c.env(
            "PATH",
            format!(
                "{}:{}",
                self.bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("FAKE_MULLVAD_DIR", &self.daemon)
        .env("XDG_STATE_HOME", &self.state_home)
        .env("XDG_CONFIG_HOME", self.state_home.join("cfg"))
        .env("HOME", self.state_home.join("home"));
        c
    }

    fn daemon(&self, f: &str) -> String {
        fs::read_to_string(self.daemon.join(f))
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    fn short_timeout(&self) {
        let dir = self.state_home.join("cfg/mullvadctl");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.toml"), "connect_timeout = 1\n").unwrap();
    }

    fn record(&self) -> PathBuf {
        self.state_home.join("mullvadctl/privacy-session.json")
    }
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

fn sigterm(pid: u32) {
    let ok = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap()
        .success();
    assert!(ok);
}

fn record_phase(p: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(p).ok()?).ok()?;
    v.get("phase")?.as_str().map(str::to_string)
}

#[test]
fn session_connects_then_sigterm_restores_and_verifies() {
    let env = Env::new();
    let child = env
        .cmd()
        .args(["--json", "privacy-session"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("active session", || {
        record_phase(&env.record()).as_deref() == Some("active")
    });
    assert_eq!(env.daemon("state"), "connected");
    // Relay location changed by someone else mid-session.
    fs::write(env.daemon.join("location"), "country se\n").unwrap();
    sigterm(child.id());
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(env.daemon("state"), "disconnected");
    assert_eq!(env.daemon("location"), "city lax, us");
    assert!(
        !env.record().exists(),
        "record must be removed after verified restore"
    );
}

#[test]
fn failed_restore_keeps_record_exits_3_and_restore_retries() {
    let env = Env::new();
    env.short_timeout();
    fs::write(env.daemon.join("fail_disconnect"), "").unwrap();
    let child = env
        .cmd()
        .arg("privacy-session")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("active session", || {
        record_phase(&env.record()).as_deref() == Some("active")
    });
    sigterm(child.id());
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        record_phase(&env.record()).as_deref(),
        Some("restore_failed")
    );

    // Second session refused while an unrestored record exists.
    let blocked = env.cmd().arg("privacy-session").output().unwrap();
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("mullvadctl restore"));

    fs::remove_file(env.daemon.join("fail_disconnect")).unwrap();
    let ok = env.cmd().arg("restore").output().unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(env.daemon("state"), "disconnected");
    assert!(!env.record().exists());
}

#[test]
fn concurrent_session_is_refused_with_exit_4() {
    let env = Env::new();
    let mut first = env
        .cmd()
        .arg("privacy-session")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until("active session", || {
        record_phase(&env.record()).as_deref() == Some("active")
    });
    let second = env.cmd().arg("privacy-session").output().unwrap();
    assert_eq!(second.status.code(), Some(4));
    let restore = env.cmd().arg("restore").output().unwrap();
    assert_eq!(
        restore.status.code(),
        Some(4),
        "restore must not race a live session"
    );
    sigterm(first.id());
    assert!(first.wait().unwrap().success());
}

#[test]
fn crashed_session_is_recovered_by_restore() {
    let env = Env::new();
    let mut child = env
        .cmd()
        .arg("privacy-session")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until("active session", || {
        record_phase(&env.record()).as_deref() == Some("active")
    });
    child.kill().unwrap(); // SIGKILL: no chance to restore
    child.wait().unwrap();
    assert_eq!(env.daemon("state"), "connected");
    let out = env.cmd().args(["--json", "restore"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(env.daemon("state"), "disconnected");
}

#[test]
fn connect_failure_restores_and_exits_5() {
    let env = Env::new();
    fs::write(env.daemon.join("fail_connect"), "").unwrap();
    env.short_timeout();
    let out = env.cmd().arg("privacy-session").output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!env.record().exists());
}

#[test]
fn restore_without_record_changes_nothing() {
    let env = Env::new();
    fs::write(env.daemon.join("state"), "connected\n").unwrap();
    let out = env.cmd().arg("restore").output().unwrap();
    assert!(out.status.success());
    assert_eq!(env.daemon("state"), "connected");
    assert_eq!(env.daemon("calls"), "", "no mullvad commands should run");
}

#[test]
fn privacy_session_invokes_macrandom_non_interactively_for_all_interfaces() {
    let env = Env::new();
    // Fake macrandom that records its argv.
    let fake = env.bin.join("macrandom");
    fs::write(
        &fake,
        "#!/bin/sh\necho \"$*\" > \"$FAKE_MULLVAD_DIR/macrandom.args\"\necho randomized\n",
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let dir = env.state_home.join("cfg/mullvadctl");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("config.toml"),
        "use_macrandom = true\nconnect_timeout = 5\n",
    )
    .unwrap();

    let child = env
        .cmd()
        .args(["--json", "privacy-session"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("active session", || {
        record_phase(&env.record()).as_deref() == Some("active")
    });
    assert_eq!(env.daemon("macrandom.args"), "--yes randomize --all");
    sigterm(child.id());
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("macrandom restore --all"),
        "restore hint shown"
    );
}
