use anyhow::{bail, Context, Result};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Upper bound for a single `mullvad` CLI invocation. The CLI talks to a local
/// daemon over a socket; anything slower than this is treated as a hang.
pub const CLI_TIMEOUT: Duration = Duration::from_secs(20);

/// Locate the official `mullvad` CLI binary.
pub fn find_mullvad() -> Result<PathBuf> {
    which("mullvad").with_context(|| {
        "mullvad CLI not found in PATH.\n\
         Install Mullvad VPN from https://mullvad.net/download/vpn/linux\n\
         mullvadctl is a companion helper only — it does not replace Mullvad."
            .to_string()
    })
}

pub fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let full = dir.join(bin);
            if full.is_file() {
                Some(full)
            } else {
                None
            }
        })
    })
}

pub struct BoundedOutput {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        // Cap captured output at 4 MiB; the rest is discarded but still drained.
        let mut chunk = [0u8; 8192];
        while let Ok(n) = r.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if buf.len() < 4 << 20 {
                buf.extend_from_slice(&chunk[..n]);
            }
        }
        buf
    })
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Run a program with a hard deadline; the child is killed and reaped on
/// timeout so no orphan is left behind.
pub fn run_bounded(bin: &PathBuf, args: &[&str], timeout: Duration) -> Result<BoundedOutput> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to execute {} {:?}", bin.display(), args))?;
    let out = drain(child.stdout.take().expect("piped stdout"));
    let err = drain(child.stderr.take().expect("piped stderr"));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                kill_and_reap(&mut child);
                bail!(
                    "{} {} timed out after {}s",
                    bin.display(),
                    args.join(" "),
                    timeout.as_secs()
                );
            }
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                kill_and_reap(&mut child);
                return Err(e).context("waiting for child process");
            }
        }
    };
    Ok(BoundedOutput {
        status,
        stdout: String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned(),
        stderr: String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned(),
    })
}

pub fn run_mullvad_ok(args: &[&str]) -> Result<String> {
    let bin = find_mullvad()?;
    let output = run_bounded(&bin, args, CLI_TIMEOUT)?;
    if !output.status.success() {
        bail!(
            "mullvad {} failed (exit {:?}): {}",
            args.join(" "),
            output.status.code(),
            output.stderr.trim()
        );
    }
    Ok(output.stdout)
}

/// Arguments for macrandom >= 0.2: randomize every eligible interface,
/// non-interactively (privacy-session runs without a terminal prompt; the
/// user opted in with `use_macrandom = true`). macrandom verifies each change
/// and rolls back on failure.
pub const MACRANDOM_ARGS: &[&str] = &["--yes", "randomize", "--all"];
/// Undo command shown to the user after the session.
pub const MACRANDOM_RESTORE_HINT: &str = "macrandom restore --all";

/// Optional macrandom dependency.
pub fn run_macrandom_if_present(dry_run: bool) -> Result<Option<String>> {
    let Some(bin) = which("macrandom") else {
        return Ok(None);
    };
    if dry_run {
        return Ok(Some(format!(
            "would run: {} {}",
            bin.display(),
            MACRANDOM_ARGS.join(" ")
        )));
    }
    let output = run_bounded(&bin, MACRANDOM_ARGS, Duration::from_secs(90))?;
    let combined = format!("{}{}", output.stdout, output.stderr);
    if !output.status.success() {
        bail!(
            "macrandom exited with {:?}: {}",
            output.status.code(),
            combined.trim()
        );
    }
    Ok(Some(combined))
}
