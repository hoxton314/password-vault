//! Runs the `age` program to encrypt this computer's rescue copy (D119, `docs/spec/rescue.md` §7.2).
//!
//! The program is started by a full path from
//! [`age_programs`](pvault_native::rescue_copy::age_programs) (folders only an administrator writes
//! to), with an environment that names just those folders, and everything goes through pipes: neither
//! the input nor a half-written output reaches a disk.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use pvault_native::ipc::text::clean;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const MAGIC: &[u8] = b"age-encryption.org/v1\n";
/// Longest run.
const TIMEOUT: Duration = Duration::from_secs(60);
/// Most of its messages kept.
const MAX_STDERR: u64 = 4096;

/// `age` failed; what it said, shortened.
#[derive(Debug, thiserror::Error)]
#[error("age could not encrypt the copy: {0}")]
pub struct AgeError(String);

/// `plain` encrypted by the program `age` to `recipients`.
pub async fn encrypt(age: &Path, recipients: &[String], plain: &[u8]) -> Result<Vec<u8>, AgeError> {
    let failed = |what: &str| AgeError(what.to_owned());
    let mut child = command(age, recipients)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| failed(&e.to_string()))?;
    let (Some(mut stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err(failed("no pipes"));
    };
    let work = async {
        let feed = async move {
            // `age` that gave up early closes the pipe; its exit status says why.
            let _ = stdin.write_all(plain).await;
            let _ = stdin.shutdown().await;
        };
        let ((), file, messages) = tokio::join!(feed, read_all(stdout), read_messages(stderr));
        let status = child.wait().await.map_err(|e| failed(&e.to_string()))?;
        if !status.success() {
            return Err(failed(&messages));
        }
        file.map_err(|e| failed(&e.to_string()))
    };
    let file = tokio::time::timeout(TIMEOUT, work)
        .await
        .map_err(|_| failed("it did not finish"))??;
    if !file.starts_with(MAGIC) || file.len() <= plain.len() {
        return Err(failed("its output isn't a complete age file"));
    }
    Ok(file)
}

/// `age --encrypt` with an environment of its own. Its plugins are found through `PATH`.
fn command(age: &Path, recipients: &[String]) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(age);
    cmd.arg("--encrypt");
    for r in recipients {
        cmd.arg("--recipient").arg(r);
    }
    cmd.env_clear();
    if let Ok(path) = std::env::join_paths(pvault_native::rescue_copy::age_dirs()) {
        cmd.env("PATH", path);
    }
    #[cfg(unix)]
    cmd.current_dir("/");
    #[cfg(windows)]
    {
        // Without a console window.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        if let Some(windows) = pvault_win::known_folder::windows() {
            cmd.current_dir(&windows).env("SystemRoot", windows);
        }
    }
    cmd
}

async fn read_all(mut r: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).await?;
    Ok(out)
}

/// `age`'s messages on one line, shortened. The rest is read and dropped, so `age` never waits.
async fn read_messages(mut r: impl AsyncRead + Unpin) -> String {
    let mut out = Vec::new();
    let _ = (&mut r).take(MAX_STDERR).read_to_end(&mut out).await;
    let _ = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
    let text = String::from_utf8_lossy(&out);
    let lines: Vec<_> = text
        .lines()
        .map(str::trim)
        // Its advice to report an unexpected error doesn't help here.
        .filter(|l| !l.is_empty() && !l.contains("report unexpected"))
        .collect();
    clean(&lines.join(" "))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_program_must_succeed_and_give_an_age_file() {
        // Programs that take `--encrypt` as an unknown option, or ignore it.
        for p in [
            "/usr/bin/false",
            "/usr/bin/true",
            "/usr/bin/echo",
            "/nowhere/age",
        ] {
            let e = encrypt(Path::new(p), &["r".into()], b"plain").await;
            assert!(e.is_err(), "{p}");
        }
    }
}
