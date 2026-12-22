//! The terminal side: prompts (no echo for secrets), notices, and where output goes. Behind the
//! [`Ui`] trait so tests can script it.
//!
//! Prompts read from the controlling terminal (`/dev/tty`), not stdin: stdin may carry a secret
//! from a pipe (`--password-stdin`) and the prompt still works. Notices go to stderr, so stdout stays
//! clean for scripts.

#[cfg(unix)]
use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use pvault_core::secret::{SecretBytes, SecretString};
#[cfg(unix)]
use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex, Termios};
use zeroize::Zeroizing;

use crate::error::CliError;

/// Longest secret typed at a prompt (bytes).
pub const MAX_PROMPT_SECRET: usize = 1024;
/// Longest secret read from stdin (bytes): a note body.
pub const MAX_STDIN_SECRET: usize = 1024 * 1024;

/// Everything the commands need from the person at the terminal.
pub trait Ui: Send + Sync {
    /// Whether stdout is a terminal (then secrets aren't printed by default).
    fn stdout_is_tty(&self) -> bool;
    /// Whether stdin is a terminal.
    fn stdin_is_tty(&self) -> bool;
    /// Asks for a secret without echo. Ctrl-C or Ctrl-D on an empty line → [`CliError::Cancelled`].
    fn secret(&self, prompt: &str) -> Result<SecretString, CliError>;
    /// Asks for a line of ordinary text (echoed).
    fn line(&self, prompt: &str) -> Result<String, CliError>;
    /// [`Ui::secret`] that gives up after `limit` without a key: `None`.
    fn secret_within(
        &self,
        prompt: &str,
        limit: Duration,
    ) -> Result<Option<SecretString>, CliError> {
        let _ = limit;
        self.secret(prompt).map(Some)
    }
    /// [`Ui::line`] that gives up after `limit` without a line: `None`.
    fn line_within(&self, prompt: &str, limit: Duration) -> Result<Option<String>, CliError> {
        let _ = limit;
        self.line(prompt).map(Some)
    }
    /// Asks a yes/no question; anything but "y"/"yes" is no.
    fn confirm(&self, prompt: &str) -> Result<bool, CliError>;
    /// Tells the user something (stderr).
    fn notice(&self, msg: &str);
    /// Shows a secret the user must write down (the recovery kit) on the terminal only, never on
    /// stdout.
    fn show_sensitive(&self, text: &str) -> Result<(), CliError>;
    /// Clears the terminal screen and its scrollback (after the kit was shown).
    fn clear_screen(&self);
    /// Reads a secret from stdin up to EOF; one trailing newline is dropped.
    fn stdin_secret(&self) -> Result<SecretString, CliError>;
}

/// The real terminal.
#[derive(Debug, Default)]
pub struct TerminalUi;

impl Ui for TerminalUi {
    fn stdout_is_tty(&self) -> bool {
        std::io::stdout().is_terminal()
    }

    fn stdin_is_tty(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn secret(&self, prompt: &str) -> Result<SecretString, CliError> {
        let mut tty = open_tty("a secret prompt")?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        let raw = RawMode::enter(&tty)?;
        let result = read_hidden(&mut &tty);
        drop(raw);
        let _ = tty.write_all(b"\n");
        result
    }

    fn line(&self, prompt: &str) -> Result<String, CliError> {
        let mut tty = open_tty("a prompt")?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        read_line(&mut tty)
    }

    #[cfg(unix)]
    fn secret_within(
        &self,
        prompt: &str,
        limit: Duration,
    ) -> Result<Option<SecretString>, CliError> {
        let mut tty = open_tty("a secret prompt")?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        let raw = RawMode::enter(&tty)?;
        let mut src = Timed::new(&tty, limit);
        let result = read_hidden(&mut src);
        let expired = src.expired;
        drop(raw);
        let _ = tty.write_all(b"\n");
        if expired {
            return Ok(None);
        }
        result.map(Some)
    }

    #[cfg(unix)]
    fn line_within(&self, prompt: &str, limit: Duration) -> Result<Option<String>, CliError> {
        let mut tty = open_tty("a prompt")?;
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        let mut src = Timed::new(&tty, limit);
        let result = read_line(&mut src);
        if src.expired {
            // A half-typed command must not become input of the next program.
            let _ = termios::tcflush(&tty, termios::QueueSelector::IFlush);
            let _ = tty.write_all(b"\n");
            return Ok(None);
        }
        result.map(Some)
    }

    fn confirm(&self, prompt: &str) -> Result<bool, CliError> {
        let answer = self.line(&format!("{prompt} [y/N] "))?;
        Ok(is_yes(&answer))
    }

    fn notice(&self, msg: &str) {
        let mut e = std::io::stderr().lock();
        let _ = writeln!(e, "{msg}");
    }

    fn show_sensitive(&self, text: &str) -> Result<(), CliError> {
        let mut tty = open_tty("showing the recovery kit")?;
        tty.write_all(text.as_bytes())?;
        tty.write_all(b"\n")?;
        tty.flush()?;
        Ok(())
    }

    fn clear_screen(&self) {
        if let Ok(mut tty) = open_tty("") {
            // Clear the screen, the scrollback (xterm extension, honoured by foot/kitty/alacritty),
            // and home the cursor.
            let _ = tty.write_all(b"\x1b[2J\x1b[3J\x1b[H");
            let _ = tty.flush();
        }
    }

    fn stdin_secret(&self) -> Result<SecretString, CliError> {
        read_secret_from(&mut std::io::stdin().lock(), MAX_STDIN_SECRET)
    }
}

/// Whether a typed answer means yes.
pub fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(unix)]
fn open_tty(what: &'static str) -> Result<File, CliError> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| CliError::NoTty(what))
}

/// Windows: the console (`CONIN$` / `CONOUT$` through `pvault_win::console`), the counterpart of
/// `/dev/tty`: prompts work while stdin/stdout are redirected. No console (a detached start) →
/// [`CliError::NoTty`] (use `--password-stdin`).
#[cfg(windows)]
fn open_tty(what: &'static str) -> Result<pvault_win::console::Console, CliError> {
    pvault_win::console::Console::open().map_err(|_| CliError::NoTty(what))
}

/// Windows no-echo mode: line input, echo and Ctrl+C processing off (Ctrl+C then arrives as 0x03
/// and cancels the prompt; Backspace as 0x08), restored on drop and by a console control handler
/// if the process is ended meanwhile.
#[cfg(windows)]
struct RawMode<'a> {
    _guard: pvault_win::console::NoEcho<'a>,
}

#[cfg(windows)]
impl<'a> RawMode<'a> {
    fn enter(tty: &'a pvault_win::console::Console) -> Result<Self, CliError> {
        tty.no_echo()
            .map(|g| RawMode { _guard: g })
            .map_err(|e| CliError::Io(e.to_string()))
    }
}

/// Puts the terminal into no-echo, non-canonical, no-signal mode; restores it on drop (also on a
/// panic or an early return).
#[cfg(unix)]
struct RawMode<'a> {
    tty: &'a File,
    saved: Termios,
}

#[cfg(unix)]
impl<'a> RawMode<'a> {
    fn enter(tty: &'a File) -> Result<Self, CliError> {
        let saved = termios::tcgetattr(tty).map_err(|e| CliError::Io(e.to_string()))?;
        let mut raw = saved.clone();
        raw.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        termios::tcsetattr(tty, OptionalActions::Flush, &raw)
            .map_err(|e| CliError::Io(e.to_string()))?;
        Ok(Self { tty, saved })
    }
}

#[cfg(unix)]
impl Drop for RawMode<'_> {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(self.tty, OptionalActions::Flush, &self.saved);
    }
}

/// The terminal, for at most `limit` without input. Once that passes every read fails and
/// `expired` is set.
#[cfg(unix)]
struct Timed<'a> {
    tty: &'a File,
    limit: Duration,
    expired: bool,
}

#[cfg(unix)]
impl<'a> Timed<'a> {
    fn new(tty: &'a File, limit: Duration) -> Self {
        Self {
            tty,
            limit,
            expired: false,
        }
    }
}

#[cfg(unix)]
impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let end = Instant::now() + self.limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let t = Timespec::try_from(left).map_err(|_| std::io::ErrorKind::InvalidInput)?;
            match poll(&mut [PollFd::new(self.tty, PollFlags::IN)], Some(&t)) {
                Ok(0) => {
                    self.expired = true;
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                Ok(_) => return self.tty.read(buf),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// Reads an ordinary line; the end of input on an empty line cancels.
fn read_line(src: &mut impl Read) -> Result<String, CliError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match src.read(&mut byte)? {
            0 if line.is_empty() => return Err(CliError::Cancelled),
            0 => break,
            _ if byte[0] == b'\n' => break,
            _ => line.push(byte[0]),
        }
        if line.len() > 4096 {
            return Err(CliError::Usage("input line too long".into()));
        }
    }
    let s = String::from_utf8(line).map_err(|_| CliError::Usage("input is not UTF-8".into()))?;
    Ok(s.trim_end_matches('\r').to_owned())
}

/// Reads a hidden line byte by byte: Enter ends it, Backspace deletes a character, Ctrl-U clears,
/// Ctrl-C (and Ctrl-D on an empty line) cancels.
fn read_hidden(src: &mut impl Read) -> Result<SecretString, CliError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_PROMPT_SECRET));
    let mut byte = [0u8; 1];
    loop {
        let n = src.read(&mut byte)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(CliError::Cancelled);
            }
            break;
        }
        match byte[0] {
            b'\r' | b'\n' => break,
            0x03 => return Err(CliError::Cancelled),
            0x04 if buf.is_empty() => return Err(CliError::Cancelled),
            0x04 => break,
            0x7f | 0x08 => {
                // Drop one UTF-8 character: continuation bytes, then the lead byte.
                while let Some(&b) = buf.last() {
                    buf.pop();
                    if b & 0xc0 != 0x80 {
                        break;
                    }
                }
            }
            0x15 => buf.clear(),
            b => {
                if buf.len() >= MAX_PROMPT_SECRET {
                    return Err(CliError::Usage("input too long".into()));
                }
                buf.push(b);
            }
        }
        byte[0] = 0;
    }
    to_secret_string(&buf)
}

/// Reads `src` to EOF into a fixed, wiped buffer; drops one trailing `\n` / `\r\n`.
pub fn read_secret_from(src: &mut impl Read, max: usize) -> Result<SecretString, CliError> {
    let mut buf = Zeroizing::new(vec![0u8; max]);
    let mut len = 0;
    loop {
        if len == max {
            let mut probe = [0u8; 1];
            if src.read(&mut probe)? != 0 {
                return Err(CliError::Usage(format!("input longer than {max} bytes")));
            }
            break;
        }
        match src.read(&mut buf[len..])? {
            0 => break,
            n => len += n,
        }
    }
    let mut end = len;
    if end > 0 && buf[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && buf[end - 1] == b'\r' {
            end -= 1;
        }
    }
    to_secret_string(&buf[..end])
}

fn to_secret_string(bytes: &[u8]) -> Result<SecretString, CliError> {
    SecretString::from_utf8(SecretBytes::from_slice(bytes))
        .map_err(|_| CliError::Usage("input is not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_line_editing() {
        let s = read_hidden(&mut &b"ab\x7fc\n"[..]).unwrap();
        assert_eq!(s.expose_secret(), "ac");
        // Backspace removes a whole multi-byte character.
        let s = read_hidden(&mut "xż\x7f\r".as_bytes()).unwrap();
        assert_eq!(s.expose_secret(), "x");
        let s = read_hidden(&mut &b"junk\x15ok\n"[..]).unwrap();
        assert_eq!(s.expose_secret(), "ok");
        assert!(matches!(
            read_hidden(&mut &b"ab\x03"[..]),
            Err(CliError::Cancelled)
        ));
        assert!(matches!(
            read_hidden(&mut &b"\x04"[..]),
            Err(CliError::Cancelled)
        ));
        assert!(matches!(
            read_hidden(&mut &b""[..]),
            Err(CliError::Cancelled)
        ));
        let long = vec![b'a'; MAX_PROMPT_SECRET + 1];
        assert!(matches!(
            read_hidden(&mut &long[..]),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn stdin_secret_trims_one_newline() {
        let s = read_secret_from(&mut &b"pw\n"[..], 64).unwrap();
        assert_eq!(s.expose_secret(), "pw");
        let s = read_secret_from(&mut &b"pw\r\n"[..], 64).unwrap();
        assert_eq!(s.expose_secret(), "pw");
        let s = read_secret_from(&mut &b"a\nb\n\n"[..], 64).unwrap();
        assert_eq!(s.expose_secret(), "a\nb\n");
        assert!(read_secret_from(&mut &[b'x'; 65][..], 64).is_err());
        assert_eq!(
            read_secret_from(&mut &[b'x'; 64][..], 64)
                .unwrap()
                .expose_secret()
                .len(),
            64
        );
        assert!(read_secret_from(&mut &[0xff, 0xfe][..], 64).is_err());
    }

    /// A prompt of the rescue session gives up without input, keeps going with it, and says which.
    #[cfg(unix)]
    #[test]
    fn timed_reads() {
        let (r, mut w) = std::io::pipe().unwrap();
        let tty = File::from(std::os::fd::OwnedFd::from(r));
        let limit = Duration::from_millis(50);
        w.write_all(b"ls mail\nsecret\r").unwrap();
        assert_eq!(read_line(&mut Timed::new(&tty, limit)).unwrap(), "ls mail");
        let s = read_hidden(&mut Timed::new(&tty, limit)).unwrap();
        assert_eq!(s.expose_secret(), "secret");
        let mut t = Timed::new(&tty, limit);
        assert!(read_line(&mut t).is_err() && t.expired);
        drop(w);
        let mut t = Timed::new(&tty, limit);
        assert!(matches!(read_line(&mut t), Err(CliError::Cancelled)) && !t.expired);
    }

    #[test]
    fn yes_answers() {
        assert!(is_yes("y"));
        assert!(is_yes(" YES\n"));
        assert!(!is_yes(""));
        assert!(!is_yes("n"));
        assert!(!is_yes("yeah"));
    }
}
