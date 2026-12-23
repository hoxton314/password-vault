//! Pushover alerts (api.md §7.2, TM-R13, OPEN-API-6): the fixed message templates, and the sender job
//! that drains `push_outbox`.
//!
//! **Templates.** Every alert is one of [`Alert`]'s fixed texts plus device name, `node_name` and time
//! ([`enqueue_alert`]). Device and node names are client-chosen strings, so they are stripped of
//! control characters and shortened; nothing else (and never a secret) goes into a message.
//!
//! **Sender.** Every 30 s, up to [`BATCH`] due rows (`sent_at IS NULL AND next_attempt_at <= now`,
//! oldest first) are posted to `outbound.pushover_url` with the credentials read from
//! `outbound.pushover_credentials` (deployed as the podman secret `/run/secrets/pushover`, a verbatim
//! copy of the server's `/etc/pushover.env`: `PUSHOVER_TOKEN=…` and `PUSHOVER_USER=…` lines, parsed
//! strictly by [`parse_credentials`]). Success (HTTP 200 with
//! `"status": 1`) sets `sent_at`; anything else counts an attempt and schedules the next one with
//! exponential back-off (30 s · 2^(attempts−1), at most 1 h); the row is never dropped. Without a
//! credential file, rows stay queued. The credentials are read fresh for each run, held in zeroizing
//! memory, and never logged; errors name only a kind.

use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use rusqlite::{Connection, params};
use zeroize::Zeroizing;

use super::outbound::{self, form_encode};
use crate::db::push::{self as outbox, Priority};
use crate::error::ApiResult;
use crate::state::AppState;

/// Rows sent per run.
pub const BATCH: u32 = 20;
/// First retry delay.
pub const BACKOFF_BASE_MS: i64 = 30_000;
/// Longest retry delay.
pub const BACKOFF_MAX_MS: i64 = 3_600_000;
/// Sent rows are deleted after this long (nothing reads them).
pub const SENT_RETENTION_MS: i64 = 30 * 24 * 3_600_000;
/// Pushover's limits: title 250, message 1024 characters.
const TITLE_MAX: usize = 250;
const MESSAGE_MAX: usize = 1024;
/// Longest device/node name put into a message.
const NAME_MAX: usize = 64;
const PUSHOVER_TIMEOUT: Duration = Duration::from_secs(10);

/// The alert events of api.md §7.2 that push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alert {
    /// `signup`.
    Signup,
    /// `login_failed` reached 10 / 24 h across nodes.
    LoginFailures,
    /// `unlock_refused` reached 10 / 24 h.
    UnlockFailures,
    /// An enrolled device's `AuthKey` failures reached the 5th (api.md §1.8).
    DeviceAuthKeyFailures,
    /// `webauthn_failed` reached 10 / 24 h.
    WebAuthnFailures,
    /// Setup-token failure (1st, api.md §1.8).
    SetupTokenFailure,
    /// `device_enrolled`.
    DeviceEnrolled,
    /// `device_revoked`.
    DeviceRevoked,
    /// `device_key_changed` (D74, api.md §4.10a).
    DeviceKeyChanged,
    /// `key_added`.
    KeyAdded,
    /// `key_removed`.
    KeyRemoved,
    /// `mp_changed`.
    MpChanged,
    /// `kdf_changed`.
    KdfChanged,
    /// `kit_regenerated`.
    KitRegenerated,
    /// `recovery_started` (high priority, D34).
    RecoveryStarted,
    /// `recovery_failed` (every failure, high priority).
    RecoveryFailed,
    /// `recovery_cancelled` (high priority).
    RecoveryCancelled,
    /// `recovery_finished` (high priority).
    RecoveryFinished,
    /// `recovery_expired` (normal).
    RecoveryExpired,
    /// Reminder 1 h before a recovery's `not_before` (normal).
    RecoveryReminder,
    /// `restore_pending`.
    RestorePending,
    /// `restore_acknowledged`.
    RestoreAcknowledged,
    /// A second `recover/start` refused while one is pending (high priority).
    RecoveryStartRefused,
    /// `recovery_claimed` (high priority: the last moment to cancel).
    RecoveryClaimed,
    /// `recovery_superseded` (a kit regeneration or key rotation ended an open recovery).
    RecoverySuperseded,
    /// `keys_rotated` (user-key / vault-key rotation, api.md §4.15).
    KeysRotated,
    /// A security key's signature counter went backwards (`webauthn_failed`, `possible_clone`; high).
    PossibleClone,
    /// Session-less device-signature failures for one device reached 50 / 24 h across nodes (then
    /// 250, 500, …); alert only, the device is not blocked (api.md §1.8).
    DeviceSigFailures,
    /// The daily audit-chain check found a broken link (high; `db::audit::verify_chain`).
    AuditChainBroken,
    /// A registered key's model got a compromise or `REVOKED` report in the FIDO metadata (high,
    /// always on; api.md §20.3). The note names the key and the status.
    MdsCompromise,
    /// A downloaded FIDO metadata BLOB failed verification; the previous one stays (once a day).
    MdsVerifyFailed,
    /// A FIDO metadata BLOB with a lower `no` than the cached one was refused (high).
    MdsRollback,
    /// The FIDO metadata is past `nextUpdate` + 30 days (weekly).
    MdsStale,
    /// No valid CRL for the metadata chain for 7 days (daily).
    MdsCrlStale,
    /// A delayed action started (crypto §26.3; high, always on).
    ActionStarted,
    /// A delayed action was cancelled (high).
    ActionCancelled,
    /// A delayed action was applied by the server (normal).
    ActionApplied,
    /// An applied `key_add` cancelled the account's other open delayed actions (high; D89 item 3,
    /// crypto §26.3). The note lists them.
    ActionsCancelledKeyAdded,
    /// Reminder 1 h before a delayed action's `not_before` (normal).
    ActionReminder,
    /// A device approval was created (normal).
    ApprovalWaiting,
    /// A device approval was denied (normal).
    ApprovalDenied,
    /// Device approvals created for one account reached 10 / 24 h, then 50, 100, … (high; api.md
    /// §19.3, §1.8: an alert band, never a block).
    ApprovalFlood,
    /// Delayed actions started for one account reached 10 / 24 h, then 50, 100, … (high, always on;
    /// api.md §19.2 "Rate limits": an alert band, never a block; D97 follow-up).
    ActionFlood,
    /// The last security key was removed: the account is keyless (high, always on).
    KeylessDowngrade,
    /// The Android attestation status list is over 7 days stale (weekly).
    AndroidStatusStale,
    /// The last good backup is over 36 h old (high, at most daily; D123, `routes::misc::backup`). The
    /// note names its time.
    BackupOverdue,
}

impl Alert {
    /// Every alert kind.
    pub const ALL: &'static [Alert] = &[
        Self::Signup,
        Self::LoginFailures,
        Self::UnlockFailures,
        Self::DeviceAuthKeyFailures,
        Self::WebAuthnFailures,
        Self::SetupTokenFailure,
        Self::DeviceEnrolled,
        Self::DeviceRevoked,
        Self::DeviceKeyChanged,
        Self::KeyAdded,
        Self::KeyRemoved,
        Self::MpChanged,
        Self::KdfChanged,
        Self::KitRegenerated,
        Self::RecoveryStarted,
        Self::RecoveryFailed,
        Self::RecoveryCancelled,
        Self::RecoveryFinished,
        Self::RecoveryExpired,
        Self::RecoveryReminder,
        Self::RestorePending,
        Self::RestoreAcknowledged,
        Self::RecoveryStartRefused,
        Self::RecoveryClaimed,
        Self::RecoverySuperseded,
        Self::KeysRotated,
        Self::PossibleClone,
        Self::DeviceSigFailures,
        Self::AuditChainBroken,
        Self::MdsCompromise,
        Self::MdsVerifyFailed,
        Self::MdsRollback,
        Self::MdsStale,
        Self::MdsCrlStale,
        Self::ActionStarted,
        Self::ActionCancelled,
        Self::ActionApplied,
        Self::ActionsCancelledKeyAdded,
        Self::ActionReminder,
        Self::ApprovalWaiting,
        Self::ApprovalDenied,
        Self::ApprovalFlood,
        Self::ActionFlood,
        Self::KeylessDowngrade,
        Self::AndroidStatusStale,
        Self::BackupOverdue,
    ];

    /// The event name used by `policy.alerts.events` (install-policy.md §3.8, option 28a).
    pub const fn event_name(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::LoginFailures => "login_failures",
            Self::UnlockFailures => "unlock_failures",
            Self::DeviceAuthKeyFailures => "device_auth_key_failures",
            Self::WebAuthnFailures => "webauthn_failures",
            Self::SetupTokenFailure => "setup_token_failure",
            Self::DeviceEnrolled => "device_enrolled",
            Self::DeviceRevoked => "device_revoked",
            Self::DeviceKeyChanged => "device_key_changed",
            Self::KeyAdded => "key_added",
            Self::KeyRemoved => "key_removed",
            Self::MpChanged => "mp_changed",
            Self::KdfChanged => "kdf_changed",
            Self::KitRegenerated => "kit_regenerated",
            Self::RecoveryStarted => "recovery_started",
            Self::RecoveryFailed => "recovery_failed",
            Self::RecoveryCancelled => "recovery_cancelled",
            Self::RecoveryFinished => "recovery_finished",
            Self::RecoveryExpired => "recovery_expired",
            Self::RecoveryReminder => "recovery_reminder",
            Self::RestorePending => "restore_pending",
            Self::RestoreAcknowledged => "restore_acknowledged",
            Self::RecoveryStartRefused => "recovery_start_refused",
            Self::RecoveryClaimed => "recovery_claimed",
            Self::RecoverySuperseded => "recovery_superseded",
            Self::KeysRotated => "keys_rotated",
            Self::PossibleClone => "possible_clone",
            Self::DeviceSigFailures => "device_sig_failures",
            Self::AuditChainBroken => "audit_chain_broken",
            Self::MdsCompromise => "mds_compromise",
            Self::MdsVerifyFailed => "mds_verify_failed",
            Self::MdsRollback => "mds_rollback",
            Self::MdsStale => "mds_stale",
            Self::MdsCrlStale => "mds_crl_stale",
            Self::ActionStarted => "action_started",
            Self::ActionCancelled => "action_cancelled",
            Self::ActionApplied => "action_applied",
            Self::ActionsCancelledKeyAdded => "actions_cancelled_key_added",
            Self::ActionReminder => "action_reminder",
            Self::ApprovalWaiting => "approval_waiting",
            Self::ApprovalDenied => "approval_denied",
            Self::ApprovalFlood => "approval_flood",
            Self::ActionFlood => "action_flood",
            Self::KeylessDowngrade => "keyless_downgrade",
            Self::AndroidStatusStale => "android_status_stale",
            Self::BackupOverdue => "backup_overdue",
        }
    }

    /// Whether `name` is an event `policy.alerts.events` may name: a kind of [`Alert::ALL`] or one of
    /// the always-on events of install-policy.md §3.8 that later phases add.
    pub fn is_event_name(name: &str) -> bool {
        Self::ALL.iter().any(|a| a.event_name() == name)
            || crate::policy::ALWAYS_ON_EVENTS.contains(&name)
    }
    /// `(title, first line, priority)`.
    pub const fn template(self) -> (&'static str, &'static str, Priority) {
        use Priority::{High, Normal};
        match self {
            Self::Signup => (
                "Password Vault: account created",
                "The vault account was created.",
                Normal,
            ),
            Self::LoginFailures => (
                "Password Vault: failed sign-ins",
                "Repeated failed sign-ins (alerts at 10, 50, 100, … in 24 hours).",
                Normal,
            ),
            Self::UnlockFailures => (
                "Password Vault: refused unlocks",
                "10 refused quick unlocks in 24 hours.",
                Normal,
            ),
            Self::DeviceAuthKeyFailures => (
                "Password Vault: device guessing",
                "An enrolled device keeps sending a wrong master password.",
                Normal,
            ),
            Self::WebAuthnFailures => (
                "Password Vault: security-key failures",
                "Repeated failed security-key checks (alerts at 10, 50, 100, … in 24 hours).",
                Normal,
            ),
            Self::SetupTokenFailure => (
                "Password Vault: setup token refused",
                "A wrong sign-up setup token was sent.",
                Normal,
            ),
            Self::DeviceEnrolled => (
                "Password Vault: new device",
                "A new device was enrolled.",
                Normal,
            ),
            Self::DeviceRevoked => (
                "Password Vault: device revoked",
                "A device was revoked.",
                Normal,
            ),
            Self::DeviceKeyChanged => (
                "Password Vault: device key changed",
                "A device replaced its key (software key to TPM key).",
                Normal,
            ),
            Self::KeyAdded => (
                "Password Vault: security key added",
                "A security key was added.",
                Normal,
            ),
            Self::KeyRemoved => (
                "Password Vault: security key removed",
                "A security key was removed.",
                Normal,
            ),
            Self::MpChanged => (
                "Password Vault: master password changed",
                "The master password was changed.",
                Normal,
            ),
            Self::KdfChanged => (
                "Password Vault: KDF changed",
                "The key-derivation settings were changed.",
                Normal,
            ),
            Self::KitRegenerated => (
                "Password Vault: recovery kit regenerated",
                "A new recovery kit was made; the old one no longer works.",
                Normal,
            ),
            Self::RecoveryStarted => (
                "Password Vault: RECOVERY STARTED",
                "A recovery-kit reset was started. Cancel it from any device if this wasn't you.",
                High,
            ),
            Self::RecoveryFailed => (
                "Password Vault: recovery attempt failed",
                "A recovery attempt with a wrong recovery key was refused.",
                High,
            ),
            Self::RecoveryCancelled => (
                "Password Vault: recovery cancelled",
                "A pending recovery was cancelled. Regenerate your recovery kit: whoever started the \
                 recovery has it.",
                High,
            ),
            Self::RecoveryFinished => (
                "Password Vault: recovery finished",
                "A recovery finished; every other device was signed out.",
                High,
            ),
            Self::RecoveryExpired => (
                "Password Vault: recovery expired",
                "A pending recovery was not claimed in time and expired.",
                Normal,
            ),
            Self::RecoveryReminder => (
                "Password Vault: recovery in 1 hour",
                "A pending recovery can be claimed in 1 hour. Cancel it now if this wasn't you.",
                Normal,
            ),
            Self::RestorePending => (
                "Password Vault: restored from backup",
                "The server was restored from a backup: every device was signed out. Acknowledge it \
                 from a native app, then repeat any device revocation, key removal or master-password \
                 change made after the backup.",
                High,
            ),
            Self::RestoreAcknowledged => (
                "Password Vault: restore acknowledged",
                "The restore was acknowledged.",
                Normal,
            ),
            Self::RecoveryStartRefused => (
                "Password Vault: second recovery refused",
                "Another recovery-kit reset was refused: one is already pending.",
                High,
            ),
            Self::RecoveryClaimed => (
                "Password Vault: RECOVERY CLAIMED",
                "A pending recovery was claimed and can now be completed. Cancel it from any device \
                 if this wasn't you.",
                High,
            ),
            Self::RecoverySuperseded => (
                "Password Vault: recovery superseded",
                "The pending recovery ended: the recovery kit it used was replaced.",
                Normal,
            ),
            Self::KeysRotated => (
                "Password Vault: keys rotated",
                "The account and vault keys were rotated.",
                Normal,
            ),
            Self::PossibleClone => (
                "Password Vault: security key may be cloned",
                "A security key's signature counter went backwards. It was refused, not removed.",
                High,
            ),
            Self::DeviceSigFailures => (
                "Password Vault: forged device signatures",
                "Requests with invalid signatures keep naming one of your devices. Each sending \
                 node is blocked for that device; the device itself still works.",
                Normal,
            ),
            Self::MdsCompromise => (
                "Password Vault: REPLACE A SECURITY KEY",
                "FIDO reports a security problem with a registered key's model. Replace it.",
                High,
            ),
            Self::MdsVerifyFailed => (
                "Password Vault: FIDO metadata refused",
                "A downloaded FIDO metadata file failed verification; the previous one stays in use.",
                Normal,
            ),
            Self::MdsRollback => (
                "Password Vault: FIDO metadata rollback refused",
                "A FIDO metadata file older than the one in use was refused.",
                High,
            ),
            Self::MdsStale => (
                "Password Vault: FIDO metadata is stale",
                "FIDO metadata is stale: new compromise reports aren't being seen.",
                Normal,
            ),
            Self::MdsCrlStale => (
                "Password Vault: FIDO metadata revocation lists unreachable",
                "The revocation lists of the FIDO metadata chain have been unreachable for 7 days.",
                Normal,
            ),
            Self::ActionStarted => (
                "Password Vault: ACCOUNT CHANGE REQUESTED",
                "An account change was requested. Cancel it from a senior device if this wasn't you.",
                High,
            ),
            Self::ActionCancelled => (
                "Password Vault: account change cancelled",
                "A pending account change was cancelled. Consider revoking the device that started it.",
                High,
            ),
            Self::ActionApplied => (
                "Password Vault: account change applied",
                "A delayed account change took effect.",
                Normal,
            ),
            Self::ActionsCancelledKeyAdded => (
                "Password Vault: account changes cancelled",
                "A security key was added, so the pending account changes were cancelled. Start them again if you still want them: they now need the key.",
                High,
            ),
            Self::ActionReminder => (
                // D100 F6: sent up to 1 h before `not_before` (at once for a shorter delay), so
                // the fixed text doesn't name a duration; the note gives the real time.
                "Password Vault: account change soon",
                "A pending account change takes effect soon. Cancel it now if this wasn't you.",
                Normal,
            ),
            Self::ApprovalWaiting => (
                "Password Vault: device waiting for approval",
                "A new device or web sign-in is waiting for approval. Only approve a device you are holding right now.",
                Normal,
            ),
            Self::ApprovalDenied => (
                "Password Vault: sign-in denied",
                "A device approval was denied.",
                Normal,
            ),
            Self::ApprovalFlood => (
                "Password Vault: many device approvals requested",
                "Many new-device or web sign-in approvals were requested for the account (alerts at 10, 50, 100, … in 24 hours). Don't approve a device you aren't holding.",
                High,
            ),
            Self::ActionFlood => (
                "Password Vault: many account changes started",
                "Many delayed account changes were started for the account (alerts at 10, 50, 100, … in 24 hours). Cancel any you didn't start.",
                High,
            ),
            Self::KeylessDowngrade => (
                "Password Vault: SECURITY KEYS REMOVED",
                "Security keys removed: the account is now keyless.",
                High,
            ),
            Self::AndroidStatusStale => (
                "Password Vault: Android status list stale",
                "Google's Android attestation status list hasn't been refreshed for 7 days.",
                Normal,
            ),
            Self::BackupOverdue => (
                "Password Vault: backup overdue",
                "The vault's data hasn't been backed up for over 36 hours.",
                High,
            ),
            Self::AuditChainBroken => (
                "Password Vault: audit log altered",
                "The audit log's hash chain is broken: rows were edited or removed outside the server.",
                High,
            ),
        }
    }
}

/// A client-chosen name made safe for a message: core's `clean_display_text` (D96: controls, bidi
/// overrides and other invisible format characters removed, a line break becomes a space; D100
/// Q1), at most 64 characters.
pub fn clean_name(s: &str) -> String {
    let mut out: String = pvault_core::text::clean_display_text(s)
        .chars()
        .take(NAME_MAX)
        .collect();
    if out.trim().is_empty() {
        out = "(unnamed)".into();
    }
    out
}

/// `YYYY-MM-DD HH:MM UTC` for ms since the epoch.
pub fn format_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60
    )
}

/// `(title, message, priority)` of an alert. `note` is one extra line the server itself formats
/// (a time, a key nickname run through [`clean_name`]); never client text as is, never a secret.
pub fn render(
    alert: Alert,
    device_name: Option<&str>,
    node_name: Option<&str>,
    note: Option<&str>,
    at: i64,
) -> (String, String, Priority) {
    let (title, line, priority) = alert.template();
    let mut msg = String::from(line);
    if let Some(n) = note {
        msg.push('\n');
        msg.extend(
            n.chars()
                .filter(|&c| !pvault_core::text::is_unsafe_display_char(c))
                .take(MESSAGE_MAX / 4),
        );
    }
    if let Some(d) = device_name {
        msg.push_str("\nDevice: ");
        msg.push_str(&clean_name(d));
    }
    if let Some(n) = node_name {
        msg.push_str("\nFrom: ");
        msg.push_str(&clean_name(n));
    }
    msg.push_str("\nTime: ");
    msg.push_str(&format_utc(at));
    (title.to_owned(), msg, priority)
}

/// Queues `alert` (in the caller's transaction, so it is sent only if the event commits). Every
/// Pushover message goes through here or [`enqueue_alert_note`] (api.md §7.2: fixed templates).
pub fn enqueue_alert(
    conn: &Connection,
    now: i64,
    alert: Alert,
    device_name: Option<&str>,
    node_name: Option<&str>,
) -> ApiResult<i64> {
    enqueue_alert_note(conn, now, alert, device_name, node_name, None)
}

/// [`enqueue_alert`] with one extra server-formatted line (see [`render`]).
pub fn enqueue_alert_note(
    conn: &Connection,
    now: i64,
    alert: Alert,
    device_name: Option<&str>,
    node_name: Option<&str>,
    note: Option<&str>,
) -> ApiResult<i64> {
    let (title, msg, mut priority) = render(alert, device_name, node_name, note, now);
    // install-policy §3.8 options 28/28a: per-event off / priority; channel `none` sends nothing.
    // The always-on events can't be configured off (checked at load) unless the channel is `none`.
    match crate::policy::runtime::alert_setting(alert.event_name()) {
        Some(crate::policy::EventSetting::Off) => return Ok(0),
        Some(crate::policy::EventSetting::Normal) => priority = Priority::Normal,
        Some(crate::policy::EventSetting::High) => priority = Priority::High,
        None => {}
    }
    outbox::enqueue(conn, now, priority, &title, &msg)
}

// --- credentials ------------------------------------------------------------------------------------

/// Pushover credentials (application token + user key).
pub struct Credentials {
    token: Zeroizing<String>,
    user: Zeroizing<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}

fn valid_key(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Parses the credential file strictly: the format of the server's `/etc/pushover.env`, mounted verbatim
/// (`/run/secrets/pushover`). Allowed: blank lines, `#` comment lines, and exactly one
/// `PUSHOVER_TOKEN=<value>` and one `PUSHOVER_USER=<value>` line (no spaces around `=`, no quotes, no
/// `export`), values 1–64 ASCII letters/digits; CRLF and a trailing newline are fine. Anything else (an
/// unknown key, a duplicate, a malformed line) → `None`. The reason is never reported or logged: it
/// could only be about the secret.
pub fn parse_credentials(text: &str) -> Option<Credentials> {
    let mut token: Option<Zeroizing<String>> = None;
    let mut user: Option<Zeroizing<String>> = None;
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        if !valid_key(v) {
            return None;
        }
        let slot = match k {
            "PUSHOVER_TOKEN" => &mut token,
            "PUSHOVER_USER" => &mut user,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(Zeroizing::new(v.to_owned()));
    }
    Some(Credentials {
        token: token?,
        user: user?,
    })
}

fn read_credentials(path: &Path) -> Option<Credentials> {
    let text = Zeroizing::new(std::fs::read_to_string(path).ok()?);
    parse_credentials(&text)
}

// --- sender -----------------------------------------------------------------------------------------

/// Delay before the next attempt after `attempts` failed ones (≥ 1).
pub fn backoff_ms(attempts: i64) -> i64 {
    let exp = u32::try_from((attempts - 1).max(0))
        .unwrap_or(u32::MAX)
        .min(16);
    (BACKOFF_BASE_MS << exp).min(BACKOFF_MAX_MS)
}

struct Due {
    id: i64,
    created_at: i64,
    priority: i64,
    title: String,
    message: String,
}

fn due(conn: &Connection, now: i64) -> ApiResult<Vec<Due>> {
    let mut st = conn.prepare(
        "SELECT id, created_at, priority, title, message FROM push_outbox
         WHERE sent_at IS NULL AND next_attempt_at <= ?1 ORDER BY id LIMIT ?2",
    )?;
    let rows = st
        .query_map(params![now, BATCH], |r| {
            Ok(Due {
                id: r.get(0)?,
                created_at: r.get(1)?,
                priority: r.get(2)?,
                title: r.get(3)?,
                message: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn truncate(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

fn form(creds: &Credentials, row: &Due) -> String {
    let mut b = String::with_capacity(256 + row.message.len() * 3);
    let mut pair = |k: &str, v: &str| {
        if !b.is_empty() {
            b.push('&');
        }
        b.push_str(k);
        b.push('=');
        form_encode(&mut b, v);
    };
    pair("token", &creds.token);
    pair("user", &creds.user);
    pair("title", truncate(&row.title, TITLE_MAX));
    pair("message", truncate(&row.message, MESSAGE_MAX));
    let priority = row.priority.clamp(-2, 2);
    pair("priority", &priority.to_string());
    if priority == 2 {
        // Emergency priority needs retry/expire (Pushover API).
        pair("retry", "300");
        pair("expire", "3600");
    }
    pair("timestamp", &(row.created_at / 1000).to_string());
    b
}

async fn send_one(
    client: &outbound::HttpClient,
    url: &http::Uri,
    creds: &Credentials,
    row: &Due,
) -> Result<(), &'static str> {
    let body = Zeroizing::new(form(creds, row));
    let req = Request::builder()
        .method(Method::POST)
        .uri(url.clone())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::USER_AGENT, "pvault-server")
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .map_err(|_| "request")?;
    let (status, resp) = outbound::fetch(client, req, PUSHOVER_TIMEOUT, 64 << 10)
        .await
        .map_err(|e| e.as_str())?;
    if status != StatusCode::OK {
        return Err(if status.is_client_error() {
            "rejected"
        } else {
            "status"
        });
    }
    let ok = serde_json::from_slice::<serde_json::Value>(&resp)
        .ok()
        .and_then(|v| v.get("status").and_then(serde_json::Value::as_i64))
        == Some(1);
    if ok { Ok(()) } else { Err("response") }
}

/// One run of the sender (the job body; tests call it directly).
pub async fn send_pending(state: AppState) {
    let Some(path) = state.config.outbound.pushover_credentials.clone() else {
        return;
    };
    let now = state.now();
    let rows = match state.db.read(move |c| due(c, now)).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(code = e.code, "push outbox unreadable");
            return;
        }
    };
    if rows.is_empty() {
        return;
    }
    let creds = match tokio::task::spawn_blocking(move || read_credentials(&path)).await {
        Ok(Some(c)) => c,
        _ => {
            tracing::warn!("Pushover credentials missing or malformed; alerts stay queued");
            return;
        }
    };
    let Ok(url) = state.config.outbound.pushover_url.parse::<http::Uri>() else {
        tracing::error!("outbound.pushover_url is not a URL; alerts stay queued");
        return;
    };
    let client = outbound::client();
    for row in rows {
        let result = send_one(&client, &url, &creds, &row).await;
        let id = row.id;
        let at = state.now();
        let r = match result {
            Ok(()) => state.db.write(move |c| outbox::mark_sent(c, id, at)).await,
            Err(kind) => {
                tracing::warn!(kind, id, "Pushover send failed; will retry");
                state
                    .db
                    .write(move |c| {
                        let attempts: i64 = c.query_row(
                            "UPDATE push_outbox SET attempts = attempts + 1 WHERE id = ?1
                             RETURNING attempts",
                            [id],
                            |r| r.get(0),
                        )?;
                        c.execute(
                            "UPDATE push_outbox SET next_attempt_at = ?2 WHERE id = ?1",
                            params![id, at + backoff_ms(attempts)],
                        )?;
                        Ok(())
                    })
                    .await
            }
        };
        if let Err(e) = r {
            tracing::warn!(code = e.code, "push outbox update failed");
        }
    }
}

/// Deletes sent rows older than [`SENT_RETENTION_MS`].
pub async fn prune_sent(state: AppState) {
    let cutoff = state.now() - SENT_RETENTION_MS;
    let r = state
        .db
        .write(move |c| {
            c.execute(
                "DELETE FROM push_outbox WHERE sent_at IS NOT NULL AND sent_at < ?1",
                [cutoff],
            )?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        tracing::warn!(code = e.code, "push outbox pruning failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(1_800_000_000_000), "2027-01-15 08:00 UTC");
        assert_eq!(format_utc(951_782_400_000), "2000-02-29 00:00 UTC");
    }

    #[test]
    fn credentials() {
        let c = parse_credentials("PUSHOVER_TOKEN=abc123\nPUSHOVER_USER=u5er\n").unwrap();
        assert_eq!(c.token.as_str(), "abc123");
        assert_eq!(c.user.as_str(), "u5er");
        assert_eq!(format!("{c:?}"), "Credentials(<redacted>)");
        // Comments, blank lines, CRLF, no trailing newline.
        let c = parse_credentials(
            "# pushover\r\n\r\nPUSHOVER_USER=u5er\r\n  # x\nPUSHOVER_TOKEN=abc123",
        )
        .unwrap();
        assert_eq!(c.token.as_str(), "abc123");
        for bad in [
            "",
            "PUSHOVER_TOKEN=abc\n",
            "PUSHOVER_USER=abc\n",
            "PUSHOVER_TOKEN=a b\nPUSHOVER_USER=u\n",
            "PUSHOVER_TOKEN=\nPUSHOVER_USER=u\n",
            "PUSHOVER_TOKEN=\"abc\"\nPUSHOVER_USER=u\n",
            "export PUSHOVER_TOKEN=abc\nPUSHOVER_USER=u\n",
            "PUSHOVER_TOKEN = abc\nPUSHOVER_USER=u\n",
            "PUSHOVER_TOKEN=abc\nPUSHOVER_TOKEN=def\nPUSHOVER_USER=u\n",
            "PUSHOVER_TOKEN=abc\nPUSHOVER_USER=u\nOTHER=x\n",
            "PUSHOVER_TOKEN=abc\nPUSHOVER_USER=u\ngarbage\n",
        ] {
            assert!(parse_credentials(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn backoff() {
        assert_eq!(backoff_ms(1), 30_000);
        assert_eq!(backoff_ms(2), 60_000);
        assert_eq!(backoff_ms(8), 3_600_000);
        assert_eq!(backoff_ms(1000), 3_600_000);
    }

    #[test]
    fn names_are_cleaned() {
        let (_, m, p) = render(
            Alert::RecoveryStarted,
            Some("ph\none\u{7}"),
            Some("iphone"),
            None,
            0,
        );
        assert_eq!(p, Priority::High);
        assert!(m.contains("Device: ph one\n"), "{m}");
        assert!(m.contains("From: iphone"));
        assert!(clean_name(&"x".repeat(500)).len() == 64);
        // D100 Q1: format characters (a right-to-left override, a zero-width space) go too.
        assert_eq!(clean_name("beta\u{200B}\u{202E}device"), "betadevice");
        assert_eq!(clean_name("\u{202E}\u{200B}"), "(unnamed)");
    }
}
