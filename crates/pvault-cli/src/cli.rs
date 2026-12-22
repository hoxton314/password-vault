//! Command-line arguments (clap derive). No secret is ever an argument: they come from a no-echo
//! prompt or from stdin.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Shown at the end of `pvault --help`.
pub const EXIT_CODES_HELP: &str = "\
Exit codes:
  0  success
  1  other failure
  2  bad arguments or input
  3  pvault-daemon is not running (systemctl --user start pvault-daemon)
  4  the vault is locked (pvault unlock)
  5  no such item / field / vault / device / key, or the name matches several
  6  cancelled, denied, or a prompt timed out
  7  wrong master password, PIN or recovery kit (rescue: or a damaged copy)
  8  the item changed on another device; nothing was saved (or keyring import left conflicts)
  9  the server can't be reached or refused
 10  not supported by this daemon yet

Secrets are never printed to a terminal unless you pass --reveal; `get` copies instead.
--json output never holds a secret, except from `get`.";

/// Password Vault on the command line. Talks to pvault-daemon.
#[derive(Debug, Parser)]
#[command(name = "pvault", version, after_long_help = EXIT_CODES_HELP)]
pub struct Cli {
    /// Machine-readable output.
    #[arg(long, global = true)]
    pub json: bool,
    /// The daemon's socket (default `$XDG_RUNTIME_DIR/pvault/daemon.sock`).
    #[arg(long, global = true, hide = true, value_name = "PATH")]
    pub socket: Option<PathBuf>,
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// Commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show whether the vault is locked.
    Status,
    /// Unlock with the master password (asked without echo), or the TPM PIN with --quick.
    Unlock {
        /// Quick unlock with the PIN.
        #[arg(long)]
        quick: bool,
        /// Read the master password from stdin.
        #[arg(long, conflicts_with = "quick")]
        password_stdin: bool,
    },
    /// Lock the vault now.
    Lock,
    /// Sync with the server now.
    Sync,
    /// List vaults.
    Vaults,
    /// List items (no secrets).
    Ls {
        /// Only this vault (name or id).
        #[arg(long)]
        vault: Option<String>,
        /// Include the trash.
        #[arg(long)]
        trash: bool,
        /// Search text.
        query: Option<String>,
    },
    /// Show an item without its secrets.
    Show(ItemRef),
    /// Get a field's value (default: the password). Copies it when stdout is a terminal.
    Get {
        #[command(flatten)]
        item: ItemRef,
        /// Field id, label or kind.
        field: Option<String>,
        /// Print it even to a terminal.
        #[arg(long)]
        reveal: bool,
        /// No newline after the value.
        #[arg(short = 'n', long)]
        no_newline: bool,
    },
    /// Copy a field's value (default: the password); cleared after 30 s.
    Copy {
        #[command(flatten)]
        item: ItemRef,
        /// Field id, label or kind.
        field: Option<String>,
    },
    /// Show the current one-time code.
    Otp {
        #[command(flatten)]
        item: ItemRef,
        /// Copy it instead of printing.
        #[arg(long)]
        copy: bool,
    },
    /// Add an item.
    #[command(subcommand)]
    Add(AddCommand),
    /// Change an item.
    Edit(EditArgs),
    /// Move an item to the trash.
    Rm {
        #[command(flatten)]
        item: ItemRef,
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Generate a password (or a passphrase with --words).
    Generate(GenerateArgs),
    /// Import a CSV export of another password manager or browser.
    ///
    /// When another app unlocked the vault (this command isn't the connection that unlocked it),
    /// the daemon asks for a security key touch before it compares the file with the vault: the
    /// plan shows which rows match a stored password.
    Import(ImportArgs),
    /// List this account's devices, revoke or rename one, or move this device's key to the TPM.
    #[command(alias = "device")]
    Devices {
        /// What to do.
        #[command(subcommand)]
        action: Option<DevicesCommand>,
    },
    /// List the registered security keys, or add / remove one.
    Keys {
        /// What to do.
        #[command(subcommand)]
        action: Option<KeysCommand>,
    },
    /// Create the account (guided: setup token, master password, two security keys, recovery kit).
    Signup {
        /// Username.
        username: Option<String>,
        /// Also save the recovery kit to this new file (mode 0600). Print it and delete the file.
        #[arg(long, value_name = "FILE")]
        kit_file: Option<PathBuf>,
        /// Make a software device key although this computer has a TPM your user can't open
        /// (not in group `tss`). Without it that case is refused with the fix. No quick unlock
        /// until `pvault device upgrade-key`.
        #[arg(long)]
        software_key: bool,
        /// A keyless account: no security keys; account changes are delayed and new devices are
        /// approved by a typed code. Only when this build and the server allow it.
        #[arg(long, conflicts_with = "software_key", hide = !KEYLESS_BUILD)]
        keyless: bool,
        /// This device's name (default: the host name).
        #[arg(long)]
        device_name: Option<String>,
    },
    /// Join this device to an existing account (master password + a security key).
    Enrol {
        /// Username.
        username: Option<String>,
        /// This device's name (default: the host name).
        #[arg(long)]
        device_name: Option<String>,
        /// Make a software device key although this computer has a TPM your user can't open
        /// (not in group `tss`). Without it that case is refused with the fix. No quick unlock
        /// until `pvault device upgrade-key`.
        #[arg(long)]
        software_key: bool,
    },
    /// Show the account head fingerprint (compare it across devices to detect a fork).
    Fingerprint,
    /// The Secret Service keyring (this device's Keyring vault plus the shared one, D73).
    Keyring {
        /// What to do.
        #[command(subcommand)]
        action: KeyringCommand,
    },
    /// Sign this device out: it revokes itself on the server and wipes its local data (D54).
    Signout {
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Recover the account with the recovery kit (24 h wait), or cancel a recovery.
    Recovery {
        /// What to do.
        #[command(subcommand)]
        action: RecoveryCommand,
    },
    /// Show or change the lock settings. Weaker settings ask for the master password.
    Settings {
        /// What to do (default: show).
        #[command(subcommand)]
        action: Option<SettingsCommand>,
    },
    /// Turn quick unlock (TPM + PIN) on or off.
    #[command(name = "quick-unlock")]
    QuickUnlock {
        /// What to do.
        #[command(subcommand)]
        action: QuickUnlockCommand,
    },
    /// Rotate keys (crypto §9): new vault keys, or new account keys and a new recovery kit. Asks
    /// for the master password (twice: to make this run the owner, then to confirm) and a
    /// security-key touch.
    Rotate {
        /// What to rotate.
        #[command(subcommand)]
        action: RotateCommand,
    },
    /// Pastes between your devices (D72): send text, a file or the clipboard; list, show, copy.
    Paste {
        /// What to do.
        #[command(subcommand)]
        action: PasteCommand,
    },
    /// The account's security: mode, banners, and the signed account policy.
    Account {
        /// What to do.
        #[command(subcommand)]
        action: AccountCommand,
    },
    /// Sign-ins waiting for an approval (new devices, the web viewer) on a keyless account; approve
    /// one by typing the code its screen shows, or deny it.
    Approvals {
        /// What to do (default: list).
        #[command(subcommand)]
        action: Option<ApprovalsCommand>,
    },
    /// Delayed account changes (keyless accounts): list, cancel, or finish one this device started.
    Actions {
        /// Also the ones that ended.
        #[arg(long)]
        all: bool,
        /// What to do (default: list).
        #[command(subcommand)]
        action: Option<ActionsCommand>,
    },
    /// This device's PIN: on Linux one PIN for quick unlock and approvals (its TPM approval key,
    /// keyless accounts; crypto §26.5.1). `approval-pin` is the old name.
    #[command(name = "pin", alias = "approval-pin")]
    ApprovalPin {
        /// What to do.
        #[command(subcommand)]
        action: ApprovalPinCommand,
    },
    /// The encrypted copy of the vault this computer keeps by itself, for `rescue`.
    RescueCopy {
        /// What to do (default: status).
        #[command(subcommand)]
        action: Option<RescueCopyCommand>,
    },
    /// Read a copy of the vault while the server is away (read-only; works without the daemon).
    ///
    /// Opens the copy with the master password it was made under, or with the recovery kit, and
    /// starts a small prompt: list, show, copy, one-time codes. Everything stays in memory and
    /// nothing in the vault changes. An encrypted copy (.age) also needs --identity: the file with
    /// the offline age key, or a YubiKey's identity file.
    Rescue(RescueArgs),
    /// Internal: clears the clipboard later (see `copy`).
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard {
        /// Seconds to wait.
        seconds: u32,
    },
}

/// `rescue-copy` (D119, docs/spec/rescue.md §7).
#[derive(Debug, Subcommand)]
pub enum RescueCopyCommand {
    /// Whether the copy is kept, when it was made and what opens it.
    Status,
    /// Keep a copy, or change what opens it. Asks for the master password.
    ///
    /// The daemon then writes a new one after every change, while the vault is unlocked. It needs the
    /// `age` program. Give a YubiKey, the offline backup key, or both: any one of them opens the copy
    /// (together with the master password or the recovery kit).
    On {
        /// A YubiKey's identity file, from `age-plugin-yubikey --identity` (`-`: standard input).
        #[arg(long, value_name = "FILE")]
        yubikey: Option<PathBuf>,
        /// An age recipient (public key, age1…). Repeat for several.
        #[arg(long, value_name = "AGE1…")]
        recipient: Vec<String>,
    },
    /// Stop keeping it and delete it.
    Off,
    /// Write a new one now.
    Now,
}

/// `rescue` (D119, docs/spec/rescue.md).
#[derive(Debug, Args)]
pub struct RescueArgs {
    /// The copy: a server backup (.tar.zst.age, the same decrypted, a snapshot directory, or
    /// pvault.db), or a computer's own copy. Without it: this computer's own copy.
    pub path: Option<PathBuf>,
    /// The age identity file that opens an encrypted copy.
    #[arg(long, short = 'i', value_name = "FILE")]
    pub identity: Option<PathBuf>,
    /// Open it with the recovery kit instead of the master password.
    #[arg(long)]
    pub kit: bool,
    /// The account, if the copy has several.
    #[arg(long, value_name = "NAME")]
    pub user: Option<String>,
}

/// `rotate` (crypto §9, api.md §4.15).
#[derive(Debug, Subcommand)]
pub enum RotateCommand {
    /// New keys for every vault. Light (default): a new vault key, item keys re-wrapped (hygiene).
    /// --full: also a new key for every item (after a suspected exposure); --attachments also
    /// re-encrypts every file (slow).
    Vaults {
        /// New item keys too.
        #[arg(long)]
        full: bool,
        /// Re-encrypt attachments too (needs --full).
        #[arg(long, requires = "full")]
        attachments: bool,
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// New account keys and a new recovery kit (the old kit stops working); with --vault-keys the
    /// vault keys rotate in the same commit (full-with-attachments = the full compromise
    /// response's key step).
    Account {
        /// What happens to the vault keys.
        #[arg(long, value_enum, default_value_t = VaultKeysArg::Keep)]
        vault_keys: VaultKeysArg,
        /// Also save the new recovery kit to this new file (mode 0600). Print it and delete the file.
        #[arg(long, value_name = "FILE")]
        kit_file: Option<PathBuf>,
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Re-encrypt the attachments of items a full rotation left under their old keys ("Retry
    /// these", crypto §24 G11). The rotation prints the items as VAULT_ID/ITEM_ID.
    RetryAttachments {
        /// The items, as VAULT_ID/ITEM_ID.
        #[arg(required = true, value_name = "VAULT_ID/ITEM_ID")]
        items: Vec<String>,
    },
}

/// `rotate account --vault-keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VaultKeysArg {
    /// Vault keys stay.
    Keep,
    /// New vault keys, item keys re-wrapped.
    Light,
    /// New vault and item keys.
    Full,
    /// New vault, item and attachment keys.
    FullWithAttachments,
}

/// `paste` (paste.md §8.2). A paste is named by its id or a unique start of it (4+ characters).
#[derive(Debug, Subcommand)]
pub enum PasteCommand {
    /// Send a paste: TEXT, `-` (stdin), `--file PATH` or `--clipboard`.
    Send(PasteSend),
    /// List the pastes (Secret ones masked); the newest 20 unless --all.
    Ls {
        /// Every paste.
        #[arg(long)]
        all: bool,
    },
    /// Print a text paste. A Secret paste needs --reveal.
    Show {
        /// Paste id (or a unique start of it).
        id: String,
        /// Print a Secret paste.
        #[arg(long)]
        reveal: bool,
    },
    /// Copy a paste (text or image) to the clipboard; a Secret one is cleared after 30 s.
    Copy {
        /// Paste id.
        id: String,
    },
    /// Take a one-time paste (it disappears from your other devices), then print it like `show`.
    Take {
        /// Paste id.
        id: String,
        /// Print it even when it is Secret.
        #[arg(long)]
        reveal: bool,
    },
    /// Save a file paste to PATH (a new file).
    Save {
        /// Paste id.
        id: String,
        /// Where (must not exist).
        path: PathBuf,
    },
    /// Pin a paste (listed first).
    Pin {
        /// Paste id.
        id: String,
    },
    /// Unpin a paste.
    Unpin {
        /// Paste id.
        id: String,
    },
    /// Keep a paste forever (never expires).
    Keep {
        /// Paste id.
        id: String,
    },
    /// Let a paste expire after a lifetime from now.
    Expire {
        /// Paste id.
        id: String,
        /// 10m, 1h, 1d, 7d, 30d or never.
        lifetime: String,
    },
    /// Delete pastes everywhere.
    Rm {
        /// Paste ids.
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// Clipboard sync: on, off, or pause for a while (`pause 1h`).
    Sync {
        /// `on`, `off` or `pause`.
        mode: PasteSyncMode,
        /// With `pause`: how long (`90s`, `30m`, `1h`, `1d`; at most a day).
        duration: Option<String>,
    },
}

/// `paste sync` modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PasteSyncMode {
    /// Turn clipboard sync on (asks for the master password from a connection that didn't unlock).
    On,
    /// Turn it off.
    Off,
    /// Pause it.
    Pause,
}

/// `paste send`.
///
/// A text that equals a secret stored in the vault is marked Secret automatically only when this
/// command's connection unlocked the vault. A shell that is not the owner connection (the vault was
/// unlocked in the app) gets no such check: pass --secret yourself for a secret.
#[derive(Debug, Args)]
pub struct PasteSend {
    /// The text, or `-` to read it from stdin.
    #[arg(conflicts_with_all = ["file", "clipboard"])]
    pub text: Option<String>,
    /// Send this file.
    #[arg(long, value_name = "PATH", conflicts_with = "clipboard")]
    pub file: Option<PathBuf>,
    /// Send the clipboard (text, else an image), read by the daemon. Shows a toast when sent.
    #[arg(long)]
    pub clipboard: bool,
    /// Only to this device (name or id); default: all your devices.
    #[arg(long, value_name = "DEVICE")]
    pub to: Option<String>,
    /// Lifetime: 10m, 1h, 1d, 7d, 30d or never (default 7d; 10m for --secret).
    #[arg(long, value_name = "LIFETIME")]
    pub expire: Option<String>,
    /// One-time: deleted when the first device takes it.
    #[arg(long)]
    pub once: bool,
    /// Secret: masked, never previewed, cleared 30 s after a copy (default: one-time, 10 min).
    /// A text that equals a vault secret is marked Secret automatically only when this command's
    /// connection unlocked the vault; from a shell that is not the owner connection (the vault was
    /// unlocked in the app) nothing is compared with the vault, so pass --secret yourself.
    #[arg(long)]
    pub secret: bool,
    /// Pin it.
    #[arg(long)]
    pub pin: bool,
    /// A label.
    #[arg(long, value_name = "TITLE")]
    pub title: Option<String>,
}

/// Which item.
#[derive(Debug, Args)]
pub struct ItemRef {
    /// Item id, or its title (or a search that finds exactly one).
    pub item: String,
    /// Look only in this vault (name or id).
    #[arg(long)]
    pub vault: Option<String>,
}

/// `add`.
#[derive(Debug, Subcommand)]
pub enum AddCommand {
    /// A login. The password is asked without echo (twice) unless you choose otherwise.
    Login(AddLogin),
    /// A secure note. The text is read from stdin.
    Note(AddNote),
}

/// Where a new or changed password comes from.
#[derive(Debug, Args, Default)]
#[group(multiple = false)]
pub struct PasswordSource {
    /// Read the password from stdin.
    #[arg(long)]
    pub password_stdin: bool,
    /// Generate one (default generator settings).
    #[arg(long)]
    pub generate: bool,
}

/// `add login`.
#[derive(Debug, Args)]
pub struct AddLogin {
    /// Title.
    pub title: String,
    /// Username.
    #[arg(long, short = 'u')]
    pub username: Option<String>,
    /// Website (repeatable).
    #[arg(long = "url")]
    pub urls: Vec<String>,
    /// Vault (name or id; needed when there are several).
    #[arg(long)]
    pub vault: Option<String>,
    /// Mark as favourite.
    #[arg(long)]
    pub favorite: bool,
    /// Also ask for an `otpauth://` URI (without echo).
    #[arg(long)]
    pub otp: bool,
    /// No password.
    #[arg(long, conflicts_with_all = ["password_stdin", "generate"])]
    pub no_password: bool,
    #[command(flatten)]
    pub password: PasswordSource,
}

/// `add note`.
#[derive(Debug, Args)]
pub struct AddNote {
    /// Title.
    pub title: String,
    /// Vault (name or id; needed when there are several).
    #[arg(long)]
    pub vault: Option<String>,
    /// Mark as favourite.
    #[arg(long)]
    pub favorite: bool,
}

/// `edit`.
#[derive(Debug, Args)]
pub struct EditArgs {
    #[command(flatten)]
    pub item: ItemRef,
    /// New title.
    #[arg(long)]
    pub title: Option<String>,
    /// New username.
    #[arg(long, short = 'u')]
    pub username: Option<String>,
    /// Replace the websites (repeatable).
    #[arg(long = "url")]
    pub urls: Vec<String>,
    /// Remove every website.
    #[arg(long, conflicts_with = "urls")]
    pub clear_urls: bool,
    /// Ask for a new password (without echo, twice).
    #[arg(long, conflicts_with_all = ["password_stdin", "generate"])]
    pub password: bool,
    #[command(flatten)]
    pub password_source: PasswordSource,
    /// Replace a note's text with stdin.
    #[arg(long)]
    pub note_stdin: bool,
    /// Set or unset favourite.
    #[arg(long)]
    pub favorite: Option<bool>,
}

/// `generate`.
#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// A passphrase of this many words.
    #[arg(long, conflicts_with = "length")]
    pub words: Option<u32>,
    /// A password of this many characters.
    #[arg(long)]
    pub length: Option<u32>,
    /// No digits.
    #[arg(long)]
    pub no_digits: bool,
    /// No symbols.
    #[arg(long)]
    pub no_symbols: bool,
    /// Copy it instead of printing.
    #[arg(long)]
    pub copy: bool,
}

/// Import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ImportFormatArg {
    /// Any of the formats below, told from the file's header.
    Auto,
    /// Microsoft Edge or Chrome "Export passwords" CSV.
    Edge,
    /// Apple Passwords CSV.
    Apple,
    /// Bitwarden vault export, file format .csv (unencrypted).
    Bitwarden,
    /// 1Password 8 export, format CSV.
    #[value(name = "1password")]
    OnePassword,
    /// KeePassXC "Export → CSV File".
    #[value(name = "keepassxc")]
    KeePassXc,
    /// KeePass 2 export, format "KeePass CSV (1.x)".
    #[value(name = "keepass")]
    KeePass2,
    /// Firefox "Export Passwords" CSV.
    Firefox,
}

/// `import`.
#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Export format (`auto`: from the file's header).
    pub format: ImportFormatArg,
    /// The CSV file.
    pub file: PathBuf,
    /// Target vault (name or id; needed when there are several).
    #[arg(long)]
    pub vault: Option<String>,
    /// Entries to leave out (indexes from the preview, comma separated).
    #[arg(long, value_delimiter = ',')]
    pub skip: Vec<u32>,
    /// Apply without asking.
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Only show the plan.
    #[arg(long, conflicts_with = "yes")]
    pub dry_run: bool,
}

/// `devices …`.
#[derive(Debug, Subcommand)]
pub enum DevicesCommand {
    /// Revoke a device (it is signed out and can't sync again).
    Revoke {
        /// Device id.
        id: String,
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Rename a device.
    Rename {
        /// Device id.
        id: String,
        /// New name (1–64 characters).
        name: String,
    },
    /// Move this device's software key to the TPM, keeping the device (D74): its Keyring vault,
    /// settings and browser pairing stay. Needs a master-password unlock, the TPM (group `tss`)
    /// and a security key (PIN + touch). Quick unlock can be turned on afterwards.
    UpgradeKey {
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Show this computer's TPM endorsement key fingerprint (crypto §26.11). A TPM without an EK
    /// certificate can join a keyless account only after the server's admin allowlisted this key:
    /// compare the fingerprint with the admin's before they add it.
    EkFingerprint,
}

/// `recovery …` (api.md §4.12). Begin on the new device, wait 24 h, then claim there.
#[derive(Debug, Subcommand)]
pub enum RecoveryCommand {
    /// Show the open recovery of the account and the one this device started.
    Status,
    /// Start a recovery from this device. The kit is asked without echo.
    Begin {
        /// The account's username.
        username: String,
        /// The recovery kit generation printed on the kit.
        #[arg(long = "gen", value_name = "N")]
        recovery_gen: u32,
        /// This device's name (default: the host name).
        #[arg(long)]
        device_name: Option<String>,
        /// Read the kit from stdin instead of a prompt.
        #[arg(long)]
        kit_stdin: bool,
        /// Make a software device key although this computer has a TPM your user can't open
        /// (not in group `tss`). Without it that case is refused with the fix. No quick unlock
        /// until `pvault device upgrade-key`.
        #[arg(long)]
        software_key: bool,
    },
    /// After the wait: claim the recovery, check the account state shown, set a new master
    /// password and save the new recovery kit (the set-password and confirm-kit steps). One run:
    /// the daemon ties a claimed recovery to the command that claimed it.
    Claim {
        /// Leave the account keyless (no security keys) instead of asking for new keys. Asks for
        /// this device's PIN. Only when this build and the server allow it.
        #[arg(long, hide = !KEYLESS_BUILD)]
        keyless: bool,
    },
    /// Forget the recovery this device started (local only).
    Abandon {
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Cancel a recovery someone started against the account (from an enrolled, unlocked
    /// device; needs a security key touch).
    Cancel {
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// `settings …`.
#[derive(Debug, Subcommand)]
pub enum SettingsCommand {
    /// Show the lock settings.
    Show,
    /// Change lock settings; options left out stay as they are.
    Set(SettingsSet),
}

/// `settings set`.
#[derive(Debug, Args)]
pub struct SettingsSet {
    /// Lock after this many idle minutes (1–1440).
    #[arg(long)]
    pub idle_minutes: Option<u32>,
    /// Ask for the master password again after this many days (1–14).
    #[arg(long)]
    pub mp_max_age_days: Option<u32>,
    /// Lock when the screen locks.
    #[arg(long)]
    pub on_screen_lock: Option<bool>,
    /// Lock before suspend.
    #[arg(long)]
    pub on_suspend: Option<bool>,
    /// Clear a copied secret after this many seconds (5–600).
    #[arg(long)]
    pub clipboard_clear_seconds: Option<u32>,
}

/// `quick-unlock …`.
#[derive(Debug, Subcommand)]
pub enum QuickUnlockCommand {
    /// Set a PIN (asked twice without echo; on a device with an approval key, its PIN, asked
    /// once). Needs a master-password unlock first.
    Enable,
    /// Remove the quick-unlock data; the master password unlocks.
    Disable,
}

/// `keyring …`.
#[derive(Debug, Subcommand)]
pub enum KeyringCommand {
    /// Copy every item of the running gnome-keyring into the Keyring vault (run it before
    /// gnome-keyring's secrets component is turned off). Safe to re-run: identical items are skipped.
    Import {
        /// Only list the collections, counts and labels; write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// D73, one time, on the device the old "Keyring" vault belongs to (the desktop): make it this
    /// device's own Keyring vault. Lists its items by label first. Asks for the master password
    /// (or the PIN with --pin) and a security key touch.
    Claim {
        /// Only list the vault's items; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Don't ask before claiming.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Confirm with the quick-unlock PIN instead of the master password.
        #[arg(long)]
        pin: bool,
    },
    /// D73: move a keyring item to the shared Keyring vault, this device's own, or another
    /// device's (copy + trash). Master password (or --pin) and a security key touch.
    Move {
        #[command(flatten)]
        item: ItemRef,
        /// `shared`, `own`, or another device's name or id.
        #[arg(long)]
        to: String,
        /// Confirm with the quick-unlock PIN instead of the master password.
        #[arg(long)]
        pin: bool,
    },
    /// D73: move a keyring item to the shared Keyring vault (`move --to shared`).
    Share {
        #[command(flatten)]
        item: ItemRef,
        /// Confirm with the quick-unlock PIN instead of the master password.
        #[arg(long)]
        pin: bool,
    },
    /// D73: move a keyring item into this device's own Keyring vault (`move --to own`).
    Unshare {
        #[command(flatten)]
        item: ItemRef,
        /// Confirm with the quick-unlock PIN instead of the master password.
        #[arg(long)]
        pin: bool,
    },
}

/// `keys …`.
#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Register another security key (PIN, touch, fingerprint check).
    Add {
        /// Label, e.g. "YubiKey backup".
        label: String,
    },
    /// Remove a security key.
    Rm {
        /// Key id.
        id: String,
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Rename a security key.
    Rename {
        /// Key id.
        id: String,
        /// New label (1–64 characters).
        label: String,
    },
    /// Confirm the account's security keys into the signed key list (D88; one touch each).
    Confirm,
    /// Remove the last security key and make the account keyless (asks you to type `keyless`).
    /// Only when this build and the server allow it.
    #[command(hide = !KEYLESS_BUILD)]
    MakeKeyless {
        /// The last key's id.
        id: String,
    },
}

/// Whether this build allows keyless accounts (`PVAULT_POLICY_ALLOW_KEYLESS`, install-policy §3.1
/// option 1a). The keyless flags and commands are hidden otherwise, and refused when used.
pub const KEYLESS_BUILD: bool = pvault_core::policy::COMPILED.allow_keyless;

/// `account …`.
#[derive(Debug, Subcommand)]
pub enum AccountCommand {
    /// The account's mode, what needs attention (pending changes, waiting sign-ins, keys), and
    /// this device's approval key.
    Security,
    /// The signed account policy (install-policy §5): show it, or make values stricter.
    Policy {
        /// What to do.
        #[command(subcommand)]
        action: PolicyCommand,
    },
}

/// `account policy …`.
#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Each option: the build's value, the account record's, and what applies now.
    Show,
    /// Make options stricter, e.g. `idle_lock=10m mp_min_bits=90 paste=off`. Only stricter values
    /// are accepted. Asks for the master password.
    Set {
        /// `FIELD=VALUE` pairs. Durations take `30s`, `15m`, `1h` or `14d`.
        #[arg(required = true, value_name = "FIELD=VALUE")]
        assignments: Vec<String>,
    },
}

/// `approvals …`.
#[derive(Debug, Subcommand)]
pub enum ApprovalsCommand {
    /// Approve a waiting sign-in: type the code shown on that device (asked at a prompt).
    Approve {
        /// Approval id.
        id: String,
    },
    /// Deny a waiting sign-in.
    Deny {
        /// Approval id.
        id: String,
    },
}

/// `actions …`.
#[derive(Debug, Subcommand)]
pub enum ActionsCommand {
    /// Cancel a pending change (asks for this device's PIN or the master password).
    Cancel {
        /// Action id.
        id: String,
        /// Don't ask.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Finish a change this device started once it is ready; then run the operation again.
    Finish {
        /// Action id.
        id: String,
    },
}

/// `pin …`.
#[derive(Debug, Subcommand)]
pub enum ApprovalPinCommand {
    /// Make this device's approval key with a new PIN (asked twice without echo); on a keyless
    /// account it also turns quick unlock on with the same PIN.
    Set,
    /// Change this device's PIN (the current one, then the new one twice): quick unlock and
    /// approvals both use the new one.
    Change,
    /// Confirm this device's PIN with the server (a device set up before the PIN was pinned:
    /// approvals ask for the master password until then). The PIN is asked in the daemon's
    /// prompt; the device's keys are attested again.
    Confirm,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("pvault").chain(args.iter().copied()))
    }

    #[test]
    fn parses_paste_commands() {
        let c = parse(&[
            "paste", "send", "hello", "--to", "phone", "--expire", "1h", "--once", "--secret",
            "--pin", "--title", "T",
        ])
        .unwrap();
        let Command::Paste {
            action: PasteCommand::Send(s),
        } = c.command
        else {
            panic!()
        };
        assert_eq!(s.text.as_deref(), Some("hello"));
        assert!(s.once && s.secret && s.pin && !s.clipboard);
        assert_eq!(
            (s.to.as_deref(), s.expire.as_deref(), s.title.as_deref()),
            (Some("phone"), Some("1h"), Some("T"))
        );
        assert!(matches!(
            parse(&["paste", "send", "--clipboard"]).unwrap().command,
            Command::Paste {
                action: PasteCommand::Send(PasteSend {
                    clipboard: true,
                    ..
                })
            }
        ));
        assert!(parse(&["paste", "send", "x", "--clipboard"]).is_err());
        assert!(parse(&["paste", "send", "x", "--file", "/tmp/f"]).is_err());
        assert!(parse(&["paste", "send", "--file", "/tmp/f", "--clipboard"]).is_err());
        assert!(matches!(
            parse(&["paste", "show", "abcd", "--reveal"])
                .unwrap()
                .command,
            Command::Paste {
                action: PasteCommand::Show { reveal: true, .. }
            }
        ));
        assert!(matches!(
            parse(&["paste", "show", "abcd"]).unwrap().command,
            Command::Paste {
                action: PasteCommand::Show { reveal: false, .. }
            }
        ));
        assert!(matches!(
            parse(&["paste", "ls", "--all"]).unwrap().command,
            Command::Paste {
                action: PasteCommand::Ls { all: true }
            }
        ));
        assert!(matches!(
            parse(&["paste", "rm", "a1b2", "c3d4"]).unwrap().command,
            Command::Paste { action: PasteCommand::Rm { ids } } if ids.len() == 2
        ));
        assert!(parse(&["paste", "rm"]).is_err());
        assert!(matches!(
            parse(&["paste", "sync", "pause", "1h"]).unwrap().command,
            Command::Paste {
                action: PasteCommand::Sync {
                    mode: PasteSyncMode::Pause,
                    duration: Some(_)
                }
            }
        ));
        assert!(parse(&["paste", "sync", "maybe"]).is_err());
        for c in ["copy", "take", "pin", "unpin", "keep"] {
            assert!(parse(&["paste", c, "abcd"]).is_ok(), "{c}");
        }
        assert!(parse(&["paste", "expire", "abcd", "1h"]).is_ok());
        assert!(parse(&["paste", "save", "abcd", "/tmp/out"]).is_ok());
    }

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_commands() {
        assert!(matches!(
            parse(&["unlock", "--quick"]).unwrap().command,
            Command::Unlock { quick: true, .. }
        ));
        assert!(parse(&["unlock", "--quick", "--password-stdin"]).is_err());
        let c = parse(&["--json", "ls", "--vault", "Keyring", "git"]).unwrap();
        assert!(c.json);
        assert!(
            matches!(c.command, Command::Ls { vault: Some(v), query: Some(q), trash: false } if v == "Keyring" && q == "git")
        );
        assert!(matches!(
            parse(&["get", "github", "username", "--reveal", "-n"])
                .unwrap()
                .command,
            Command::Get {
                reveal: true,
                no_newline: true,
                field: Some(_),
                ..
            }
        ));
        assert!(matches!(
            parse(&["add", "login", "Forge", "-u", "me", "--url", "https://a.example", "--url", "https://b.example", "--generate"]).unwrap().command,
            Command::Add(AddCommand::Login(AddLogin { urls, password: PasswordSource { generate: true, .. }, .. })) if urls.len() == 2
        ));
        assert!(parse(&["add", "login", "X", "--generate", "--password-stdin"]).is_err());
        assert!(parse(&["add", "login", "X", "--no-password", "--generate"]).is_err());
        assert!(parse(&["edit", "X", "--password", "--generate"]).is_err());
        assert!(parse(&["edit", "X", "--url", "u", "--clear-urls"]).is_err());
        assert!(matches!(
            parse(&["generate", "--words", "6"]).unwrap().command,
            Command::Generate(GenerateArgs { words: Some(6), .. })
        ));
        assert!(parse(&["generate", "--words", "6", "--length", "20"]).is_err());
        assert!(matches!(
            parse(&["import", "edge", "/tmp/x.csv", "--skip", "1,4"]).unwrap().command,
            Command::Import(ImportArgs { format: ImportFormatArg::Edge, skip, .. }) if skip == vec![1, 4]
        ));
        for f in [
            "auto",
            "apple",
            "bitwarden",
            "1password",
            "keepassxc",
            "keepass",
            "firefox",
        ] {
            assert!(parse(&["import", f, "x.csv"]).is_ok(), "{f}");
        }
        assert!(parse(&["import", "lastpass", "x.csv"]).is_err());
        assert!(matches!(
            parse(&["devices", "revoke", "dev1", "-y"]).unwrap().command,
            Command::Devices {
                action: Some(DevicesCommand::Revoke { yes: true, .. })
            }
        ));
        assert!(matches!(
            parse(&["devices"]).unwrap().command,
            Command::Devices { action: None }
        ));
        assert!(matches!(
            parse(&["device", "upgrade-key"]).unwrap().command,
            Command::Devices {
                action: Some(DevicesCommand::UpgradeKey { yes: false })
            }
        ));
        assert!(matches!(
            parse(&["keys", "add", "YubiKey 2"]).unwrap().command,
            Command::Keys {
                action: Some(KeysCommand::Add { .. })
            }
        ));
        assert!(matches!(
            parse(&["keyring", "import", "--dry-run"]).unwrap().command,
            Command::Keyring {
                action: KeyringCommand::Import { dry_run: true }
            }
        ));
        assert!(matches!(
            parse(&["keyring", "import"]).unwrap().command,
            Command::Keyring {
                action: KeyringCommand::Import { dry_run: false }
            }
        ));
        assert!(parse(&["keyring"]).is_err());
        assert!(matches!(
            parse(&["devices", "rename", "d1", "Laptop"])
                .unwrap()
                .command,
            Command::Devices {
                action: Some(DevicesCommand::Rename { .. })
            }
        ));
        assert!(matches!(
            parse(&["keys", "rename", "k1", "Spare"]).unwrap().command,
            Command::Keys {
                action: Some(KeysCommand::Rename { .. })
            }
        ));
        assert!(matches!(
            parse(&["signout", "-y"]).unwrap().command,
            Command::Signout { yes: true }
        ));
        assert!(matches!(
            parse(&["recovery", "begin", "owner", "--gen", "2", "--kit-stdin"])
                .unwrap()
                .command,
            Command::Recovery {
                action: RecoveryCommand::Begin {
                    recovery_gen: 2,
                    kit_stdin: true,
                    ..
                }
            }
        ));
        assert!(
            parse(&["recovery", "begin", "owner"]).is_err(),
            "--gen is required"
        );
        assert!(parse(&["recovery"]).is_err());
        assert!(matches!(
            parse(&["settings"]).unwrap().command,
            Command::Settings { action: None }
        ));
        assert!(matches!(
            parse(&[
                "settings",
                "set",
                "--idle-minutes",
                "30",
                "--on-suspend",
                "false"
            ])
            .unwrap()
            .command,
            Command::Settings {
                action: Some(SettingsCommand::Set(SettingsSet {
                    idle_minutes: Some(30),
                    on_suspend: Some(false),
                    ..
                }))
            }
        ));
        assert!(matches!(
            parse(&["quick-unlock", "enable"]).unwrap().command,
            Command::QuickUnlock {
                action: QuickUnlockCommand::Enable
            }
        ));
        assert!(matches!(
            parse(&["__clear-clipboard", "30"]).unwrap().command,
            Command::ClearClipboard { seconds: 30 }
        ));
        let Command::Rescue(r) = parse(&["rescue", "copy.age", "-i", "key.txt", "--kit"])
            .unwrap()
            .command
        else {
            panic!("rescue")
        };
        assert!(r.kit && r.user.is_none() && r.identity.is_some());
    }

    #[test]
    fn no_secret_takes_an_argument() {
        // Every flag that names a secret is a bool switch (prompt / stdin), never a value.
        let cmd = Cli::command();
        fn walk(c: &clap::Command, path: &str) {
            for a in c.get_arguments() {
                let id = a.get_id().as_str();
                let secretish = ["password", "pin", "token", "kit", "secret", "otp"]
                    .iter()
                    .any(|s| id.contains(s));
                if secretish && id != "kit_file" {
                    assert!(
                        !a.get_action().takes_values(),
                        "{path} --{id} takes a value; secrets must not be argv"
                    );
                }
            }
            for s in c.get_subcommands() {
                walk(s, &format!("{path} {}", s.get_name()));
            }
        }
        walk(&cmd, "pvault");
    }
}
