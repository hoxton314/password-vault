//! One-time migration (owner decision, 2026-11-15: migrate everything): read every item of every
//! collection of the **running gnome-keyring** over the Secret Service API, as an ordinary client,
//! and write it into the Keyring vault with its label, attributes, content type and
//! created/modified times.
//!
//! It runs **before** the switch, while gnome-keyring still owns `org.freedesktop.secrets` (so our
//! own service is not running yet; see `docs/linux-keyring-switch.md`). The daemon calls
//! [`import_from_bus`] for IPC `Request::KeyringImport`.
//!
//! - Locked collections are unlocked through gnome-keyring's own prompt (its password dialog).
//! - `dry_run` reads collection labels, item counts and item labels only: no secret is fetched.
//! - Re-running is safe: an item with the same label and attributes as one already in the vault is
//!   **never overwritten** (P3B-18). Same secret: counted as unchanged. Different secret: left as
//!   it is, counted in `conflicts` with its label, so the owner decides. Two source items with
//!   the same label and attributes (in different collections) keep the first.
//! - The daemon's IPC handler (`bridge.rs`) first checks who owns the source name
//!   ([`identify_source`]: the owner's pid → exe must be `gnome-keyring-daemon`, a hint only),
//!   talks to that owner's unique name only, and asks for a YubiKey touch before a real import.
//! - gnome-keyring's `session` collection (in memory, emptied at logout) is listed but not copied.
//! - Nothing here logs or returns a secret.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use pvault_core::secret::SecretBytes;
use pvault_native::ipc::{KeyringImportCollection, KeyringImportReport};
use zbus::{Connection, ObjectPath, OwnedObjectPath};

use super::client::{self, PromptOutcome};
use super::store::{
    Attributes, ItemMeta, KeyringSecret, KeyringStore, NewItem, StoreError, TEXT_PLAIN,
    keyring_label,
};
use super::wire::{BUS_NAME, Secret};

/// Import settings.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// List only.
    pub dry_run: bool,
    /// The source's bus name (`org.freedesktop.secrets`).
    pub source: String,
    /// How long to wait for the user at gnome-keyring's unlock prompt.
    pub unlock_timeout: Duration,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            source: BUS_NAME.into(),
            unlock_timeout: Duration::from_secs(300),
        }
    }
}

/// Why the import stopped.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// Our vault must be unlocked to write.
    #[error("unlock the vault first")]
    VaultLocked,
    /// Nobody owns the source name.
    #[error("no Secret Service is running on the session bus (is gnome-keyring still running?)")]
    NoSource,
    /// The source is this daemon (the switch already happened).
    #[error("org.freedesktop.secrets is pvault itself; the import must run before the switch")]
    SourceIsUs,
    /// The source's owner is not gnome-keyring-daemon.
    #[error(
        "org.freedesktop.secrets is owned by {0}, not gnome-keyring-daemon; the import only reads \
         from gnome-keyring"
    )]
    NotGnomeKeyring(String),
    /// D-Bus.
    #[error("D-Bus: {0}")]
    Bus(#[from] zbus::Error),
    /// Writing to the vault.
    #[error("vault: {0}")]
    Store(#[from] StoreError),
}

fn is_session_collection(path: &str) -> bool {
    path.rsplit('/').next() == Some("session")
}

fn secs(v: u64) -> Option<u64> {
    (v != 0).then_some(v)
}

/// Whether the source name is owned by this very connection (our own service already runs on it).
async fn source_is_us(conn: &Connection, source: &str) -> bool {
    let Ok(dbus) = zbus::fdo::DBusProxy::new(conn).await else {
        return false;
    };
    let Ok(name) = zbus::names::BusName::try_from(source) else {
        return false;
    };
    match (dbus.get_name_owner(name).await, conn.unique_name()) {
        (Ok(owner), Some(me)) => owner.as_str() == me.as_str(),
        _ => false,
    }
}

/// Who owns the source name.
#[derive(Debug, Clone)]
pub struct ImportSource {
    /// The owner's unique bus name (the import then talks to this connection only).
    pub unique_name: String,
    /// Its pid.
    pub pid: Option<u32>,
    /// Its exe (cleaned for display).
    pub exe: Option<String>,
    /// Whether the exe's file name is `gnome-keyring-daemon`. A hint: same-uid code can run that
    /// binary itself, so the touch, not this, is the boundary.
    pub is_gnome_keyring: bool,
}

impl ImportSource {
    /// For a prompt: "gnome-keyring-daemon (/usr/bin/gnome-keyring-daemon, pid 1234)".
    pub fn describe(&self) -> String {
        let exe = self.exe.as_deref().unwrap_or("unknown executable");
        match self.pid {
            Some(pid) => format!("{exe} (pid {pid})"),
            None => exe.to_owned(),
        }
    }
}

/// Finds and identifies the owner of `source` (the Secret Service name).
pub async fn identify_source(conn: &Connection, source: &str) -> Result<ImportSource, ImportError> {
    if source_is_us(conn, source).await {
        return Err(ImportError::SourceIsUs);
    }
    let dbus = zbus::fdo::DBusProxy::new(conn).await?;
    let name = zbus::names::BusName::try_from(source.to_owned())?;
    let owner = match dbus.get_name_owner(name).await {
        Ok(o) => o.to_string(),
        Err(_) => return Err(ImportError::NoSource),
    };
    let our_uid = rustix::process::getuid().as_raw();
    let info = super::caller::identify(conn, &owner, our_uid, std::sync::Arc::default()).await?;
    if info.uid != Some(our_uid) {
        return Err(ImportError::NotGnomeKeyring(
            "a process of another user".into(),
        ));
    }
    let is_gnome_keyring = info
        .exe
        .as_deref()
        .and_then(|e| e.file_name())
        .is_some_and(|n| n == "gnome-keyring-daemon");
    Ok(ImportSource {
        unique_name: owner,
        pid: info.pid,
        exe: info.exe_path(),
        is_gnome_keyring,
    })
}

/// Fetches one item's secret, unlocking it through the source's prompt if it says it is locked.
async fn fetch_secret(
    conn: &Connection,
    opts: &ImportOptions,
    svc: &client::SecretServiceProxy<'_>,
    item: &client::SecretItemProxy<'_>,
    path: &OwnedObjectPath,
    session: &OwnedObjectPath,
) -> zbus::Result<Option<KeyringSecret>> {
    let first = item.get_secret(&session.as_ref()).await;
    let mut secret: Secret = match first {
        Ok(s) => s,
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.Secret.Error.IsLocked" =>
        {
            let (_, prompt) = svc.unlock(&[path.as_ref()]).await?;
            match client::run_prompt(conn, &opts.source, &prompt, opts.unlock_timeout).await? {
                PromptOutcome::NotNeeded | PromptOutcome::Completed(_) => {}
                PromptOutcome::Dismissed | PromptOutcome::TimedOut => return Ok(None),
            }
            item.get_secret(&session.as_ref()).await?
        }
        Err(e) => return Err(e),
    };
    if !secret.parameters.is_empty() {
        // A plain session never has parameters; refuse rather than store an encoded value.
        return Ok(None);
    }
    let content_type = if secret.content_type.is_empty() {
        TEXT_PLAIN.to_owned()
    } else {
        std::mem::take(&mut secret.content_type)
    };
    Ok(Some(KeyringSecret {
        value: SecretBytes::from_vec(std::mem::take(&mut secret.value)),
        content_type,
    }))
}

/// Copies the source's items into `store` (see the module docs).
pub async fn import_from_bus<S: KeyringStore>(
    conn: &Connection,
    store: &S,
    opts: &ImportOptions,
) -> Result<KeyringImportReport, ImportError> {
    if !opts.dry_run && !store.state().borrow().unlocked {
        return Err(ImportError::VaultLocked);
    }
    if source_is_us(conn, &opts.source).await {
        return Err(ImportError::SourceIsUs);
    }
    let svc = client::service(conn, &opts.source).await?;
    let collections = match svc.collections().await {
        Ok(c) => c,
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.DBus.Error.ServiceUnknown"
                || name.as_str() == "org.freedesktop.DBus.Error.NameHasNoOwner" =>
        {
            return Err(ImportError::NoSource);
        }
        Err(zbus::Error::FDO(e))
            if matches!(
                *e,
                zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_)
            ) =>
        {
            return Err(ImportError::NoSource);
        }
        Err(e) => return Err(e.into()),
    };

    let mut report = KeyringImportReport {
        dry_run: opts.dry_run,
        ..KeyringImportReport::default()
    };
    let session = if opts.dry_run {
        None
    } else {
        Some(client::open_plain_session(&svc).await?)
    };
    let mut existing: Vec<ItemMeta> = if opts.dry_run {
        Vec::new()
    } else {
        store.list_own().await?
    };
    let mut seen: HashSet<(String, BTreeMap<String, String>)> = HashSet::new();

    for col_path in collections {
        let col = client::collection(conn, &opts.source, col_path.clone()).await?;
        let mut entry = KeyringImportCollection {
            label: col.label().await.unwrap_or_default(),
            path: col_path.as_str().to_owned(),
            was_locked: col.locked().await.unwrap_or(false),
            ..KeyringImportCollection::default()
        };
        let items = col.items().await.unwrap_or_default();
        entry.items = u32::try_from(items.len()).unwrap_or(u32::MAX);
        if is_session_collection(col_path.as_str()) {
            entry.skipped = Some("in-memory session collection, emptied at logout".into());
            report.collections.push(entry);
            continue;
        }
        if entry.was_locked && !opts.dry_run {
            let (_, prompt) = svc.unlock(&[col_path.as_ref()]).await?;
            match client::run_prompt(conn, &opts.source, &prompt, opts.unlock_timeout).await? {
                PromptOutcome::NotNeeded | PromptOutcome::Completed(_) => {}
                PromptOutcome::Dismissed => {
                    entry.skipped = Some("unlock prompt dismissed".into());
                    report.collections.push(entry);
                    continue;
                }
                PromptOutcome::TimedOut => {
                    entry.skipped = Some("unlock prompt timed out".into());
                    report.collections.push(entry);
                    continue;
                }
            }
        }

        for item_path in items {
            let item = client::item(conn, &opts.source, item_path.clone()).await?;
            // The vault keeps titles NFC'd and at most 256 characters: compare and store that form,
            // so a re-run finds what an earlier run wrote.
            let label = keyring_label(&item.label().await.unwrap_or_default());
            entry.item_labels.push(label.clone());
            let Some(session) = &session else { continue };

            let attributes: Attributes = match item.attributes().await {
                Ok(a) => a.into_iter().collect(),
                Err(e) => {
                    tracing::warn!(error = %e, "keyring import: attributes unreadable");
                    report.failed += 1;
                    continue;
                }
            };
            if !seen.insert((label.clone(), attributes.clone())) {
                report.duplicates += 1;
                continue;
            }
            let created = secs(item.created().await.unwrap_or(0));
            let modified = secs(item.modified().await.unwrap_or(0));
            let secret = match fetch_secret(conn, opts, &svc, &item, &item_path, session).await {
                Ok(Some(s)) => s,
                Ok(None) => {
                    report.failed += 1;
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "keyring import: secret unreadable");
                    report.failed += 1;
                    continue;
                }
            };

            let same = existing
                .iter()
                .find(|m| keyring_label(&m.label) == label && m.attributes == attributes)
                .map(|m| m.id.clone());
            let result = match same {
                Some(id) => {
                    let old = store.get_secret(&id).await?;
                    if old.value.expose_secret() == secret.value.expose_secret()
                        && old.content_type == secret.content_type
                    {
                        report.unchanged += 1;
                    } else {
                        // Never overwrite an item the vault already has (P3B-18): the source
                        // may not be who it claims, and the vault's copy may be newer.
                        tracing::warn!(
                            label = %crate::ssh_agent::text::clean(&label, 80),
                            "keyring import: the vault already has this item with another secret; left unchanged"
                        );
                        report.conflicts += 1;
                        report
                            .conflict_labels
                            .push(pvault_native::ipc::text::clean(&label));
                    }
                    Ok(())
                }
                None => store
                    .create(NewItem {
                        label,
                        attributes,
                        secret,
                        created,
                        modified,
                    })
                    .await
                    .map(|meta| {
                        existing.push(meta);
                        report.created += 1;
                    }),
            };
            // D73 (§19.4): no own vault while the old one is unclaimed; nothing else can work.
            if let Err(StoreError::Unclaimed) = result {
                return Err(ImportError::Store(StoreError::Unclaimed));
            }
            if let Err(e) = result {
                tracing::warn!(error = %e, "keyring import: could not write an item");
                report.failed += 1;
            }
        }
        report.collections.push(entry);
    }

    if let Some(session) = session {
        let p: ObjectPath<'_> = session.as_ref();
        let _ = conn
            .call_method(
                Some(opts.source.as_str()),
                p,
                Some("org.freedesktop.Secret.Session"),
                "Close",
                &(),
            )
            .await;
    }
    tracing::info!(
        dry_run = report.dry_run,
        collections = report.collections.len(),
        created = report.created,
        updated = report.updated,
        unchanged = report.unchanged,
        duplicates = report.duplicates,
        conflicts = report.conflicts,
        failed = report.failed,
        "keyring import done"
    );
    Ok(report)
}
