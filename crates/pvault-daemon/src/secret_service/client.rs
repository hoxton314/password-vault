//! Client proxies for the Secret Service API: the keyring import talks to gnome-keyring with them,
//! and the tests talk to our own service.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::time::Duration;

use futures_core::Stream;
use zbus::proxy::CacheProperties;
use zbus::{Connection, ObjectPath, OwnedObjectPath, OwnedVariant, Variant, proxy};

use super::wire::{ALGO_PLAIN, NO_OBJECT, Secret};

/// `org.freedesktop.Secret.Service`.
#[proxy(
    interface = "org.freedesktop.Secret.Service",
    default_service = "org.freedesktop.secrets",
    default_path = "/org/freedesktop/secrets"
)]
pub trait SecretService {
    /// Opens a session.
    fn open_session(
        &self,
        algorithm: &str,
        input: &Variant<'_>,
    ) -> zbus::Result<(OwnedVariant, OwnedObjectPath)>;
    /// Creates (or returns the aliased) collection.
    fn create_collection(
        &self,
        properties: HashMap<&str, Variant<'_>>,
        alias: &str,
    ) -> zbus::Result<(OwnedObjectPath, OwnedObjectPath)>;
    /// Searches every collection.
    fn search_items(
        &self,
        attributes: HashMap<&str, &str>,
    ) -> zbus::Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)>;
    /// Unlocks objects.
    fn unlock(
        &self,
        objects: &[ObjectPath<'_>],
    ) -> zbus::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)>;
    /// Locks objects.
    fn lock(
        &self,
        objects: &[ObjectPath<'_>],
    ) -> zbus::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)>;
    /// Several secrets at once.
    fn get_secrets(
        &self,
        items: &[ObjectPath<'_>],
        session: &ObjectPath<'_>,
    ) -> zbus::Result<HashMap<OwnedObjectPath, Secret>>;
    /// Resolves an alias.
    fn read_alias(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
    /// Collections.
    #[zbus(property)]
    fn collections(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
}

/// `org.freedesktop.Secret.Collection`.
#[proxy(
    interface = "org.freedesktop.Secret.Collection",
    default_service = "org.freedesktop.secrets"
)]
pub trait SecretCollection {
    /// Searches this collection.
    fn search_items(&self, attributes: HashMap<&str, &str>) -> zbus::Result<Vec<OwnedObjectPath>>;
    /// Creates an item.
    fn create_item(
        &self,
        properties: HashMap<&str, Variant<'_>>,
        secret: &Secret,
        replace: bool,
    ) -> zbus::Result<(OwnedObjectPath, OwnedObjectPath)>;
    /// Deletes the collection.
    fn delete(&self) -> zbus::Result<OwnedObjectPath>;
    /// Items.
    #[zbus(property)]
    fn items(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
    /// Label.
    #[zbus(property)]
    fn label(&self) -> zbus::Result<String>;
    /// Locked (for this caller).
    #[zbus(property)]
    fn locked(&self) -> zbus::Result<bool>;
}

/// `org.freedesktop.Secret.Item`.
#[proxy(
    interface = "org.freedesktop.Secret.Item",
    default_service = "org.freedesktop.secrets"
)]
pub trait SecretItem {
    /// Deletes the item.
    fn delete(&self) -> zbus::Result<OwnedObjectPath>;
    /// The secret.
    fn get_secret(&self, session: &ObjectPath<'_>) -> zbus::Result<Secret>;
    /// Sets the secret.
    fn set_secret(&self, secret: &Secret) -> zbus::Result<()>;
    /// Locked (for this caller).
    #[zbus(property)]
    fn locked(&self) -> zbus::Result<bool>;
    /// Attributes.
    #[zbus(property)]
    fn attributes(&self) -> zbus::Result<HashMap<String, String>>;
    /// Label.
    #[zbus(property)]
    fn label(&self) -> zbus::Result<String>;
    /// Unix seconds.
    #[zbus(property)]
    fn created(&self) -> zbus::Result<u64>;
    /// Unix seconds.
    #[zbus(property)]
    fn modified(&self) -> zbus::Result<u64>;
}

/// `org.freedesktop.Secret.Prompt`.
#[proxy(
    interface = "org.freedesktop.Secret.Prompt",
    default_service = "org.freedesktop.secrets"
)]
pub trait SecretPrompt {
    /// Shows the prompt.
    fn prompt(&self, window_id: &str) -> zbus::Result<()>;
    /// Dismisses it.
    fn dismiss(&self) -> zbus::Result<()>;
    /// Done.
    #[zbus(signal)]
    fn completed(&self, dismissed: bool, result: OwnedVariant) -> zbus::Result<()>;
}

/// A collection proxy at `path`, properties not cached (they change per caller and state).
pub async fn collection<'a>(
    conn: &Connection,
    service: &'a str,
    path: OwnedObjectPath,
) -> zbus::Result<SecretCollectionProxy<'a>> {
    SecretCollectionProxy::builder(conn)
        .destination(service)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

/// An item proxy at `path`, properties not cached.
pub async fn item<'a>(
    conn: &Connection,
    service: &'a str,
    path: OwnedObjectPath,
) -> zbus::Result<SecretItemProxy<'a>> {
    SecretItemProxy::builder(conn)
        .destination(service)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

/// The service proxy for `service`.
pub async fn service<'a>(
    conn: &Connection,
    service: &'a str,
) -> zbus::Result<SecretServiceProxy<'a>> {
    SecretServiceProxy::builder(conn)
        .destination(service)
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

/// Opens a `plain` session.
pub async fn open_plain_session(svc: &SecretServiceProxy<'_>) -> zbus::Result<OwnedObjectPath> {
    let (_, path) = svc.open_session(ALGO_PLAIN, &Variant::from("")).await?;
    Ok(path)
}

/// How a prompt ended.
#[derive(Debug)]
pub enum PromptOutcome {
    /// No prompt was needed (`/`).
    NotNeeded,
    /// Completed with this result.
    Completed(OwnedVariant),
    /// Dismissed by the user or the service.
    Dismissed,
    /// No answer in time (the prompt was dismissed by us).
    TimedOut,
}

/// Runs a prompt: subscribes to `Completed`, calls `Prompt("")`, waits up to `timeout`.
pub async fn run_prompt(
    conn: &Connection,
    service: &str,
    prompt: &OwnedObjectPath,
    timeout: Duration,
) -> zbus::Result<PromptOutcome> {
    if prompt.as_str() == NO_OBJECT {
        return Ok(PromptOutcome::NotNeeded);
    }
    let proxy = SecretPromptProxy::builder(conn)
        .destination(service)
        .path(prompt.clone())
        .build()
        .await?;
    let mut done = proxy.receive_completed().await?;
    proxy.prompt("").await?;
    let wait = poll_fn(|cx| Pin::new(&mut done).poll_next(cx));
    match tokio::time::timeout(timeout, wait).await {
        Ok(Some(sig)) => {
            let args = sig.args()?;
            if *args.dismissed() {
                Ok(PromptOutcome::Dismissed)
            } else {
                Ok(PromptOutcome::Completed(args.result().try_clone()?))
            }
        }
        Ok(None) => Ok(PromptOutcome::Dismissed),
        Err(_) => {
            let _ = proxy.dismiss().await;
            Ok(PromptOutcome::TimedOut)
        }
    }
}
