//! Item icons in the daemon (data-model §2.4 `icon`, §17): the RAM cache of decoded pixels and the
//! list key.
//!
//! A login's stored website icon is decoded by the core ([`pvault_core::icon::decode_stored`]) the
//! first time a list asks for it and kept as RGBA at its stored size (64×64, or 32×32 for a legacy
//! icon) under (item id, [`icon_hash`] of the stored bytes), at most [`MAX_CACHED`] of them (the
//! oldest go first). On Linux a keyring item's app icon is looked up locally ([`crate::app_icons`],
//! at most [`crate::app_icons::APP_ICON_PX`] px) and kept per app (a miss too). Everything lives in
//! the unlocked [`super::Vault`] and is dropped on lock and sign-out; nothing is ever written to
//! disk. Icons are for lists and the item view header only, never for a prompt.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use pvault_core::encoding::ItemId;
use pvault_core::icon::{IconPixels, icon_hash};
use pvault_core::model::{Overview, OverviewBody};

/// Decoded icons kept at most (16 KiB each at 64×64: at most 32 MiB).
pub const MAX_CACHED: usize = 2000;
/// App lookups kept at most (hits and misses; a hit is at most 64 KiB at 128×128).
#[cfg(unix)]
pub const MAX_APPS: usize = 512;

/// Decoded pixels (with their size), shared.
pub(crate) type Rgba = Arc<IconPixels>;

#[derive(Default)]
struct Pixels {
    map: HashMap<(ItemId, [u8; 32]), Rgba>,
    order: VecDeque<(ItemId, [u8; 32])>,
}

/// App lookups of one unlock ([`look_up_apps`]).
#[cfg(unix)]
#[derive(Default)]
pub(crate) struct Apps {
    /// Bumped by [`IconRam::clear`]: a lookup that finishes after a lock stores nothing.
    generation: u64,
    /// The `.desktop` index and the theme name, built at most once per unlock (an empty or
    /// truncated one too, so a failed scan is never repeated).
    index: Option<(Arc<crate::app_icons::Index>, Option<String>)>,
    /// A lookup (and the index build) runs: no second one starts (a stuck filesystem can't stack
    /// blocking threads); requests meanwhile get no app icons.
    busy: bool,
    found: HashMap<String, Option<Rgba>>,
}

/// The app icons of `misses` (app key, names), looked up on a blocking thread (module docs).
/// Results are stored in the cache by the thread itself, so a request cancelled meanwhile (a
/// lock) doesn't lose them or leave the cache busy.
#[cfg(unix)]
pub(crate) async fn look_up_apps(
    apps: Arc<Mutex<Apps>>,
    misses: Vec<(String, Vec<String>)>,
) -> HashMap<String, Option<Rgba>> {
    let (generation, index) = {
        let mut a = lock(&apps);
        if a.busy {
            return HashMap::new();
        }
        a.busy = true;
        (a.generation, a.index.clone())
    };
    let task = apps.clone();
    let r = tokio::task::spawn_blocking(move || {
        let dirs = crate::app_icons::XdgDirs::from_env();
        let (index, theme) = index.unwrap_or_else(|| {
            let theme = crate::app_icons::gtk_icon_theme(&dirs);
            (Arc::new(crate::app_icons::Index::scan(&dirs)), theme)
        });
        // Stored before the lookups: a lookup that never returns can't make the next request
        // scan again.
        {
            let mut a = lock(&task);
            if a.generation == generation {
                a.index = Some((index.clone(), theme.clone()));
            }
        }
        let found: Vec<(String, Option<Rgba>)> = misses
            .into_iter()
            .map(|(k, names)| {
                let px =
                    crate::app_icons::lookup(&dirs, &index, theme.as_deref(), &names).map(Arc::new);
                (k, px)
            })
            .collect();
        let mut a = lock(&task);
        if a.generation == generation {
            for (k, v) in &found {
                if a.found.len() >= MAX_APPS {
                    break;
                }
                a.found.insert(k.clone(), v.clone());
            }
        }
        a.busy = false;
        found
    })
    .await;
    match r {
        Ok(found) => found.into_iter().collect(),
        Err(_) => {
            // The thread panicked: keep an empty index so it isn't tried again this unlock.
            let mut a = lock(&apps);
            if a.generation == generation && a.index.is_none() {
                a.index = Some((Arc::new(crate::app_icons::Index::default()), None));
            }
            a.busy = false;
            HashMap::new()
        }
    }
}

/// The RAM cache (module docs).
#[derive(Default)]
pub struct IconRam {
    pixels: Mutex<Pixels>,
    #[cfg(unix)]
    apps: Arc<Mutex<Apps>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl IconRam {
    /// Drops everything (lock, sign-out).
    pub fn clear(&self) {
        *lock(&self.pixels) = Pixels::default();
        #[cfg(unix)]
        {
            let mut a = lock(&self.apps);
            let generation = a.generation.wrapping_add(1);
            *a = Apps {
                generation,
                ..Apps::default()
            };
        }
    }

    /// A cached icon.
    pub(crate) fn get(&self, item: &ItemId, hash: &[u8; 32]) -> Option<Rgba> {
        lock(&self.pixels).map.get(&(*item, *hash)).cloned()
    }

    /// Keeps an icon, the oldest going once [`MAX_CACHED`] are kept.
    pub(crate) fn put(&self, item: ItemId, hash: [u8; 32], rgba: Rgba) {
        let mut p = lock(&self.pixels);
        if p.map.insert((item, hash), rgba).is_none() {
            p.order.push_back((item, hash));
        }
        while p.order.len() > MAX_CACHED {
            if let Some(k) = p.order.pop_front() {
                p.map.remove(&k);
            }
        }
    }

    /// How many decoded icons are kept (tests).
    pub fn len(&self) -> usize {
        lock(&self.pixels).map.len()
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A cached app lookup: `Some(None)` = looked up, nothing found.
    #[cfg(unix)]
    pub(crate) fn app(&self, key: &str) -> Option<Option<Rgba>> {
        lock(&self.apps).found.get(key).cloned()
    }

    /// The shared app-lookup state, for [`look_up_apps`].
    #[cfg(unix)]
    pub(crate) fn apps(&self) -> Arc<Mutex<Apps>> {
        self.apps.clone()
    }
}

/// The app names of a keyring item ([`crate::app_icons::app_names`]); empty elsewhere.
pub(crate) fn app_names(ov: &Overview) -> Vec<String> {
    #[cfg(unix)]
    if let OverviewBody::KeyringSecret(k) = &ov.body {
        return crate::app_icons::app_names(&k.attributes, &ov.common.title);
    }
    let _ = ov;
    Vec::new()
}

/// The cache key of an app lookup, and the list key (`app:` + 16 hex).
pub(crate) fn app_key(names: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for n in names {
        h.update(n.as_bytes());
        h.update([0u8]);
    }
    format!("app:{}", hex::encode(&h.finalize()[..8]))
}

/// [`pvault_native::ipc::ItemSummary::icon`]: a login's stored icon (hex SHA-256), else a keyring
/// item's app key (Linux) when it names an app.
pub(crate) fn summary_key(ov: &Overview) -> Option<String> {
    match &ov.body {
        OverviewBody::Login(l) => l.valid_icon().map(|i| hex::encode(icon_hash(&i.png))),
        _ => {
            let names = app_names(ov);
            (!names.is_empty()).then(|| app_key(&names))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_and_cleared() {
        let ram = IconRam::default();
        let px: Rgba =
            Arc::new(IconPixels::from_rgba(64, 64, vec![1; pvault_core::icon::RGBA_LEN]).unwrap());
        for i in 0..(MAX_CACHED + 10) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            ram.put(ItemId::from_bytes(id), [0; 32], px.clone());
        }
        assert_eq!(ram.len(), MAX_CACHED);
        // The oldest went first.
        assert!(ram.get(&ItemId::from_bytes([0; 16]), &[0; 32]).is_none());
        let mut last = [0u8; 16];
        last[..8].copy_from_slice(&((MAX_CACHED + 9) as u64).to_le_bytes());
        assert!(ram.get(&ItemId::from_bytes(last), &[0; 32]).is_some());
        ram.clear();
        assert!(ram.is_empty());
    }

    /// The index is built at most once per unlock (kept even when empty), a busy lookup makes
    /// later requests skip app icons instead of starting another blocking thread, and a lock
    /// (clear) drops the results of a lookup still running.
    #[cfg(unix)]
    #[tokio::test]
    async fn app_lookups_never_stack_or_repeat_the_scan() {
        let ram = IconRam::default();
        let names = vec!["pvault-no-such-app-xyz".to_owned()];
        let key = app_key(&names);
        lock(&ram.apps).busy = true;
        let got = look_up_apps(ram.apps(), vec![(key.clone(), names.clone())]).await;
        assert!(got.is_empty());
        assert!(lock(&ram.apps).index.is_none(), "no scan while one runs");
        lock(&ram.apps).busy = false;
        let got = look_up_apps(ram.apps(), vec![(key.clone(), names.clone())]).await;
        assert_eq!(got.get(&key), Some(&None));
        assert_eq!(ram.app(&key), Some(None), "a miss is cached");
        let first = lock(&ram.apps).index.clone().map(|(i, _)| i).unwrap();
        let other = vec!["pvault-other-xyz".to_owned()];
        look_up_apps(ram.apps(), vec![(app_key(&other), other)]).await;
        let again = lock(&ram.apps).index.clone().map(|(i, _)| i).unwrap();
        assert!(Arc::ptr_eq(&first, &again), "the scan isn't repeated");
        assert!(!lock(&ram.apps).busy);
        ram.clear();
        assert!(lock(&ram.apps).index.is_none());
        assert_eq!(ram.app(&key), None);
        assert_eq!(lock(&ram.apps).generation, 1);
    }

    #[test]
    fn app_keys() {
        let a = app_key(&["chrome".into()]);
        assert!(a.starts_with("app:") && a.len() == 4 + 16);
        assert_ne!(a, app_key(&["chromium".into()]));
        assert_ne!(app_key(&["a".into(), "b".into()]), app_key(&["ab".into()]));
    }
}
