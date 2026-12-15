//! The paste settings of this device (paste.md §9, data-model §18.5): non-secret, persisted with
//! the other device-local settings in the data dir (`paste-settings`), tagged under the `KEK` and
//! anchored like the lock policy (`Vault::save_anchored_file`, review M1): the generation is in the
//! tag and recorded in this device's record in the Keyring vault, so a same-uid process can neither
//! edit the file nor write back an older copy with clipboard sync or auto-copy on. A file whose
//! tag doesn't verify, or whose generation is below the record (or has none), reads as the
//! defaults (all off). Read at the first unlock after a start and kept in RAM; written at every
//! change and again (same generation) after a master-password change.

use pvault_native::ipc::{
    PasteLifetime, PasteSettingsChange, PasteSettingsView, PasteSyncLifetime, PasteTarget,
};
use serde::{Deserialize, Serialize};

/// The file in the data dir.
pub(crate) const FILE: &str = "paste-settings";
/// The tag's label.
pub(crate) const LABEL: &[u8] = b"pvault/v2/paste-settings";

/// What is stored (the pause is RAM only: a restart or a lock ends nothing, but a pause never
/// outlives the daemon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Stored {
    pub(crate) notifications: bool,
    pub(crate) auto_copy: bool,
    pub(crate) clipboard_sync: bool,
    pub(crate) sync_lifetime: Option<PasteLifetime>,
    pub(crate) sync_images: bool,
    pub(crate) sync_target: PasteTarget,
    pub(crate) default_lifetime: PasteLifetime,
    pub(crate) default_target: PasteTarget,
}

impl Default for Stored {
    fn default() -> Self {
        let d = PasteSettingsView::default();
        Self {
            notifications: d.notifications,
            auto_copy: d.auto_copy,
            clipboard_sync: d.clipboard_sync,
            sync_lifetime: d.sync_lifetime,
            sync_images: d.sync_images,
            sync_target: d.sync_target,
            default_lifetime: d.default_lifetime,
            default_target: d.default_target,
        }
    }
}

impl Stored {
    /// Parses a stored body; anything odd reads as the defaults.
    pub(crate) fn parse(body: &str) -> Self {
        let mut s: Self = serde_json::from_str(body).unwrap_or_default();
        // A value this build doesn't know never turns into something it does.
        if s.default_lifetime == PasteLifetime::Unknown {
            s.default_lifetime = PasteLifetime::SevenDays;
        }
        if s.sync_lifetime == Some(PasteLifetime::Unknown) {
            s.sync_lifetime = None;
        }
        if s.sync_target == PasteTarget::Unknown {
            s.sync_target = PasteTarget::All;
        }
        if s.default_target == PasteTarget::Unknown {
            s.default_target = PasteTarget::All;
        }
        s
    }

    /// The body written to the file (one line).
    pub(crate) fn body(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The view, with the pause and the server's lifetime cap (D90): the lifetimes are shown as
    /// they apply, clamped to the cap (paste.md §2).
    pub(crate) fn view(&self, paused_until: Option<u64>, cap: Option<u64>) -> PasteSettingsView {
        PasteSettingsView {
            notifications: self.notifications,
            auto_copy: self.auto_copy,
            clipboard_sync: self.clipboard_sync,
            sync_lifetime: self.sync_lifetime.map(|l| l.clamp_to(cap)),
            sync_images: self.sync_images,
            sync_target: self.sync_target.clone(),
            default_lifetime: self.default_lifetime.clamp_to(cap),
            default_target: self.default_target.clone(),
            sync_paused_until: paused_until,
            max_lifetime_s: cap,
        }
    }

    /// The composer's default lifetime under the cap: a saved "never" (or a longer choice than
    /// the cap) becomes the longest offered (paste.md §2, D90).
    pub(crate) fn default_lifetime_under(&self, cap: Option<u64>) -> PasteLifetime {
        self.default_lifetime.clamp_to(cap)
    }

    /// Whether `c` sets a lifetime the cap doesn't offer (refused, D90).
    pub(crate) fn exceeds_cap(c: &PasteSettingsChange, cap: Option<u64>) -> bool {
        let sync = match c.sync_lifetime {
            Some(PasteSyncLifetime::Fixed(l)) => Some(l),
            _ => None,
        };
        [sync, c.default_lifetime]
            .into_iter()
            .flatten()
            .any(|l| l != PasteLifetime::Unknown && !l.allowed_under(cap))
    }

    /// What applying `c` loosens (the owner connection or the master password again, review L8):
    /// turning clipboard sync or auto-copy **on**, synced images on, or a longer lifetime for
    /// synced pastes. Tightening needs nothing.
    pub(crate) fn loosened_by(&self, c: &PasteSettingsChange) -> Vec<&'static str> {
        let mut out = Vec::new();
        if c.clipboard_sync == Some(true) && !self.clipboard_sync {
            out.push("clipboard sync");
        }
        if c.auto_copy == Some(true) && !self.auto_copy {
            out.push("auto-copy");
        }
        if c.sync_images == Some(true) && !self.sync_images {
            out.push("synced images");
        }
        if let Some(l) = c.sync_lifetime {
            let new = match l {
                PasteSyncLifetime::Default => Some(self.default_lifetime),
                PasteSyncLifetime::Fixed(l) => Some(l),
                PasteSyncLifetime::Unknown => None,
            };
            let old = self.sync_lifetime.unwrap_or(self.default_lifetime);
            if new.is_some_and(|n| lifetime_rank(n) > lifetime_rank(old)) {
                out.push("synced paste lifetime");
            }
        }
        // The default lifetime is what synced pastes use while theirs follows it.
        if let Some(l) = c.default_lifetime
            && self.sync_lifetime.is_none()
            && self.clipboard_sync
            && lifetime_rank(l) > lifetime_rank(self.default_lifetime)
        {
            out.push("synced paste lifetime");
        }
        out.dedup();
        out
    }

    /// Applies `c` (checked: an unknown value is an error and nothing changes).
    pub(crate) fn apply(&self, c: &PasteSettingsChange) -> Result<Self, &'static str> {
        let mut s = self.clone();
        if let Some(v) = c.notifications {
            s.notifications = v;
        }
        if let Some(v) = c.auto_copy {
            s.auto_copy = v;
        }
        if let Some(v) = c.clipboard_sync {
            s.clipboard_sync = v;
        }
        if let Some(v) = c.sync_images {
            s.sync_images = v;
        }
        match c.sync_lifetime {
            None => {}
            Some(PasteSyncLifetime::Default) => s.sync_lifetime = None,
            Some(PasteSyncLifetime::Fixed(l)) if l != PasteLifetime::Unknown => {
                s.sync_lifetime = Some(l);
            }
            Some(_) => return Err("unknown lifetime"),
        }
        if let Some(l) = c.default_lifetime {
            if l == PasteLifetime::Unknown {
                return Err("unknown lifetime");
            }
            s.default_lifetime = l;
        }
        for (dst, src) in [
            (&mut s.sync_target, &c.sync_target),
            (&mut s.default_target, &c.default_target),
        ] {
            match src {
                None => {}
                Some(PasteTarget::Unknown) => return Err("unknown target"),
                Some(PasteTarget::Device(id)) if id.is_empty() => return Err("empty device id"),
                Some(t) => *dst = t.clone(),
            }
        }
        Ok(s)
    }

    /// The lifetime of a synced paste that isn't Secret, clamped to the server's cap (D90).
    pub(crate) fn sync_lifetime(&self, cap: Option<u64>) -> PasteLifetime {
        self.sync_lifetime
            .unwrap_or(self.default_lifetime)
            .clamp_to(cap)
    }
}

/// The order of lifetimes, shortest first (`Never` longest; an unknown one sorts as the longest).
fn lifetime_rank(l: PasteLifetime) -> u8 {
    match l {
        PasteLifetime::TenMinutes => 0,
        PasteLifetime::OneHour => 1,
        PasteLifetime::OneDay => 2,
        PasteLifetime::SevenDays => 3,
        PasteLifetime::ThirtyDays => 4,
        PasteLifetime::Never | PasteLifetime::Unknown => 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let d = Stored::default();
        assert!(!d.notifications && !d.auto_copy && !d.clipboard_sync && d.sync_images);
        assert_eq!(Stored::parse(&d.body()), d);
        assert_eq!(Stored::parse("not json"), d);
        assert_eq!(Stored::parse("{}"), d);
        let mut s = d.clone();
        s.clipboard_sync = true;
        s.sync_target = PasteTarget::Device("dev".into());
        assert_eq!(Stored::parse(&s.body()), s);
        assert!(!s.body().contains('\n'));
    }

    #[test]
    fn changes_and_what_loosens() {
        let d = Stored::default();
        let on = PasteSettingsChange {
            clipboard_sync: Some(true),
            auto_copy: Some(true),
            notifications: Some(true),
            ..Default::default()
        };
        assert_eq!(d.loosened_by(&on), vec!["clipboard sync", "auto-copy"]);
        let s = d.apply(&on).unwrap();
        assert!(s.clipboard_sync && s.auto_copy && s.notifications);
        // Turning things off never asks.
        let off = PasteSettingsChange {
            clipboard_sync: Some(false),
            ..Default::default()
        };
        assert!(s.loosened_by(&off).is_empty());
        assert!(s.loosened_by(&on).is_empty(), "already on");
        let bad = PasteSettingsChange {
            default_lifetime: Some(PasteLifetime::Unknown),
            ..Default::default()
        };
        assert!(d.apply(&bad).is_err());
        let life = PasteSettingsChange {
            sync_lifetime: Some(PasteSyncLifetime::Fixed(PasteLifetime::OneDay)),
            ..Default::default()
        };
        assert_eq!(
            d.apply(&life).unwrap().sync_lifetime(None),
            PasteLifetime::OneDay
        );
        assert_eq!(d.sync_lifetime(None), PasteLifetime::SevenDays);
        // D90: a saved "never" applies as the longest choice the cap offers, and setting one the
        // cap doesn't offer is refused.
        let never = d
            .apply(&PasteSettingsChange {
                default_lifetime: Some(PasteLifetime::Never),
                ..PasteSettingsChange::default()
            })
            .unwrap();
        let cap = Some(366 * 24 * 3600);
        assert_eq!(never.sync_lifetime(cap), PasteLifetime::ThirtyDays);
        assert_eq!(never.sync_lifetime(None), PasteLifetime::Never);
        assert_eq!(never.default_lifetime_under(cap), PasteLifetime::ThirtyDays);
        let v = never.view(None, cap);
        assert_eq!(v.default_lifetime, PasteLifetime::ThirtyDays);
        assert_eq!(v.max_lifetime_s, cap);
        let to_never = PasteSettingsChange {
            sync_lifetime: Some(PasteSyncLifetime::Fixed(PasteLifetime::Never)),
            ..PasteSettingsChange::default()
        };
        assert!(Stored::exceeds_cap(&to_never, cap));
        assert!(!Stored::exceeds_cap(&to_never, None));
        assert!(!Stored::exceeds_cap(&life, cap));
        // Review L8: a longer synced lifetime and synced images on loosen; shorter, off don't.
        assert_eq!(d.loosened_by(&life), Vec::<&str>::new(), "1 day < 7 days");
        let longer = PasteSettingsChange {
            sync_lifetime: Some(PasteSyncLifetime::Fixed(PasteLifetime::Never)),
            ..Default::default()
        };
        assert_eq!(d.loosened_by(&longer), vec!["synced paste lifetime"]);
        let mut no_img = d.clone();
        no_img.sync_images = false;
        let img = PasteSettingsChange {
            sync_images: Some(true),
            ..Default::default()
        };
        assert_eq!(no_img.loosened_by(&img), vec!["synced images"]);
        let img_off = PasteSettingsChange {
            sync_images: Some(false),
            ..Default::default()
        };
        assert!(d.loosened_by(&img_off).is_empty());
        // The default lifetime counts while synced pastes follow it and sync is on.
        let mut syncing = d.clone();
        syncing.clipboard_sync = true;
        let def = PasteSettingsChange {
            default_lifetime: Some(PasteLifetime::ThirtyDays),
            ..Default::default()
        };
        assert_eq!(syncing.loosened_by(&def), vec!["synced paste lifetime"]);
        assert!(
            d.loosened_by(&def).is_empty(),
            "sync off: only the composer's default"
        );
    }
}
