//! Item icons in the picker's result list and the tray panel's lists and item header (data-model
//! §17). **Never in the prompt overlay** ([`crate::overlay`]): prompts keep the letter avatar.
//!
//! The daemon sends checked RGBA pixels at each icon's own size ([`Request::ItemIcons`]); the
//! tiles scale them to their size in physical pixels. They are kept in RAM for
//! the life of the window ([`pvault_ui::item_icon::IconStore`]) and dropped when it closes or the
//! vault locks.

use std::collections::HashMap;
use std::sync::Arc;

use pvault_native::ipc::{
    ClientError, IpcClient, ItemIconView, ItemRef, ItemSummary, MAX_ICON_BATCH, Reply, Request,
};
use pvault_ui::item_icon::{IconImage, IconStore};

/// One batch's answer: the ids asked for, and the icons (or why not).
pub type Answer = (Vec<String>, Result<Vec<ItemIconView>, String>);

/// The icons of a list (module docs).
#[derive(Debug, Default)]
pub struct Icons {
    store: IconStore,
    /// Item id → its current icon key.
    keys: HashMap<String, String>,
}

impl Icons {
    /// The pixels of item `id`, if its current key's are loaded.
    pub fn get(&self, id: &str) -> Option<&IconImage> {
        self.store.get(id, self.keys.get(id).map(String::as_str))
    }

    /// Takes `items`' keys and returns the batches to fetch.
    pub fn plan(&mut self, items: &[ItemSummary]) -> Vec<Vec<ItemRef>> {
        self.keys = items
            .iter()
            .filter_map(|i| Some((i.id.clone(), i.icon.clone()?)))
            .collect();
        let plan = self.store.plan(
            items
                .iter()
                .map(|i| (i.vault.as_str(), i.id.as_str(), i.icon.as_deref())),
            usize::MAX,
        );
        plan.chunks(MAX_ICON_BATCH)
            .map(|c| {
                c.iter()
                    .map(|(vault, id)| ItemRef {
                        vault: vault.clone(),
                        id: id.clone(),
                    })
                    .collect()
            })
            .collect()
    }

    /// Keeps a batch's answer (a failed batch is asked again on the next [`Icons::plan`]).
    pub fn answer(&mut self, (ids, r): Answer) {
        match r {
            Ok(v) => {
                for i in v {
                    self.store
                        .put(&i.id, &i.key, i.width, i.height, i.rgba.into_bytes());
                }
            }
            Err(_) => {
                for id in &ids {
                    self.store.forget(id);
                }
            }
        }
    }

    /// Drops everything (lock).
    pub fn clear(&mut self) {
        self.store.clear();
        self.keys.clear();
    }
}

/// The scale factor of window `id` (else the newest window), for drawing item icon tiles at their
/// size in physical pixels ([`pvault_ui::item_icon::set_scale_factor`]). Layer-shell windows report
/// the compositor's (fractional) scale here and resize on a scale change.
pub fn query_scale(id: Option<iced::window::Id>) -> iced::Task<f32> {
    match id {
        Some(id) => iced::window::scale_factor(id),
        None => iced::window::latest().and_then(iced::window::scale_factor),
    }
}

/// Asks the daemon for one batch.
pub async fn fetch(client: Arc<IpcClient>, batch: Vec<ItemRef>) -> Answer {
    let ids = batch.iter().map(|r| r.id.clone()).collect();
    let r = match client.call(Request::ItemIcons { items: batch }).await {
        Ok(Reply::ItemIcons(v)) => Ok(v),
        Ok(_) => Err("unexpected reply".to_owned()),
        Err(ClientError::Daemon(e)) => Err(e.message),
        Err(e) => Err(e.to_string()),
    };
    (ids, r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, icon: Option<&str>) -> ItemSummary {
        ItemSummary {
            id: id.into(),
            vault: "v".into(),
            kind: "login".into(),
            title: id.into(),
            icon: icon.map(Into::into),
            ..ItemSummary::default()
        }
    }

    #[test]
    fn plan_answer_and_key_changes() {
        let mut ic = Icons::default();
        let many: Vec<ItemSummary> = (0..(MAX_ICON_BATCH + 5))
            .map(|i| item(&format!("i{i}"), Some("k")))
            .chain([item("none", None)])
            .collect();
        let b = ic.plan(&many);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].len(), MAX_ICON_BATCH);
        assert!(ic.plan(&many).is_empty());
        ic.answer((
            vec!["i0".into()],
            Ok(vec![
                ItemIconView::new(
                    "v".into(),
                    "i0".into(),
                    "k".into(),
                    64,
                    64,
                    vec![1; 64 * 64 * 4],
                )
                .unwrap(),
            ]),
        ));
        assert!(ic.get("i0").is_some());
        assert!(ic.get("none").is_none());
        // The item's key changed: the old pixels aren't shown.
        ic.plan(&[item("i0", Some("k2"))]);
        assert!(ic.get("i0").is_none());
        ic.answer((vec!["i0".into()], Err("gone".into())));
        assert_eq!(ic.plan(&[item("i0", Some("k2"))]).len(), 1);
        ic.clear();
        assert!(ic.get("i0").is_none());
    }
}
