//! `VaultSession`'s paste methods (D72, paste.md §8.6): the shared set (`paste_methods!`, the same
//! as `WebSession`'s) and "Save to vault", which only the extension has (the viewer writes no items,
//! D38, api §18.1). Glue only: the logic is `pvault_core`'s, run in [`crate::client::pastes`].

use js_sys::Promise;
use pvault_core::encoding::VaultId;
use wasm_bindgen::prelude::*;

use super::{VaultSession, reject};

crate::client::js::paste_methods!(VaultSession);

#[wasm_bindgen]
impl VaultSession {
    /// "Save to vault" (paste.md §5.1): a new secure note in `vaultId` with the text paste's title
    /// and text (a Secret paste's note is `sensitive`, D24). Resolves to JSON `{vault_id, item_id}`;
    /// persist the device state afterwards. Errors: `paste_not_text`, `bad_vault_id`,
    /// `unknown_vault`, `not_writable`, api codes.
    #[wasm_bindgen(js_name = pasteToNote, unchecked_return_type = "Promise<string>")]
    pub fn paste_to_note(
        &self,
        #[wasm_bindgen(js_name = pasteId)] paste_id: String,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
    ) -> Promise {
        let Ok(vault_id) = VaultId::from_b64url(&vault_id) else {
            return reject("bad_vault_id");
        };
        self.call(move |mut s| async move {
            let r = {
                let (c, _) = s.paste_parts();
                crate::client::pastes::to_note(c, &paste_id, vault_id).await
            };
            (s, r)
        })
    }
}
