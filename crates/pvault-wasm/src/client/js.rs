//! The JS transport and promise glue of the client, shared by the extension's classes ([`Enrolment`]
//! and [`VaultSession`], in `ext.rs`, feature `extension`) and the web viewer's (`crate::web::js`,
//! feature `web`). Glue only: every call converts its arguments and runs [`super::session`].
//!
//! Async methods return a `Promise` built here (not `async fn`), so a secret `Uint8Array` is copied and
//! wiped **before** the call returns, not in a later microtask. A session runs one async call at a
//! time; the others wait their turn in order. While one runs, the synchronous reads (`matchWeb`,
//! `search`, `fillValues`, …) fail with `busy`. `lock()` never waits: it drops the keys at once, or,
//! while a call is running, as soon as that call finishes (that call then fails with `locked`).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use js_sys::{Array, Function, Promise, Reflect, Uint8Array};
use pvault_core::client::{ClientConfig, MaybeSend, Request, Response, Transport, TransportError};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::secret::SecretString;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, future_to_promise};

use super::signer::ExtSigner;
use crate::{Code, js_err, take_secret_utf8};

// --- transport ------------------------------------------------------------------------------------

/// The extension's `send` function as a [`Transport`]. Request bodies (auth keys, ciphertext) are
/// copied into a JS `Uint8Array` for the call and zeroed when it settles; response bodies are zeroed
/// in JS once copied into WASM (where `Response` wipes them on drop).
pub(crate) struct JsTransport {
    pub(crate) send: Function,
}

fn str_pairs(v: &JsValue) -> Option<Vec<(String, String)>> {
    let a: &Array = v.dyn_ref()?;
    a.iter()
        .map(|p| {
            let p: &Array = p.dyn_ref()?;
            Some((
                p.get(0).as_string()?.to_ascii_lowercase(),
                p.get(1).as_string()?,
            ))
        })
        .collect()
}

impl JsTransport {
    async fn call(send: Function, req: Request) -> Result<Response, TransportError> {
        let obj = js_sys::Object::new();
        let headers = Array::new();
        for (k, v) in &req.headers {
            headers.push(&Array::of2(&JsValue::from_str(k), &JsValue::from_str(v)));
        }
        let body = req.body.as_deref().map(Uint8Array::from);
        let null = JsValue::NULL;
        let set = |k: &str, v: &JsValue| Reflect::set(&obj, &JsValue::from_str(k), v).is_ok();
        let ok = set("method", &JsValue::from_str(req.method.as_str()))
            && set("path", &JsValue::from_str(&req.path))
            && set("headers", &headers)
            && set("body", body.as_ref().map_or(&null, |b| b.as_ref()));
        drop(req);
        if !ok {
            return Err(TransportError::Io("request object".into()));
        }
        let settled = match send.call1(&JsValue::NULL, &obj) {
            Ok(p) => match p.dyn_into::<Promise>() {
                Ok(p) => JsFuture::from(p).await,
                Err(_) => Err(JsValue::NULL),
            },
            Err(e) => Err(e),
        };
        if let Some(b) = &body {
            b.fill(0, 0, b.length());
        }
        let v = settled.map_err(|_| TransportError::Connect("send rejected".into()))?;
        let get = |k: &str| Reflect::get(&v, &JsValue::from_str(k)).ok();
        let status = get("status")
            .and_then(|s| s.as_f64())
            .filter(|s| (100.0..=599.0).contains(s))
            .ok_or_else(|| TransportError::Io("response status".into()))?
            as u16;
        let headers = get("headers")
            .as_ref()
            .and_then(str_pairs)
            .ok_or_else(|| TransportError::Io("response headers".into()))?;
        let body: Uint8Array = get("body")
            .and_then(|b| b.dyn_into().ok())
            .ok_or_else(|| TransportError::Io("response body".into()))?;
        let bytes = body.to_vec();
        body.fill(0, 0, body.length());
        Ok(Response {
            status,
            headers,
            body: bytes,
        })
    }
}

impl Transport for JsTransport {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        Self::call(self.send.clone(), req)
    }
}

pub(crate) fn config(client_header: String) -> ClientConfig {
    ClientConfig::new(
        client_header,
        Arc::new(|| {
            let ms = js_sys::Date::now();
            if ms.is_finite() && ms > 0.0 {
                ms as u64
            } else {
                0
            }
        }),
    )
}

// --- argument helpers -----------------------------------------------------------------------------

/// Copies a secret `Uint8Array` into WASM and zeroes the JS array, on success and on error.
pub(crate) fn take_secret(a: &Uint8Array) -> Result<SecretString, Code> {
    let mut buf = a.to_vec();
    a.fill(0, 0, a.length());
    take_secret_utf8(&mut buf)
}

/// The extension's WebCrypto device key (crypto §8.1): `{alg, publicKey, sign}`, `alg` the `sign_alg`
/// code (1 Ed25519, 2 P-256), `publicKey` the raw public key, `sign(message)` a function resolving to
/// the 64 B signature. `bad_device_key` otherwise.
pub(crate) fn device_key(v: &JsValue) -> Result<ExtSigner, Code> {
    let get = |k: &str| Reflect::get(v, &JsValue::from_str(k)).map_err(|_| "bad_device_key");
    let alg = get("alg")?
        .as_f64()
        .filter(|a| *a == 1.0 || *a == 2.0)
        .ok_or("bad_device_key")? as u8;
    let public: Uint8Array = get("publicKey")?.dyn_into().map_err(|_| "bad_device_key")?;
    let sign: Function = get("sign")?.dyn_into().map_err(|_| "bad_device_key")?;
    ExtSigner::new(alg, &public.to_vec(), sign)
}

pub(crate) fn ids(vault_id: &str, item_id: &str) -> Result<(VaultId, ItemId), Code> {
    Ok((
        VaultId::from_b64url(vault_id).map_err(|_| "bad_vault_id")?,
        ItemId::from_b64url(item_id).map_err(|_| "bad_item_id")?,
    ))
}

pub(crate) fn reject(code: Code) -> Promise {
    Promise::reject(&js_err(code).into())
}

pub(crate) fn promise<F, V>(f: F) -> Promise
where
    F: Future<Output = Result<V, Code>> + 'static,
    V: Into<JsValue>,
{
    future_to_promise(async move { f.await.map(Into::into).map_err(|c| js_err(c).into()) })
}

// --- the one-call-at-a-time slot ------------------------------------------------------------------

pub(crate) enum State<T> {
    Ready(Box<T>),
    Busy,
    Gone,
}

/// A value used by one async call at a time. Waiters are JS promise resolvers, woken in order.
pub(crate) struct Slot<T> {
    pub(crate) state: State<T>,
    waiters: VecDeque<Function>,
    /// `lock()` came while a call held the value: drop it when the call gives it back.
    pub(crate) drop_on_release: bool,
}

pub(crate) type Shared<T> = Rc<RefCell<Slot<T>>>;

pub(crate) fn shared<T>(v: T) -> Shared<T> {
    Rc::new(RefCell::new(Slot {
        state: State::Ready(Box::new(v)),
        waiters: VecDeque::new(),
        drop_on_release: false,
    }))
}

/// A synchronous read of the slot's value: `busy` while an async call holds it, `locked` once it is
/// dropped or being dropped. The `read` of every session class.
pub(crate) fn read_slot<T, R>(
    slot: &Shared<T>,
    f: impl FnOnce(&mut T) -> Result<R, Code>,
) -> Result<R, Code> {
    let mut s = slot.borrow_mut();
    let dropping = s.drop_on_release;
    match &mut s.state {
        State::Ready(v) => f(v),
        State::Busy if dropping => Err("locked"),
        State::Busy => Err("busy"),
        State::Gone => Err("locked"),
    }
}

/// A synchronous read that consumes bytes the page hands over (a paste's text or file): they are
/// copied and the page's array zeroed **only once the session is free**. On `busy` or `locked` the
/// array is left as it was, so a retry sends the real content (review of paste phase 4: taking them
/// first made a retry after `busy` seal zeros); the caller zeroes it when it gives up.
pub(crate) fn read_taking<T, R>(
    slot: &Shared<T>,
    a: &Uint8Array,
    f: impl FnOnce(&mut T, pvault_core::secret::SecretBytes) -> Result<R, Code>,
) -> Result<R, Code> {
    read_slot(slot, |v| f(v, take_bytes(a)))
}

/// As [`read_taking`], for UTF-8 text (`not_utf8` otherwise; the array is zeroed either way once the
/// session is free).
pub(crate) fn read_taking_secret<T, R>(
    slot: &Shared<T>,
    a: &Uint8Array,
    f: impl FnOnce(&mut T, SecretString) -> Result<R, Code>,
) -> Result<R, Code> {
    read_slot(slot, |v| f(v, take_secret(a)?))
}

/// Takes the value for an async call, waiting while another call holds it. `gone` once dropped.
pub(crate) async fn acquire<T>(slot: &Shared<T>, gone: Code) -> Result<Box<T>, Code> {
    loop {
        let wait = {
            let mut s = slot.borrow_mut();
            match std::mem::replace(&mut s.state, State::Busy) {
                State::Ready(v) => return Ok(v),
                State::Gone => {
                    s.state = State::Gone;
                    return Err(gone);
                }
                State::Busy => {
                    let mut resolve = None;
                    let p = Promise::new(&mut |res, _| resolve = Some(res));
                    if let Some(r) = resolve {
                        s.waiters.push_back(r);
                    }
                    p
                }
            }
        };
        let _ = JsFuture::from(wait).await;
    }
}

/// Gives the value back (or drops it when `lock()` asked meanwhile, or `v` is `None`) and wakes the
/// next waiter.
pub(crate) fn release<T>(slot: &Shared<T>, v: Option<Box<T>>) {
    let next = {
        let mut s = slot.borrow_mut();
        s.state = match v {
            Some(v) if !s.drop_on_release => State::Ready(v),
            _ => State::Gone,
        };
        s.waiters.pop_front()
    };
    if let Some(r) = next {
        let _ = r.call0(&JsValue::NULL);
    }
}

/// Wakes every waiter (they then see `Gone`).
pub(crate) fn wake_all<T>(slot: &Shared<T>) {
    let waiters: Vec<Function> = slot.borrow_mut().waiters.drain(..).collect();
    for r in waiters {
        let _ = r.call0(&JsValue::NULL);
    }
}

// --- pastes (D72): the same methods on both classes ---------------------------------------------

/// Copies a `Uint8Array` the page hands over (a paste's text or file) into a wiped buffer and zeroes
/// the JS array.
pub(crate) fn take_bytes(a: &Uint8Array) -> pvault_core::secret::SecretBytes {
    let mut buf = pvault_core::secret::SecretBytes::zeroed(a.length() as usize);
    a.copy_to(buf.expose_secret_mut());
    a.fill(0, 0, a.length());
    buf
}

/// A lifetime from JS (`number` ms, or `null` = never expires): a whole, non-negative number.
pub(crate) fn lifetime_ms(v: Option<f64>) -> Result<Option<u64>, Code> {
    match v {
        None => Ok(None),
        Some(ms) if ms.is_finite() && ms >= 0.0 && ms.fract() == 0.0 && ms <= 9.0e15 => {
            Ok(Some(ms as u64))
        }
        Some(_) => Err("paste_invalid_lifetime"),
    }
}

/// The paste methods (D72, paste.md §8.6, §8.7) of a session class with `read`/`call` helpers and a
/// session whose `paste_parts()` gives the core client and the sealed pastes
/// (`crate::client::pastes`). Used by `VaultSession` (extension) and `WebSession` (viewer, D72 P6:
/// pastes are the one thing the viewer may write).
macro_rules! paste_methods {
    ($class:ident) => {
        #[wasm_bindgen::prelude::wasm_bindgen]
        impl $class {
            /// The account's paste root (crypto §23.2): JSON `{state: "missing" | "ready" |
            /// "needs_reset", paste_root_epoch, user_key_epoch}`. `paste_root_rollback`: the server
            /// serves a root older than one this device verified (raise the alert, don't lock).
            /// Persist the device state afterwards (the root HWM).
            #[wasm_bindgen(js_name = pasteRootStatus, unchecked_return_type = "Promise<string>")]
            pub fn paste_root_status(&self) -> js_sys::Promise {
                self.call(|mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::root_status(c).await
                    };
                    (s, r)
                })
            }

            /// Verifies and opens the paste root, or creates it; resolves to the root epoch. Persist
            /// the device state afterwards. Errors: `paste_root_stale_epoch` (needs a reset),
            /// `paste_root_rollback`, `paste_root_signature_invalid`, api codes.
            #[wasm_bindgen(js_name = ensurePasteRoot, unchecked_return_type = "Promise<number>")]
            pub fn ensure_paste_root(&self) -> js_sys::Promise {
                self.call(|mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::ensure_root(c).await
                    };
                    (s, r)
                })
            }

            /// Resets the paste root (every paste of the account is deleted, api §18.3); resolves to
            /// the new root epoch. Persist the device state afterwards.
            #[wasm_bindgen(js_name = resetPasteRoot, unchecked_return_type = "Promise<number>")]
            pub fn reset_paste_root(&self) -> js_sys::Promise {
                self.call(|mut s| async move {
                    let r = {
                        let (c, ram) = s.paste_parts();
                        $crate::client::pastes::reset_root(c, ram).await
                    };
                    (s, r)
                })
            }

            /// The account's devices for "Send to <device>" and sender names (`GET
            /// /v1/paste-devices`, api §18.5a): JSON `{device_id (this device), devices: [{device_id,
            /// name, platform}]}`, non-revoked only. Names are display text.
            #[wasm_bindgen(js_name = pasteDevices, unchecked_return_type = "Promise<string>")]
            pub fn paste_devices(&self) -> js_sys::Promise {
                self.call(|mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::devices(c).await
                    };
                    (s, r)
                })
            }

            /// The server's paste file limit in bytes (`GET /v1/meta`), else 100 MiB.
            #[wasm_bindgen(js_name = pasteMaxFileBytes, unchecked_return_type = "Promise<number>")]
            pub fn paste_max_file_bytes(&self) -> js_sys::Promise {
                self.call(|mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::max_file_bytes(c)
                            .await
                            .map(|n| n as f64)
                    };
                    (s, r)
                })
            }

            /// The server's paste lifetime cap in seconds (`GET /v1/meta`, D90), `null` = no cap:
            /// only then is "never" offered.
            #[wasm_bindgen(js_name = pasteMaxLifetimeS)]
            pub fn paste_max_lifetime_s(&self) -> js_sys::Promise {
                self.call(|mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::max_lifetime_s(c).await.map(|n| {
                            n.map_or(wasm_bindgen::JsValue::NULL, |v| {
                                wasm_bindgen::JsValue::from_f64(v as f64)
                            })
                        })
                    };
                    (s, r)
                })
            }

            /// Seals a paste under the open root and keeps it for `uploadPaste`. `draftJson`:
            /// `{file: null | {name, mime, width?, height?}, secret, once, pinned, lifetime_ms
            /// (null = never), lifetime_chosen, target (device id or null), title?, source?,
            /// page_url?, auto_secret, max_file_bytes?}`; `content` the text (UTF-8) or the file's
            /// bytes, zeroed before this returns once the session is free; on `busy` / `locked` it is
            /// left untouched (retry with it, or zero it). Answers JSON `{paste_id, auto_secret, one_time,
            /// lifetime_ms}`. Errors: `bad_draft`, `not_utf8`, `paste_file_too_large`,
            /// `paste_root_not_open`, `too_many_prepared`, the body codes.
            #[wasm_bindgen(js_name = preparePaste)]
            pub fn prepare_paste(
                &self,
                #[wasm_bindgen(js_name = draftJson)] draft_json: String,
                content: &js_sys::Uint8Array,
            ) -> Result<String, wasm_bindgen::JsError> {
                $crate::client::js::read_taking(&self.slot, content, |s, bytes| {
                    let draft = $crate::client::pastes::draft(&draft_json, bytes)?;
                    let (c, ram) = s.paste_parts();
                    $crate::client::pastes::prepare(c, ram, draft)
                })
                .map_err($crate::js_err)
            }

            /// Uploads a prepared paste (create, parts, complete; call again after a failure: only
            /// what the server lacks is sent). Resolves to its summary JSON. `paste_root_epoch`:
            /// another device reset the root; prepare it again.
            #[wasm_bindgen(js_name = uploadPaste, unchecked_return_type = "Promise<string>")]
            pub fn upload_paste(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, ram) = s.paste_parts();
                        $crate::client::pastes::upload(c, ram, &paste_id).await
                    };
                    (s, r)
                })
            }

            /// One step of an upload: the create, at most one 8 MiB part, or the complete, so other
            /// calls can run between the steps. JSON `{done: false, sent, total}`, then `{done:
            /// true, paste: summary}`. Call it again until done (after a failure too).
            #[wasm_bindgen(js_name = uploadPasteStep, unchecked_return_type = "Promise<string>")]
            pub fn upload_paste_step(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, ram) = s.paste_parts();
                        $crate::client::pastes::upload_step(c, ram, &paste_id).await
                    };
                    (s, r)
                })
            }

            /// One step of a file download: opens the paste (a Secret one only with `reveal`), then
            /// fetches the next 8 MiB of its encrypted blob into RAM. JSON `{done, received, total}`;
            /// once done, `pasteFileTake` gives the bytes. At most 2 downloads at once.
            #[wasm_bindgen(js_name = pasteFileStep, unchecked_return_type = "Promise<string>")]
            pub fn paste_file_step(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
                reveal: bool,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, ram) = s.paste_parts();
                        $crate::client::pastes::file_step(c, ram, &paste_id, reveal).await
                    };
                    (s, r)
                })
            }

            /// **Content.** The decrypted bytes of a finished `pasteFileStep` download (every check
            /// of crypto §23.5); the encrypted copy is dropped either way.
            #[wasm_bindgen(js_name = pasteFileTake)]
            pub fn paste_file_take(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> Result<js_sys::Uint8Array, wasm_bindgen::JsError> {
                self.read(|s| {
                    let (c, ram) = s.paste_parts();
                    $crate::client::pastes::file_take(c, ram, &paste_id)
                        .map(|b| js_sys::Uint8Array::from(b.expose_secret()))
                })
            }

            /// Forgets a download in progress; `true` when one was held.
            #[wasm_bindgen(js_name = dropPasteFile)]
            pub fn drop_paste_file(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> Result<bool, wasm_bindgen::JsError> {
                self.read(|s| {
                    let (_, ram) = s.paste_parts();
                    $crate::client::pastes::file_drop(ram, &paste_id)
                })
            }

            /// Forgets a prepared paste that won't be uploaded; `true` when one was held.
            #[wasm_bindgen(js_name = dropPreparedPaste)]
            pub fn drop_prepared_paste(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> Result<bool, wasm_bindgen::JsError> {
                self.read(|s| {
                    let (_, ram) = s.paste_parts();
                    $crate::client::pastes::drop_prepared(ram, &paste_id)
                })
            }

            /// `GET /v1/pastes`, then opens the readable pastes not opened yet (never a one-time
            /// one). JSON `{seq, device_id, entries: [summary]}`, summary = `{paste_id,
            /// sender_device_id, from_this_device, target_device_id, to_this_device, created_at,
            /// client_created_at (the sender's clock, for `pasteIsLive`), expires_at, pinned, one_time, taken, state ("not_opened" | "opened" | "unreadable"),
            /// unreadable, secret, kind ("text" | "image" | "file"), size, title, file_name, mime,
            /// preview (≤ 200 characters, never for a Secret paste), preview_truncated, page_url,
            /// link, source, has_file}` (`sender_name`, `target_name` always null). Not a secret
            /// beyond the previews.
            #[wasm_bindgen(js_name = listPastes, unchecked_return_type = "Promise<string>")]
            pub fn list_pastes(&self) -> js_sys::Promise {
                self.call(|mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::list(c).await
                    };
                    (s, r)
                })
            }

            /// The account's paste `seq` at the last list (compare with a socket nudge's), or
            /// `undefined` before the first list.
            #[wasm_bindgen(js_name = pasteSeq)]
            pub fn paste_seq(&self) -> Result<Option<f64>, wasm_bindgen::JsError> {
                self.read(|s| {
                    let (c, _) = s.paste_parts();
                    Ok($crate::client::pastes::seq(c).map(|n| n as f64))
                })
            }

            /// Opens one paste (one-time ones: `paste_one_time`, take them); its summary JSON.
            #[wasm_bindgen(js_name = openPaste, unchecked_return_type = "Promise<string>")]
            pub fn open_paste(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::open(c, &paste_id).await
                    };
                    (s, r)
                })
            }

            /// **A secret.** JSON `{paste_id, text, secret}` of a text paste, on an explicit
            /// action only (copy, reveal). A Secret paste needs `reveal: true` (`reveal_required`);
            /// a one-time paste must be taken first (`paste_one_time`).
            #[wasm_bindgen(js_name = pasteText, unchecked_return_type = "Promise<string>")]
            pub fn paste_text(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
                reveal: bool,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::text(c, &paste_id, reveal)
                            .await
                            .map(|z| wasm_bindgen::JsValue::from_str(&z))
                    };
                    (s, r)
                })
            }

            /// Takes a one-time paste (the server deletes it as it answers); its summary JSON,
            /// `taken: true`. Its content stays here until lock or delete.
            #[wasm_bindgen(js_name = takePaste, unchecked_return_type = "Promise<string>")]
            pub fn take_paste(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::take(c, &paste_id).await
                    };
                    (s, r)
                })
            }

            /// **Content.** The decrypted bytes of a file paste, on an explicit action only ("Save
            /// as", a preview the page asked for). A Secret file needs `reveal: true`.
            #[wasm_bindgen(js_name = pasteFile, unchecked_return_type = "Promise<Uint8Array>")]
            pub fn paste_file(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
                reveal: bool,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::file(c, &paste_id, reveal)
                            .await
                            .map(|b| {
                                wasm_bindgen::JsValue::from(js_sys::Uint8Array::from(
                                    b.expose_secret(),
                                ))
                            })
                    };
                    (s, r)
                })
            }

            /// Pins or unpins; the summary JSON.
            #[wasm_bindgen(js_name = setPastePinned, unchecked_return_type = "Promise<string>")]
            pub fn set_paste_pinned(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
                pinned: bool,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::pin(c, &paste_id, pinned).await
                    };
                    (s, r)
                })
            }

            /// A new lifetime from now: `lifetimeMs` 60 s – 366 days, or `null` = never expires
            /// ("Keep forever"); the summary JSON. `paste_invalid_lifetime` otherwise.
            #[wasm_bindgen(js_name = setPasteExpiry, unchecked_return_type = "Promise<string>")]
            pub fn set_paste_expiry(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
                #[wasm_bindgen(js_name = lifetimeMs)] lifetime_ms: Option<f64>,
            ) -> js_sys::Promise {
                let lifetime = match $crate::client::js::lifetime_ms(lifetime_ms) {
                    Ok(l) => l,
                    Err(c) => return $crate::client::js::reject(c),
                };
                self.call(move |mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::expiry(c, &paste_id, lifetime).await
                    };
                    (s, r)
                })
            }

            /// Deletes a paste (on every device).
            #[wasm_bindgen(js_name = deletePaste, unchecked_return_type = "Promise<void>")]
            pub fn delete_paste(
                &self,
                #[wasm_bindgen(js_name = pasteId)] paste_id: String,
            ) -> js_sys::Promise {
                self.call(move |mut s| async move {
                    let r = {
                        let (c, _) = s.paste_parts();
                        $crate::client::pastes::delete(c, &paste_id)
                            .await
                            .map(|()| wasm_bindgen::JsValue::UNDEFINED)
                    };
                    (s, r)
                })
            }

            /// Whether `text` (UTF-8, zeroed before this returns once the session is free; untouched
            /// on `busy` / `locked`) equals a vault secret (crypto
            /// §23.7: exact after trimming; a hint, paste.md §6). The first call after an unlock
            /// builds the match set.
            #[wasm_bindgen(js_name = matchesVaultSecret)]
            pub fn matches_vault_secret(
                &self,
                text: &js_sys::Uint8Array,
            ) -> Result<bool, wasm_bindgen::JsError> {
                $crate::client::js::read_taking_secret(&self.slot, text, |s, text| {
                    let (c, _) = s.paste_parts();
                    $crate::client::pastes::matches_vault_secret(c, &text)
                })
                .map_err($crate::js_err)
            }

            /// **A secret** (the session token): the socket's `{"t":"auth","token":…}` (api §18.5),
            /// to send on `/v1/ws` once the server identity is checked, and again after every token
            /// refresh. A cookie (`web`) session has none: `not_signed_in`.
            #[wasm_bindgen(js_name = pasteWsAuthMessage, unchecked_return_type = "string")]
            pub fn paste_ws_auth_message(
                &self,
            ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsError> {
                self.read(|s| {
                    let (c, _) = s.paste_parts();
                    $crate::client::pastes::ws_auth_message(c)
                        .map(|z| wasm_bindgen::JsValue::from_str(&z))
                })
            }
        }
    };
}
pub(crate) use paste_methods;

// The extension's classes (feature `extension`): the viewer's build has none of them (D38).
#[cfg(feature = "extension")]
mod ext;
#[cfg(feature = "extension")]
pub use ext::{Enrolment, VaultSession};

#[wasm_bindgen(typescript_custom_section)]
const TS_SEND: &str = r#"
/** The extension's transport: one API request to the server, the response in full. Rejecting = no
 * response (the binding reports `transport`). Header names are lower-case. */
export type SendFn = (req: {
  method: string;
  path: string;
  headers: [string, string][];
  body: Uint8Array | null;
}) => Promise<{ status: number; headers: [string, string][]; body: Uint8Array }>;

/** The extension's device key (crypto §8.1): a non-extractable WebCrypto key in IndexedDB. `alg` is
 * the `sign_alg` code (1 = Ed25519, 2 = ECDSA P-256), `publicKey` the raw public key (32 B, or 65 B
 * uncompressed SEC1), `sign` signs a message (64 B; P-256 as P1363 `r ‖ s`, the binding normalises to
 * low-S and checks it before sending). */
export interface DeviceKey {
  alg: 1 | 2;
  publicKey: Uint8Array;
  sign: (message: Uint8Array) => Promise<Uint8Array>;
}
"#;

#[cfg(test)]
mod tests {
    use pvault_core::client::Method;
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    fn js_fn(body: &str) -> Function {
        Function::new_with_args("req", body)
    }

    fn request(body: Option<&[u8]>) -> Request {
        Request {
            method: Method::Post,
            path: "/v1/prelogin".into(),
            headers: vec![("pvault-client".into(), "extension/0.4.0".into())],
            body: body.map(<[u8]>::to_vec),
        }
    }

    #[test]
    async fn transport_round_trip_and_wipes() {
        // The function keeps the request so the test can look at it afterwards.
        let send = js_fn(
            "globalThis.__pvLast = req; \
             return Promise.resolve({status: 201, headers: [['Content-Type', 'application/json']], \
             body: (globalThis.__pvBody = new Uint8Array([123, 125]))});",
        );
        let t = JsTransport { send };
        let r = t.send(request(Some(b"secret-body"))).await.unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(
            r.headers,
            [("content-type".to_owned(), "application/json".to_owned())]
        );
        assert_eq!(r.body, b"{}");
        let global = js_sys::global();
        let last = Reflect::get(&global, &"__pvLast".into()).unwrap();
        let get = |k: &str| Reflect::get(&last, &k.into()).unwrap();
        assert_eq!(get("method").as_string().unwrap(), "POST");
        assert_eq!(get("path").as_string().unwrap(), "/v1/prelogin");
        let sent: Uint8Array = get("body").dyn_into().unwrap();
        assert!(sent.to_vec().iter().all(|&b| b == 0), "request body zeroed");
        assert_eq!(sent.length(), 11);
        let got: Uint8Array = Reflect::get(&global, &"__pvBody".into())
            .unwrap()
            .dyn_into()
            .unwrap();
        assert_eq!(got.to_vec(), [0, 0], "response body zeroed in JS");
        // No body: null.
        t.send(request(None)).await.unwrap();
        let last = Reflect::get(&global, &"__pvLast".into()).unwrap();
        assert!(Reflect::get(&last, &"body".into()).unwrap().is_null());
    }

    #[test]
    async fn transport_errors() {
        for body in [
            "return Promise.reject(new Error('offline'));",
            "throw new Error('sync throw');",
            "return 5;",
            "return Promise.resolve({status: 'x', headers: [], body: new Uint8Array()});",
            "return Promise.resolve({status: 200, headers: [['a']], body: new Uint8Array()});",
            "return Promise.resolve({status: 200, headers: [], body: 'text'});",
        ] {
            let t = JsTransport { send: js_fn(body) };
            assert!(t.send(request(None)).await.is_err(), "{body}");
        }
        let t = JsTransport {
            send: js_fn("return Promise.reject(new Error('offline'));"),
        };
        assert!(matches!(
            t.send(request(None)).await,
            Err(TransportError::Connect(_))
        ));
    }

    /// `{alg, publicKey, sign}` from JS: the signature comes from the JS promise and is checked.
    #[test]
    async fn device_key_signs_through_the_js_promise() {
        use pvault_core::client::{DeviceSigner, SoftwareSigner};
        let k = SoftwareSigner::generate(&mut pvault_core::rng::OsRng).unwrap();
        let sig = k.sign(b"message").unwrap();
        let obj = js_sys::Object::new();
        let set = |n: &str, v: &JsValue| {
            Reflect::set(&obj, &n.into(), v).unwrap();
        };
        set("alg", &JsValue::from(1));
        set("publicKey", &Uint8Array::from(&k.public_key()[..]));
        let hex: String = sig.iter().map(|b| format!("{b},")).collect();
        let f = Function::new_with_args(
            "m",
            &format!("return Promise.resolve(new Uint8Array([{hex}]));"),
        );
        set("sign", &f);
        let signer = device_key(&obj).unwrap();
        assert!(signer.sign(b"message").is_err(), "no synchronous signing");
        assert_eq!(signer.sign_async(b"message").await.unwrap(), sig);
        assert!(signer.sign_async(b"other").await.is_err(), "checked");
        set(
            "sign",
            &Function::new_with_args("m", "return Promise.reject(new Error('x'));"),
        );
        assert!(
            device_key(&obj)
                .unwrap()
                .sign_async(b"message")
                .await
                .is_err()
        );
        set("alg", &JsValue::from(2));
        assert_eq!(device_key(&obj).err(), Some("bad_device_key"));
        assert_eq!(device_key(&JsValue::NULL).err(), Some("bad_device_key"));
    }

    /// D72 (paste phase 4 review): bytes the page hands to a synchronous read are taken only once the
    /// session is free. While an async call holds it (`busy`) or it is being dropped (`locked`) the
    /// page's array is left as it was, so a retry seals the real content, not zeros.
    #[test]
    fn busy_read_leaves_the_pages_bytes() {
        let slot = shared(0_u32);
        let a = Uint8Array::from(&b"synthetic paste"[..]);
        let t = Uint8Array::from(&b"synthetic text"[..]);
        slot.borrow_mut().state = State::Busy;
        let r = read_taking(&slot, &a, |_, b| Ok(b.expose_secret().to_vec()));
        assert_eq!(r.err(), Some("busy"));
        assert_eq!(a.to_vec(), b"synthetic paste");
        let r = read_taking_secret(&slot, &t, |_, s| Ok(s.expose_secret().len()));
        assert_eq!(r.err(), Some("busy"));
        assert_eq!(t.to_vec(), b"synthetic text");
        // Being dropped: `locked`, untouched as well.
        slot.borrow_mut().drop_on_release = true;
        assert_eq!(read_taking(&slot, &a, |_, _| Ok(())).err(), Some("locked"));
        assert_eq!(a.to_vec(), b"synthetic paste");
        // Free again: the retry gets the real bytes, and the page's array is zeroed.
        {
            let mut s = slot.borrow_mut();
            s.drop_on_release = false;
            s.state = State::Ready(Box::new(0));
        }
        let r = read_taking(&slot, &a, |v, b| {
            *v += 1;
            Ok(b.expose_secret().to_vec())
        });
        assert_eq!(r.unwrap(), b"synthetic paste");
        assert!(a.to_vec().iter().all(|&b| b == 0));
        assert_eq!(
            read_taking_secret(&slot, &t, |_, s| Ok(s.expose_secret().to_owned())).unwrap(),
            "synthetic text"
        );
        assert!(t.to_vec().iter().all(|&b| b == 0));
        let bad = Uint8Array::from(&[0xff_u8, 0xfe][..]);
        assert_eq!(
            read_taking_secret(&slot, &bad, |_, _| Ok(())).err(),
            Some("not_utf8")
        );
        assert!(bad.to_vec().iter().all(|&b| b == 0));
        // Gone: `locked`, untouched.
        slot.borrow_mut().state = State::Gone;
        let c = Uint8Array::from(&[1_u8, 2][..]);
        assert_eq!(read_taking(&slot, &c, |_, _| Ok(())).err(), Some("locked"));
        assert_eq!(c.to_vec(), [1, 2]);
    }

    /// D72: paste content handed over by JS is copied and the JS array zeroed; lifetimes are whole,
    /// non-negative numbers of ms (or null = never).
    #[test]
    fn paste_bytes_are_wiped_and_lifetimes_checked() {
        let a = Uint8Array::from(&[1_u8, 2, 3][..]);
        assert_eq!(take_bytes(&a).expose_secret(), [1, 2, 3]);
        assert!(a.to_vec().iter().all(|&b| b == 0));
        assert_eq!(take_bytes(&Uint8Array::new_with_length(0)).len(), 0);
        assert_eq!(lifetime_ms(None), Ok(None));
        assert_eq!(lifetime_ms(Some(600_000.0)), Ok(Some(600_000)));
        for bad in [-1.0, 1.5, f64::NAN, f64::INFINITY, 1.0e16] {
            assert_eq!(
                lifetime_ms(Some(bad)),
                Err("paste_invalid_lifetime"),
                "{bad}"
            );
        }
        assert_eq!(
            crate::parse_ws_message(r#"{"t":"paste","seq":2}"#),
            r#"{"seq":2,"t":"paste"}"#
        );
    }

    #[test]
    fn secrets_from_js_are_wiped() {
        let a = Uint8Array::from(&b"correct horse"[..]);
        assert_eq!(take_secret(&a).unwrap().expose_secret(), "correct horse");
        assert!(a.to_vec().iter().all(|&b| b == 0));
        let bad = Uint8Array::from(&[0xff_u8, 0x41][..]);
        assert_eq!(take_secret(&bad).err(), Some("not_utf8"));
        assert!(bad.to_vec().iter().all(|&b| b == 0));
    }

    #[cfg(feature = "extension")]
    #[test]
    async fn unlock_refuses_a_bad_state_before_any_request() {
        let send = js_fn("globalThis.__pvCalled = true; return Promise.reject(new Error('no'));");
        let mp = Uint8Array::from(&b"synthetic"[..]);
        let p = VaultSession::unlock(send, "extension/0.4.0".into(), b"junk", &mp, JsValue::NULL);
        assert!(
            mp.to_vec().iter().all(|&b| b == 0),
            "MP wiped synchronously"
        );
        let err = JsFuture::from(p).await.unwrap_err();
        let msg = Reflect::get(&err, &"message".into()).unwrap();
        assert_eq!(msg.as_string().unwrap(), "bad_device_state");
        assert!(
            Reflect::get(&js_sys::global(), &"__pvCalled".into())
                .unwrap()
                .is_undefined()
        );
    }

    #[test]
    async fn one_call_at_a_time_and_lock_drops() {
        let slot = shared(7u32);
        let a = acquire(&slot, "gone").await.unwrap();
        assert!(matches!(slot.borrow().state, State::Busy));
        // A second caller waits until the first gives the value back.
        let s2 = slot.clone();
        let waiter = future_to_promise(async move {
            let v = acquire(&s2, "gone").await.map_err(JsValue::from)?;
            let n = *v;
            release(&s2, Some(v));
            Ok(JsValue::from(n))
        });
        release(&slot, Some(a));
        assert_eq!(JsFuture::from(waiter).await.unwrap().as_f64(), Some(7.0));
        // lock() while busy: the value is dropped on release, waiters see `gone`.
        let a = acquire(&slot, "gone").await.unwrap();
        slot.borrow_mut().drop_on_release = true;
        release(&slot, Some(a));
        assert!(matches!(slot.borrow().state, State::Gone));
        assert_eq!(acquire(&slot, "gone").await.err(), Some("gone"));
    }
}
