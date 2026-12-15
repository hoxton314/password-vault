//! URL matching for the extension and the viewer (url-matching.md §7.1, §8, §12).
//!
//! Phase 1 sketch: the items' URL entries come in as JSON and the result goes out as JSON. From
//! Phase 3 the unlocked vault's decrypted overviews stay inside WASM and JS passes only the page, so
//! [`UrlMatcher::match_web`]'s `items_json` parameter goes away.

use pvault_core::encoding::ItemId;
use pvault_core::matcher::{
    AllowedFrameOrigin, Context, ContextWarning, Flags, ItemUrls, MatchResult, Matcher,
    MatcherConfig, Tier, UrlEntry, WebMode, parse_cert_sha256,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::{Code, js_err};

/// One login item, as `match_web` reads it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemIn {
    /// Item id, base64url (the wire form).
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    last_used: Option<u64>,
    urls: Vec<EntryIn>,
    #[serde(default)]
    allowed_frame_origins: Vec<FrameOriginIn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryIn {
    /// `host`, `host+port`, `domain`, `prefix`, `regex`, `never`, or `android_app`.
    mode: String,
    value: String,
    /// `android_app` only: pinned signer digests.
    #[serde(default)]
    cert_sha256: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameOriginIn {
    origin: String,
    top: String,
}

#[derive(Serialize)]
struct ResultOut {
    matches: Vec<MatchOut>,
    siblings: Vec<SiblingOut>,
    context_warning: Option<&'static str>,
}

#[derive(Serialize)]
struct MatchOut {
    item_id: String,
    tier: &'static str,
    flags: Vec<&'static str>,
    entry_index: usize,
}

#[derive(Serialize)]
struct SiblingOut {
    item_id: String,
    flags: Vec<&'static str>,
    entry_index: usize,
    stored_host: String,
}

fn entry(e: EntryIn) -> UrlEntry {
    if e.mode == "android_app" {
        // A digest that doesn't parse makes the whole entry inert, as the core model does with an
        // entry it can't read (data-model.md §1.2): dropping only the bad digest could turn a pinned
        // entry into an unpinned one (security review 2026-11-12).
        match e
            .cert_sha256
            .iter()
            .map(|h| parse_cert_sha256(h))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(cert_sha256) => UrlEntry::AndroidApp {
                package: e.value,
                cert_sha256,
            },
            Err(_) => UrlEntry::Unreadable,
        }
    } else {
        UrlEntry::web(e.value, WebMode::from_wire(&e.mode))
    }
}

fn item(i: ItemIn) -> Result<ItemUrls, Code> {
    Ok(ItemUrls {
        id: ItemId::from_b64url(&i.id).map_err(|_| "bad_item_id")?,
        title: i.title,
        last_used: i.last_used,
        urls: i.urls.into_iter().map(entry).collect(),
        allowed_frame_origins: i
            .allowed_frame_origins
            .into_iter()
            .map(|a| AllowedFrameOrigin {
                origin: a.origin,
                top: a.top,
            })
            .collect(),
    })
}

fn tier(t: Tier) -> &'static str {
    match t {
        Tier::Prefix => "prefix",
        Tier::HostPort => "host+port",
        Tier::Host => "host",
        Tier::Regex => "regex",
        Tier::Domain => "domain",
    }
}

fn flags(f: &Flags) -> Vec<&'static str> {
    f.names()
}

fn result_json(r: &MatchResult) -> String {
    let out = ResultOut {
        matches: r
            .matches
            .iter()
            .map(|m| MatchOut {
                item_id: m.item_id.to_b64url(),
                tier: tier(m.tier),
                flags: flags(&m.flags),
                entry_index: m.entry_index,
            })
            .collect(),
        siblings: r
            .siblings
            .iter()
            .map(|s| SiblingOut {
                item_id: s.item_id.to_b64url(),
                flags: flags(&s.flags),
                entry_index: s.entry_index,
                stored_host: s.stored_host.clone(),
            })
            .collect(),
        context_warning: r.context_warning.as_ref().map(|w| match w {
            ContextWarning::WebContentInApp { .. } => "web_content_in_app",
            ContextWarning::PageNotMatchable(_) => "page_not_matchable",
            ContextWarning::TopNotMatchable(_) => "top_not_matchable",
        }),
    };
    serde_json::to_string(&out).unwrap_or_else(|_| unreachable!("plain structs serialize"))
}

/// The URL matcher with the bundled lists (PSL snapshot, trusted Android browsers, no-sibling hosts).
/// Keep one per session: it caches compiled regexes.
#[wasm_bindgen]
pub struct UrlMatcher(Matcher);

#[wasm_bindgen]
impl UrlMatcher {
    /// A matcher with the bundled lists plus the account's own no-sibling entries (exact hosts or
    /// `*.` + host, url-matching.md §8); pass `[]` for none.
    #[wasm_bindgen(constructor)]
    pub fn new(account_no_sibling_hosts: Vec<String>) -> UrlMatcher {
        UrlMatcher(Matcher::new(
            MatcherConfig::bundled().with_account_no_sibling_hosts(account_no_sibling_hosts),
        ))
    }

    /// Matches login items against a web document (url-matching.md §7.1).
    ///
    /// - `items_json`: `[{"id": "<base64url item id>", "title": "…", "last_used": 123,
    ///   "urls": [{"mode": "host", "value": "https://example.com/"}, {"mode": "android_app",
    ///   "value": "com.example", "cert_sha256": ["<hex>"]}], "allowed_frame_origins":
    ///   [{"origin": "https://pay.example", "top": "shop.example"}]}]`. `title`, `last_used` and
    ///   `allowed_frame_origins` are optional. These are decrypted overview fields; the JSON string
    ///   itself isn't wiped (Phase 3 keeps them in WASM).
    /// - `url`: the URL of the document holding the field (the frame, not the tab).
    /// - `top_url`: the tab's top-level URL when `url` is a frame, else `undefined`.
    ///
    /// Returns JSON, not a secret: `{"matches": [{"item_id", "tier", "flags", "entry_index"}],
    /// "siblings": [{"item_id", "flags", "entry_index", "stored_host"}], "context_warning": null |
    /// "page_not_matchable" | "top_not_matchable"}`, matches ranked best first. An item with empty
    /// `flags` may be offered inline; any flag means picker only or copy only (§8).
    ///
    /// Errors (`Error.message`): `bad_items_json`, `bad_item_id`.
    #[wasm_bindgen(js_name = matchWeb)]
    pub fn match_web(
        &self,
        items_json: &str,
        url: String,
        top_url: Option<String>,
    ) -> Result<String, JsError> {
        self.match_web_inner(items_json, url, top_url)
            .map_err(js_err)
    }
}

impl UrlMatcher {
    pub(crate) fn match_web_inner(
        &self,
        items_json: &str,
        url: String,
        top_url: Option<String>,
    ) -> Result<String, Code> {
        let items: Vec<ItemIn> = serde_json::from_str(items_json).map_err(|_| "bad_items_json")?;
        let items = items.into_iter().map(item).collect::<Result<Vec<_>, _>>()?;
        let r = self.0.match_items(&items, &Context::Web { url, top_url });
        Ok(result_json(&r))
    }
}

#[cfg(test)]
mod tests {
    use pvault_core::encoding::encode_b64url;
    use serde_json::{Value, json};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    fn id(n: u8) -> String {
        encode_b64url(&[n; 16])
    }

    /// Security review 2026-11-12: a pinned Android entry with a digest that doesn't parse is inert,
    /// never an unpinned entry.
    #[test]
    fn unparseable_cert_digest_makes_the_entry_inert() {
        let app = |digests: &[&str]| {
            entry(EntryIn {
                mode: "android_app".into(),
                value: "com.example.app".into(),
                cert_sha256: digests.iter().map(|d| (*d).to_owned()).collect(),
            })
        };
        let good = "ab".repeat(32);
        assert_eq!(
            app(&[&good]),
            UrlEntry::AndroidApp {
                package: "com.example.app".into(),
                cert_sha256: vec![[0xab; 32]],
            }
        );
        assert_eq!(app(&[&good, "not-hex"]), UrlEntry::Unreadable);
        assert_eq!(app(&["ab"]), UrlEntry::Unreadable);
        // No digest at all stays what was written: an unpinned entry.
        assert_eq!(
            app(&[]),
            UrlEntry::AndroidApp {
                package: "com.example.app".into(),
                cert_sha256: vec![],
            }
        );
        // Through the JSON API: the inert entry keeps its index, so the web entry is still index 1.
        let m = UrlMatcher::new(vec![]);
        let items = json!([{"id": id(1), "urls": [
            {"mode": "android_app", "value": "com.example.app", "cert_sha256": ["zz"]},
            {"mode": "host", "value": "https://example.com/"}
        ]}]);
        let out: Value = serde_json::from_str(
            &m.match_web_inner(&items.to_string(), "https://example.com/".into(), None)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(out["matches"][0]["entry_index"], 1);
    }

    #[test]
    fn ranks_and_flags_through_json() {
        let m = UrlMatcher::new(vec![]);
        let items = json!([
            {"id": id(1), "title": "domain", "urls": [{"mode": "domain", "value": "https://example.com/"}]},
            {"id": id(2), "title": "host", "urls": [{"mode": "host", "value": "https://login.example.com/"}]},
            {"id": id(3), "urls": [{"mode": "host", "value": "https://other.example.org/"}]},
            {"id": id(4), "urls": [{"mode": "host", "value": "https://git.example.com/"}]}
        ]);
        let out: Value = serde_json::from_str(
            &m.match_web_inner(
                &items.to_string(),
                "https://login.example.com/x".into(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let matches: Vec<&str> = out["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["item_id"].as_str().unwrap())
            .collect();
        assert_eq!(
            matches,
            [id(2), id(1)],
            "host ranks above domain; item 3 is no match"
        );
        assert_eq!(out["matches"][0]["tier"], "host");
        assert_eq!(out["matches"][0]["flags"], json!([]));
        assert_eq!(out["siblings"][0]["item_id"], id(4));
        assert_eq!(out["siblings"][0]["stored_host"], "git.example.com");
        assert_eq!(out["context_warning"], Value::Null);

        let http: Value = serde_json::from_str(
            &m.match_web_inner(&items.to_string(), "http://login.example.com/".into(), None)
                .unwrap(),
        )
        .unwrap();
        assert!(
            http["matches"].as_array().unwrap().is_empty(),
            "https entries never match an http page (D39)"
        );
    }

    #[test]
    fn bad_input_is_refused() {
        let m = UrlMatcher::new(vec![]);
        assert_eq!(
            m.match_web_inner("{", "https://a.example/".into(), None)
                .err(),
            Some("bad_items_json")
        );
        let bad_id = json!([{"id": "x", "urls": []}]).to_string();
        assert_eq!(
            m.match_web_inner(&bad_id, "https://a.example/".into(), None)
                .err(),
            Some("bad_item_id")
        );
        let ok: Value =
            serde_json::from_str(&m.match_web_inner("[]", "about:blank".into(), None).unwrap())
                .unwrap();
        assert_eq!(ok["context_warning"], "page_not_matchable");
    }
}
