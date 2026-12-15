//! The client view glue around the matcher (url-matching.md §7.1, §8): matching over the decrypted
//! overviews of an unlocked account, the popup's search list, and the JSON shapes of both, as the
//! extension reads them (`extension/src/offscreen/wasm-api.ts`). Pure functions over
//! `(vault, item, overview)` rows, so they run (and are tested) without a server. Shared by
//! `pvault-wasm` (the standalone extension) and the Linux daemon (the paired extension, D65), so both
//! answer with the same shapes.
//!
//! Nothing here is a secret: titles, usernames and hosts come from overviews. Passwords, OTP seeds and
//! codes are read by the callers, on demand.

use std::collections::HashMap;

use super::{
    AllowedFrameOrigin as MatcherFrameOrigin, Context, ContextWarning, Flags, ItemUrls,
    MatchResult, Matcher, Tier, normalise, normalise_origin, normalise_top, registrable_domain,
    validate_allowed_frame_origin,
};
use crate::encoding::{ItemId, VaultId};
use crate::model::{
    AllowedFrameOrigin, Extra, LoginOverview, OtpKind, Overview, OverviewBody, UrlEntry,
};
use serde::Serialize;

/// One item of the unlocked account, as the views read it.
pub struct Row {
    /// The vault.
    pub vault_id: VaultId,
    /// The item.
    pub item_id: ItemId,
    /// Its decrypted overview.
    pub overview: Overview,
}

impl Row {
    fn login(&self) -> Option<&LoginOverview> {
        match &self.overview.body {
            OverviewBody::Login(l) => Some(l),
            _ => None,
        }
    }
}

/// The matcher's result mapped back to `(vault, item)`.
pub struct WebMatches<'a> {
    /// Matches, best first, with their tier and flags.
    pub matches: Vec<(&'a Row, Tier, Flags)>,
    /// Siblings (url-matching.md §8 sibling hint), with their flags and stored host.
    pub siblings: Vec<(&'a Row, Flags, String)>,
    /// The context warning's JSON name, if any.
    pub warning: Option<&'static str>,
    /// The frame's host when it is `https` (form-fill.md §10.6: match rows carry the corrections of
    /// this host only).
    pub host: Option<String>,
}

/// Runs the matcher over every fill-eligible login in `rows` for a web document (url-matching.md
/// §7.1): `url` is the document holding the field, `top_url` the tab's top page when `url` is a frame.
///
/// Item ids are unique per account in practice, but the matcher keys on the item id alone, so an id that
/// appears in two vaults is left out (fail closed: such an item can't be told apart from its twin).
pub fn match_web<'a>(
    matcher: &Matcher,
    rows: &'a [Row],
    url: &str,
    top_url: Option<&str>,
) -> WebMatches<'a> {
    let mut by_id: HashMap<ItemId, Option<&Row>> = HashMap::new();
    for r in rows {
        by_id
            .entry(r.item_id)
            .and_modify(|e| *e = None)
            .or_insert(Some(r));
    }
    let items: Vec<ItemUrls> = by_id
        .values()
        .flatten()
        .filter_map(|r| ItemUrls::from_overview(r.item_id, &r.overview, None))
        .collect();
    let result = matcher.match_items(
        &items,
        &Context::Web {
            url: url.to_owned(),
            top_url: top_url.map(str::to_owned),
        },
    );
    let mut m = map_back(&result, &by_id);
    m.host = crate::formfill::teach::teach_host(url).ok();
    m
}

fn map_back<'a>(r: &MatchResult, by_id: &HashMap<ItemId, Option<&'a Row>>) -> WebMatches<'a> {
    let row = |id: &ItemId| by_id.get(id).copied().flatten();
    WebMatches {
        matches: r
            .matches
            .iter()
            .filter_map(|m| row(&m.item_id).map(|x| (x, m.tier, m.flags)))
            .collect(),
        siblings: r
            .siblings
            .iter()
            .filter_map(|s| row(&s.item_id).map(|x| (x, s.flags, s.stored_host.clone())))
            .collect(),
        warning: r.context_warning.as_ref().map(|w| match w {
            ContextWarning::WebContentInApp { .. } => "web_content_in_app",
            ContextWarning::PageNotMatchable(_) => "page_not_matchable",
            ContextWarning::TopNotMatchable(_) => "top_not_matchable",
        }),
        host: None,
    }
}

/// How one item may be used in a context (url-matching.md §8, "What the clients may do").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// A match without `copy_only`: may be filled (inline only when it has no flag at all).
    Fill,
    /// A sibling without `copy_only`: fill only after the popup's confirm sheet (§8 sibling hint).
    SiblingFill,
    /// A match or sibling with `copy_only` (cross-origin frame not allowed, D49).
    CopyOnly,
    /// Neither a match nor a sibling.
    NoMatch,
}

/// The use of `(vault, item)` in this context: the matcher runs again for exactly this item (the
/// fill path never trusts a result JS kept from an earlier `matchWeb`).
pub fn use_of(
    matcher: &Matcher,
    rows: &[Row],
    vault_id: &VaultId,
    item_id: &ItemId,
    url: &str,
    top_url: Option<&str>,
) -> Use {
    let m = match_web(matcher, rows, url, top_url);
    let same = |r: &Row| r.vault_id == *vault_id && r.item_id == *item_id;
    if let Some((_, _, f)) = m.matches.iter().find(|(r, _, _)| same(r)) {
        return if f.copy_only {
            Use::CopyOnly
        } else {
            Use::Fill
        };
    }
    if let Some((_, f, _)) = m.siblings.iter().find(|(r, _, _)| same(r)) {
        return if f.copy_only {
            Use::CopyOnly
        } else {
            Use::SiblingFill
        };
    }
    Use::NoMatch
}

// --- JSON -----------------------------------------------------------------------------------------

#[derive(Serialize)]
struct FlagsOut {
    insecure_page: bool,
    cross_origin_frame: bool,
    copy_only: bool,
    app_unpinned: bool,
    non_unique_host: bool,
    possibly_framed: bool,
}

impl From<Flags> for FlagsOut {
    fn from(f: Flags) -> Self {
        Self {
            insecure_page: f.insecure_page,
            cross_origin_frame: f.cross_origin_frame,
            copy_only: f.copy_only,
            app_unpinned: f.app_unpinned,
            non_unique_host: f.non_unique_host,
            possibly_framed: f.possibly_framed,
        }
    }
}

#[derive(Serialize)]
struct ItemOut<'a> {
    vault_id: String,
    item_id: String,
    title: &'a str,
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier: Option<&'static str>,
    flags: FlagsOut,
    has_totp: bool,
    /// D24: using the password or code needs the `MP` again (`reauthenticate`).
    sensitive: bool,
    /// Siblings only: the host the item is stored for.
    #[serde(skip_serializing_if = "Option::is_none")]
    stored_host: Option<&'a str>,
    /// Phase 6 (PHASE6-IPC §3): only from [`matches_json_with_rotation`].
    #[serde(skip_serializing_if = "Option::is_none")]
    rotation: Option<RotationFlags>,
    /// Matches only: the item's corrections for the frame's host (form-fill.md §10.6).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    field_corrections: Vec<CorrectionRow>,
}

/// A correction on a match row: `{id, kind, field}` (the host is the frame's).
#[derive(Serialize)]
struct CorrectionRow {
    id: String,
    kind: String,
    field: crate::formfill::FieldAnchor,
}

fn corrections_for(r: &Row, host: Option<&str>) -> Vec<CorrectionRow> {
    let (Some(l), Some(host)) = (r.login(), host) else {
        return Vec::new();
    };
    l.corrections()
        .filter(|c| c.host == host)
        .map(|c| CorrectionRow {
            id: c.id.to_b64url(),
            kind: c.kind.clone(),
            field: c.field.clone(),
        })
        .collect()
}

/// An entry's rotation flags (PHASE6-IPC §3 "Ordinary autofill during rotation"): `in_progress` =
/// rotation state `in_progress` (the extension suppresses its "Update password?" prompt);
/// `unconfirmed` = shown as an unconfirmed password change (PHASE6-IPC §4; label both passwords).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RotationFlags {
    /// Rotation state `in_progress`.
    pub in_progress: bool,
    /// Shown as an unconfirmed password change.
    pub unconfirmed: bool,
}

/// [`matches_json`] with each entry's `rotation: {in_progress, unconfirmed}` from `rotation`
/// (matches and siblings), PHASE6-IPC §3. Otherwise the same shape.
pub fn matches_json_with_rotation(
    m: &WebMatches<'_>,
    rotation: impl Fn(&Row) -> RotationFlags,
) -> String {
    let out = MatchesOut {
        matches: m
            .matches
            .iter()
            .map(|(r, t, f)| ItemOut {
                rotation: Some(rotation(r)),
                field_corrections: corrections_for(r, m.host.as_deref()),
                ..item_out(r, Some(*t), *f, None)
            })
            .collect(),
        siblings: m
            .siblings
            .iter()
            .map(|(r, f, h)| ItemOut {
                rotation: Some(rotation(r)),
                ..item_out(r, None, *f, Some(h))
            })
            .collect(),
        context_warning: m.warning,
    };
    to_json(&out)
}

#[derive(Serialize)]
struct MatchesOut<'a> {
    matches: Vec<ItemOut<'a>>,
    siblings: Vec<ItemOut<'a>>,
    context_warning: Option<&'static str>,
}

fn tier_name(t: Tier) -> &'static str {
    match t {
        Tier::Prefix => "prefix",
        Tier::HostPort => "host+port",
        Tier::Host => "host",
        Tier::Regex => "regex",
        Tier::Domain => "domain",
    }
}

fn has_totp(l: Option<&LoginOverview>) -> bool {
    l.is_some_and(|l| matches!(l.otp_kind, Some(OtpKind::Totp)))
}

fn item_out<'a>(
    r: &'a Row,
    tier: Option<Tier>,
    flags: Flags,
    stored_host: Option<&'a str>,
) -> ItemOut<'a> {
    let l = r.login();
    ItemOut {
        vault_id: r.vault_id.to_b64url(),
        item_id: r.item_id.to_b64url(),
        title: &r.overview.common.title,
        username: l.and_then(|l| l.username.as_deref()),
        tier: tier.map(tier_name),
        flags: flags.into(),
        has_totp: has_totp(l),
        sensitive: r.overview.common.details_need_reauth(),
        stored_host,
        rotation: None,
        field_corrections: Vec::new(),
    }
}

/// `matchWeb`'s JSON: matches ranked best first, then siblings, then the context warning.
pub fn matches_json(m: &WebMatches<'_>) -> String {
    let out = MatchesOut {
        matches: m
            .matches
            .iter()
            .map(|(r, t, f)| ItemOut {
                field_corrections: corrections_for(r, m.host.as_deref()),
                ..item_out(r, Some(*t), *f, None)
            })
            .collect(),
        siblings: m
            .siblings
            .iter()
            .map(|(r, f, h)| item_out(r, None, *f, Some(h)))
            .collect(),
        context_warning: m.warning,
    };
    to_json(&out)
}

#[derive(Serialize)]
struct SearchOut<'a> {
    vault_id: String,
    item_id: String,
    title: &'a str,
    username: Option<&'a str>,
    hosts: Vec<String>,
    has_totp: bool,
    sensitive: bool,
    /// [`icon_key`] of the login's icon, or `null`.
    icon: Option<String>,
}

/// The key of a login's icon for list rows (data-model §17): lower-case hex of
/// [`icon_hash`](crate::icon::icon_hash) of a structurally valid stored icon, else `None`. A client
/// caches decoded pixels in RAM under it and fetches them once per key (the WASM `itemIcon`); rows
/// carry the key, not the bytes, so a list of every login stays small (the paired extension gets
/// this JSON over native messaging, whose host-to-extension messages are capped at 1 MB).
pub fn icon_key(l: &LoginOverview) -> Option<String> {
    l.valid_icon()
        .map(|i| data_encoding::HEXLOWER.encode(&crate::icon::icon_hash(&i.png)))
}

fn hosts(l: &LoginOverview) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in &l.urls {
        if let UrlEntry::Web(w) = e
            && let Ok(n) = normalise(&w.value, true)
        {
            let h = n.host.to_string();
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// The popup's list: logins (not trashed) whose title, username or a stored host contains `query`
/// (case-insensitive; an empty query lists all), sorted by title. Each row carries `icon`
/// ([`icon_key`] or `null`); `matches_json` doesn't, because it also feeds the in-page UI, a
/// security surface that never shows an icon.
pub fn search_json(rows: &[Row], query: &str) -> String {
    let q = query.trim().to_lowercase();
    let mut out: Vec<SearchOut<'_>> = rows
        .iter()
        .filter(|r| !r.overview.common.is_trashed())
        .filter_map(|r| r.login().map(|l| (r, l)))
        .map(|(r, l)| SearchOut {
            vault_id: r.vault_id.to_b64url(),
            item_id: r.item_id.to_b64url(),
            title: &r.overview.common.title,
            username: l.username.as_deref(),
            hosts: hosts(l),
            has_totp: has_totp(Some(l)),
            sensitive: r.overview.common.details_need_reauth(),
            icon: icon_key(l),
        })
        .filter(|s| {
            q.is_empty()
                || s.title.to_lowercase().contains(&q)
                || s.username.is_some_and(|u| u.to_lowercase().contains(&q))
                || s.hosts.iter().any(|h| h.contains(&q))
        })
        .collect();
    out.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then_with(|| a.item_id.cmp(&b.item_id))
    });
    to_json(&out)
}

/// Serializes one of the view's plain structs (or a `serde_json::Value`) as compact JSON.
pub fn to_json<S: Serialize>(v: &S) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| unreachable!("plain structs serialize"))
}

/// The D49 confirm sheet's allowance (url-matching.md §3, §7.1): `origin` = the origin of the frame
/// document (`frame_origin`, a serialized origin or a URL's origin), `top` = the registrable domain of
/// `top_url` (its exact host when it has none). A frame of the top page's own origin is refused
/// (`not_cross_origin`); other errors are the matcher's normalisation codes.
pub fn frame_allowance(
    frame_origin: &str,
    top_url: &str,
) -> Result<AllowedFrameOrigin, &'static str> {
    let frame = normalise_origin(frame_origin).map_err(|e| e.code())?;
    let top = normalise(top_url, false).map_err(|e| e.code())?;
    if frame.same_origin(&top) {
        return Err("not_cross_origin");
    }
    let top_name = registrable_domain(&top.host).unwrap_or_else(|| top.host.to_string());
    let a = MatcherFrameOrigin {
        origin: frame.origin_string(),
        top: normalise_top(&top_name).map_err(|e| e.code())?,
    };
    validate_allowed_frame_origin(&a).map_err(|e| e.code())?;
    Ok(AllowedFrameOrigin {
        origin: a.origin,
        top: a.top,
        extra: Extra::default(),
    })
}

#[cfg(test)]
mod tests {
    use crate::matcher::MatcherConfig;
    use crate::model::{CommonOverview, FrameOriginEntry, WebEntry, WebMode};
    use serde_json::{Value, json};

    use super::*;

    fn vid(n: u8) -> VaultId {
        VaultId::from_bytes([n; 16])
    }

    fn iid(n: u8) -> ItemId {
        ItemId::from_bytes([n; 16])
    }

    fn login(title: &str, user: &str, urls: &[(&str, WebMode)]) -> Overview {
        Overview::new(
            CommonOverview::new(title, 1),
            OverviewBody::Login(LoginOverview {
                urls: urls
                    .iter()
                    .map(|(v, m)| {
                        UrlEntry::Web(WebEntry {
                            value: (*v).to_owned(),
                            mode: m.clone(),
                            extra: Extra::default(),
                        })
                    })
                    .collect(),
                username: Some(user.to_owned()),
                has_password: true,
                ..LoginOverview::default()
            }),
        )
    }

    fn row(v: u8, i: u8, ov: Overview) -> Row {
        Row {
            vault_id: vid(v),
            item_id: iid(i),
            overview: ov,
        }
    }

    fn m() -> Matcher {
        Matcher::new(MatcherConfig::bundled())
    }

    fn parse(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn match_rows_carry_corrections_of_the_frame_host() {
        use crate::formfill::FieldAnchor;
        use crate::formfill::teach::taught;
        use crate::model::CorrectionId;
        let mut ov = login("A", "a", &[("example.com", WebMode::Domain)]);
        let OverviewBody::Login(lo) = &mut ov.body else {
            unreachable!()
        };
        let a = FieldAnchor {
            label: "numer".into(),
            ordinal: 0,
            count: 2,
            input_type: "text".into(),
            intent: "login".into(),
            ..FieldAnchor::default()
        };
        lo.field_corrections = taught(
            lo,
            "a.example.com",
            a,
            "username",
            CorrectionId::from_bytes([7; 16]),
            1,
        )
        .unwrap();
        let rows = vec![row(1, 1, ov)];
        let on = parse(&matches_json(&match_web(
            &m(),
            &rows,
            "https://a.example.com/login",
            None,
        )));
        let fc = &on["matches"][0]["field_corrections"];
        assert_eq!(fc[0]["kind"], "username");
        assert_eq!(fc[0]["id"], CorrectionId::from_bytes([7; 16]).to_b64url());
        assert_eq!(fc[0]["field"]["label"], "numer");
        for url in ["https://b.example.com/login", "http://a.example.com/login"] {
            let off = parse(&matches_json(&match_web(&m(), &rows, url, None)));
            assert!(
                off["matches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|e| e.get("field_corrections").is_none()),
                "{url}"
            );
        }
    }

    #[test]
    fn match_json_rotation_flags() {
        let rows = vec![
            row(
                1,
                1,
                login("A", "a", &[("https://a.example.com/", WebMode::Host)]),
            ),
            row(
                1,
                2,
                login("B", "b", &[("https://a.example.com/", WebMode::Host)]),
            ),
        ];
        let m = match_web(&m(), &rows, "https://a.example.com/", None);
        let plain = parse(&matches_json(&m));
        assert!(
            plain["matches"][0].get("rotation").is_none(),
            "unchanged shape"
        );
        let out = parse(&matches_json_with_rotation(&m, |r| RotationFlags {
            in_progress: r.item_id == iid(1),
            unconfirmed: false,
        }));
        for e in out["matches"].as_array().unwrap() {
            let ours = e["item_id"] == iid(1).to_b64url();
            assert_eq!(e["rotation"]["in_progress"], ours);
            assert_eq!(e["rotation"]["unconfirmed"], false);
        }
    }

    #[test]
    fn match_json_shape_and_ranking() {
        let rows = vec![
            row(
                1,
                1,
                login("Domain", "a", &[("https://example.com/", WebMode::Domain)]),
            ),
            row(
                1,
                2,
                login(
                    "Host",
                    "b",
                    &[("https://login.example.com/", WebMode::Host)],
                ),
            ),
            row(
                2,
                3,
                login("Git", "c", &[("https://git.example.com/", WebMode::Host)]),
            ),
        ];
        let out = parse(&matches_json(&match_web(
            &m(),
            &rows,
            "https://login.example.com/x",
            None,
        )));
        assert_eq!(out["matches"][0]["item_id"], iid(2).to_b64url());
        assert_eq!(out["matches"][0]["vault_id"], vid(1).to_b64url());
        assert_eq!(out["matches"][0]["tier"], "host");
        assert_eq!(out["matches"][0]["username"], "b");
        assert_eq!(out["matches"][0]["has_totp"], false);
        assert_eq!(out["matches"][0]["sensitive"], false);
        assert_eq!(
            out["matches"][0]["flags"],
            json!({"insecure_page": false, "cross_origin_frame": false, "copy_only": false,
                   "app_unpinned": false, "non_unique_host": false, "possibly_framed": false})
        );
        assert_eq!(out["matches"][1]["item_id"], iid(1).to_b64url());
        assert_eq!(out["siblings"][0]["item_id"], iid(3).to_b64url());
        assert_eq!(out["siblings"][0]["vault_id"], vid(2).to_b64url());
        assert_eq!(out["siblings"][0]["stored_host"], "git.example.com");
        assert!(out["siblings"][0].get("tier").is_none());
        assert_eq!(out["context_warning"], Value::Null);
    }

    #[test]
    fn https_login_never_matches_http_page_d39() {
        let rows = vec![row(
            1,
            1,
            login("A", "a", &[("https://example.com/", WebMode::Host)]),
        )];
        let w = match_web(&m(), &rows, "http://example.com/", None);
        assert!(w.matches.is_empty() && w.siblings.is_empty());
        assert_eq!(
            use_of(&m(), &rows, &vid(1), &iid(1), "http://example.com/", None),
            Use::NoMatch
        );
    }

    #[test]
    fn cross_origin_frame_is_copy_only_until_allowed_d49() {
        let mut ov = login("Pay", "p", &[("https://pay.example.net/", WebMode::Host)]);
        let rows = vec![row(1, 1, ov.clone())];
        let ctx = (
            "https://pay.example.net/frame",
            Some("https://shop.example.com/"),
        );
        assert_eq!(
            use_of(&m(), &rows, &vid(1), &iid(1), ctx.0, ctx.1),
            Use::CopyOnly
        );
        if let OverviewBody::Login(l) = &mut ov.body {
            l.allowed_frame_origins
                .push(FrameOriginEntry::Valid(AllowedFrameOrigin {
                    origin: "https://pay.example.net".into(),
                    top: "example.com".into(),
                    extra: Extra::default(),
                }));
        }
        let rows = vec![row(1, 1, ov)];
        assert_eq!(
            use_of(&m(), &rows, &vid(1), &iid(1), ctx.0, ctx.1),
            Use::Fill
        );
        // A plain-http public top page gets no allowance.
        assert_eq!(
            use_of(
                &m(),
                &rows,
                &vid(1),
                &iid(1),
                ctx.0,
                Some("http://shop.example.com/")
            ),
            Use::CopyOnly
        );
    }

    #[test]
    fn trashed_archived_and_twin_ids_are_not_offered() {
        let mut trashed = login("T", "t", &[("https://example.com/", WebMode::Host)]);
        trashed.common.trashed_at = Some(5);
        let mut archived = trashed.clone();
        archived.common.trashed_at = None;
        archived.common.archived_at = Some(5);
        let twin = login("Twin", "x", &[("https://example.com/", WebMode::Host)]);
        let rows = vec![
            row(1, 1, trashed),
            row(1, 2, archived),
            row(1, 3, twin.clone()),
            row(2, 3, twin),
        ];
        let w = match_web(&m(), &rows, "https://example.com/", None);
        assert!(w.matches.is_empty(), "{}", matches_json(&w));
        // The wrong vault for a real match is no match.
        let rows = vec![row(
            1,
            1,
            login("A", "a", &[("https://example.com/", WebMode::Host)]),
        )];
        assert_eq!(
            use_of(&m(), &rows, &vid(9), &iid(1), "https://example.com/", None),
            Use::NoMatch
        );
        assert_eq!(
            use_of(&m(), &rows, &vid(1), &iid(1), "https://example.com/", None),
            Use::Fill
        );
    }

    #[test]
    fn sibling_use() {
        let rows = vec![row(
            1,
            1,
            login("Git", "g", &[("https://git.example.com/", WebMode::Host)]),
        )];
        assert_eq!(
            use_of(
                &m(),
                &rows,
                &vid(1),
                &iid(1),
                "https://drive.example.com/",
                None
            ),
            Use::SiblingFill
        );
    }

    #[test]
    fn search_lists_logins_by_title_user_or_host() {
        let mut sens = login("Bank", "me", &[("https://bank.example/", WebMode::Host)]);
        sens.common.sensitive = true;
        let mut gone = login("Gone", "x", &[]);
        gone.common.trashed_at = Some(1);
        let note = Overview::new(CommonOverview::new("Note", 1), OverviewBody::SecureNote);
        let rows = vec![
            row(
                1,
                1,
                login(
                    "zeta",
                    "alice",
                    &[
                        ("https://a.example.com/x", WebMode::Host),
                        ("a.example.com", WebMode::Host),
                    ],
                ),
            ),
            row(1, 2, sens),
            row(1, 3, gone),
            row(1, 4, note),
        ];
        let all = parse(&search_json(&rows, ""));
        let titles: Vec<&str> = all
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["title"].as_str().unwrap())
            .collect();
        assert_eq!(titles, ["Bank", "zeta"]);
        assert_eq!(all[0]["sensitive"], true);
        assert_eq!(all[1]["hosts"], json!(["a.example.com"]));
        assert_eq!(parse(&search_json(&rows, "ALI"))[0]["title"], "zeta");
        assert_eq!(parse(&search_json(&rows, "bank.ex"))[0]["title"], "Bank");
        assert_eq!(parse(&search_json(&rows, "nothing")), json!([]));
    }

    #[test]
    fn frame_allowance_is_origin_and_registrable_top() {
        let a = frame_allowance(
            "https://Pay.Example.net:443",
            "https://www.shop.example.co.uk/x",
        )
        .unwrap();
        assert_eq!(a.origin, "https://pay.example.net");
        assert_eq!(a.top, "example.co.uk");
        let a = frame_allowance("https://pay.example.net:8443", "http://localhost:3000/").unwrap();
        assert_eq!(a.origin, "https://pay.example.net:8443");
        assert_eq!(a.top, "localhost", "no registrable domain: the exact host");
        assert!(frame_allowance("https://a.example/login", "https://b.example/").is_err());
        assert_eq!(
            frame_allowance("https://a.example", "https://a.example/login"),
            Err("not_cross_origin")
        );
        assert!(frame_allowance("ftp://a.example", "https://b.example/").is_err());
    }
}
