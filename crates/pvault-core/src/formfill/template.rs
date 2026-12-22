//! Form fill templates (form-fill.md §16, D122): the one thing the user sees, whether it is stored as an
//! `identity` (ordinary fields + own fields) or as a `form_recipe` (a form saved from a page). Here is
//! which form field an own field goes into ([`plan`]), when and in which order templates are offered
//! ([`offers`]), and what is written ([`writes`]). Pure functions; the vault side is
//! [`Client::template_*`](crate::client::Client).
//!
//! An own field follows the rules of a recipe's literal (§14.1): it never goes into a password, code,
//! card or ID-number field.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::anchor::{Candidate, FieldAnchor, anchor_label, candidates};
use super::corrections::best_field;
use super::idclass::IdType;
use super::identity::{
    IdentityValues, PlanChoice, Skip, coverage, identity_plan, label_of, option_eq, parse_iso,
};
use super::recipe::{self, RecipeSkip, ResolvedRow, anchor_blocked, blocked};
use super::record::PageRecord;
use super::{Classification, FormIntent, RecordError, classify};
use crate::matcher::normalise;
use crate::model::FieldKind;

/// Most own fields of one template that take part in a plan.
pub const MAX_OWN_FIELDS: usize = 64;
/// Most templates in one [`offers`] request.
const MAX_OFFERS: usize = 1_000;

/// The host a template is tied to, from what the owner typed (an address or a host): the url-matching
/// §4 host, or `None` for an empty text (everywhere).
///
/// # Errors
/// [`BadSite`] when the text names no web host.
pub fn parse_site(typed: &str) -> Result<Option<String>, BadSite> {
    let t = typed.trim();
    if t.is_empty() {
        return Ok(None);
    }
    let url = if t.contains("://") {
        t.to_owned()
    } else {
        format!("https://{t}")
    };
    let n = normalise(&url, true).map_err(|_| BadSite)?;
    if !matches!(n.scheme.as_str(), "https" | "http") {
        return Err(BadSite);
    }
    Ok(Some(n.host.to_string()))
}

/// [`parse_site`] found no host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a site")]
pub struct BadSite;

/// Whether an identity tied to `site` fills on `host` (§16.1): the same host, `www.` aside.
pub fn site_matches(site: Option<&str>, host: &str) -> bool {
    let bare = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_ascii_lowercase();
    site.is_none_or(|s| bare(s) == bare(host))
}

/// Whether an own field may be filled in forms at all (§16.2): it is not a hidden one, it has a label,
/// and the label names no password, code, card value or ID number.
pub fn own_field_fills(label: &str, kind: &FieldKind) -> bool {
    !kind.masked_by_default()
        && !anchor_label(label).is_empty()
        && !anchor_blocked(&FieldAnchor {
            label: label.to_owned(),
            ..FieldAnchor::default()
        })
}

/// One own field with its value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OwnField {
    /// The custom field's id, base64url.
    pub id: String,
    /// Its label.
    pub label: String,
    /// Its value.
    pub text: String,
}

/// What a template puts into a form: the answer of `template_values`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TemplateValues {
    /// The ordinary fields.
    #[serde(default)]
    pub values: IdentityValues,
    /// The own fields.
    #[serde(default)]
    pub own: Vec<OwnField>,
    /// The rows of a saved form.
    #[serde(default)]
    pub rows: Vec<ResolvedRow>,
}

/// Why a row fills nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TemplateSkip {
    /// An ordinary field's reason.
    Identity(Skip),
    /// An own field's, or a saved row's.
    Row(RecipeSkip),
}

/// One row of the preview.
#[derive(Debug, Clone, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct TemplatePlanRow {
    /// Group index of the field; `None` = no such field here.
    pub group: Option<usize>,
    /// Field index in the group.
    pub field: Option<usize>,
    /// An ordinary field's kind.
    #[zeroize(skip)]
    #[serde(rename = "id")]
    pub id_type: Option<IdType>,
    /// The page's label, or the template's when the page has no such field.
    pub label: String,
    /// The value to write (a select: the option's text).
    pub value: Option<String>,
    /// A select: the option to choose.
    pub option: Option<usize>,
    /// Why there is no value.
    #[zeroize(skip)]
    pub skip: Option<TemplateSkip>,
}

/// One write of a fill.
#[derive(Debug, Clone, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct TemplateWrite {
    /// Group index.
    pub group: usize,
    /// Field index in the group.
    pub field: usize,
    /// The value.
    pub value: String,
    /// A select: the option.
    pub option: Option<usize>,
}

/// How well an own field's label names a form field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// Shares enough words.
    Partly,
    /// The same label.
    Same,
}

fn fit(own: &str, page: &str) -> Option<Fit> {
    if own.is_empty() || page.is_empty() {
        return None;
    }
    if own == page {
        return Some(Fit::Same);
    }
    let set = |s: &str| {
        s.split_whitespace()
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let (a, b) = (set(own), set(page));
    let common = a.intersection(&b).count();
    let (short, long) = (a.len().min(b.len()), a.len().max(b.len()));
    // All words of the shorter one, and at least half of the longer one's.
    (common == short && common * 2 >= long).then_some(Fit::Partly)
}

/// The one candidate an own field's label names, or `None` when there is none or two are as good.
fn own_target(page: &PageRecord, cands: &[&Candidate], label: &str) -> Option<(Fit, usize)> {
    let own = anchor_label(label);
    let mut best: Option<(Fit, usize)> = None;
    let mut tie = false;
    for (i, c) in cands.iter().enumerate() {
        let f = &page.groups[c.group].fields[c.field];
        let Some(s) = [&f.label, &f.placeholder]
            .iter()
            .filter_map(|t| fit(&own, &anchor_label(t)))
            .max()
        else {
            continue;
        };
        match best {
            Some((b, _)) if b > s => {}
            Some((b, _)) if b == s => tie = true,
            _ => {
                best = Some((s, i));
                tie = false;
            }
        }
    }
    best.filter(|_| !tie)
}

/// Whether a template's ordinary fields may go into this group when the owner picks it (§16.3).
fn ordinary(intent: FormIntent) -> bool {
    !matches!(
        intent,
        FormIntent::Login | FormIntent::ChangePassword | FormIntent::OtpStep
    )
}

/// How a template fills a form (§16.3): the ordinary and own fields into group `group`, a saved form's
/// rows wherever their anchors point. Rows with a field are in page order; those without one follow.
pub fn plan(
    page: &PageRecord,
    group: usize,
    t: &TemplateValues,
    choice: PlanChoice,
) -> Vec<TemplatePlanRow> {
    let mut class = classify(page);
    let intents: Vec<&str> = class.groups.iter().map(|g| g.intent.as_str()).collect();
    let all = candidates(page, &intents);
    let mut rows: Vec<TemplatePlanRow> = Vec::new();
    // A saved form has only its own rows: no "the ID number is filled by itself" next to them.
    if t.rows.is_empty()
        && let Some(gc) = class.groups.get_mut(group)
        && ordinary(gc.intent)
    {
        // The owner picked the template: the three-kinds rule only decides what is offered by itself.
        gc.identity = true;
        rows.extend(
            identity_plan(page, &class, group, &t.values, choice)
                .iter()
                .map(|r| TemplatePlanRow {
                    group: Some(group),
                    field: Some(r.field),
                    id_type: Some(r.id_type),
                    label: r.label.clone(),
                    value: r.value.clone(),
                    option: r.option,
                    skip: r.skip.map(TemplateSkip::Identity),
                }),
        );
    }
    own_rows(page, &class, group, &all, &t.own, &mut rows);
    for r in &recipe::plan(page, &t.rows) {
        let taken = r.field.is_some()
            && rows
                .iter()
                .any(|x| (x.group, x.field) == (r.group, r.field));
        if !taken {
            rows.push(TemplatePlanRow {
                group: r.group,
                field: r.field,
                id_type: None,
                label: r.label.clone(),
                value: r.value.clone(),
                option: r.option,
                skip: r.skip.map(TemplateSkip::Row),
            });
        }
    }
    rows.sort_by_key(|r| match (r.group, r.field) {
        (Some(g), Some(f)) => (0, g, f),
        _ => (1, 0, 0),
    });
    rows
}

fn own_rows(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    all: &[Candidate],
    own: &[OwnField],
    rows: &mut Vec<TemplatePlanRow>,
) {
    let cands: Vec<&Candidate> = all.iter().filter(|c| c.group == group).collect();
    let own: Vec<&OwnField> = own
        .iter()
        .filter(|o| !o.text.trim().is_empty())
        .take(MAX_OWN_FIELDS)
        .collect();
    let mut found: Vec<(Fit, usize, usize)> = own
        .iter()
        .enumerate()
        .filter_map(|(o, f)| own_target(page, &cands, &f.label).map(|(s, c)| (s, o, c)))
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut target: Vec<Option<usize>> = vec![None; own.len()];
    let mut taken = vec![false; cands.len()];
    for (s, o, c) in found {
        let field = cands[c].field;
        // An ordinary value stays unless the own field carries this very label.
        let kept = s < Fit::Same
            && rows
                .iter()
                .any(|r| r.field == Some(field) && r.value.is_some());
        if !taken[c] && !kept {
            taken[c] = true;
            target[o] = Some(field);
        }
    }
    for (o, t) in own.iter().zip(target) {
        let mut out = TemplatePlanRow {
            group: None,
            field: None,
            id_type: None,
            label: o.label.trim().to_owned(),
            value: None,
            option: None,
            skip: None,
        };
        let Some(i) = t else {
            out.skip = Some(TemplateSkip::Row(RecipeSkip::NoField));
            rows.push(out);
            continue;
        };
        let f = &page.groups[group].fields[i];
        if blocked(f, &class.groups[group].fields[i]) {
            out.skip = Some(TemplateSkip::Row(RecipeSkip::Blocked));
            rows.push(out);
            continue;
        }
        rows.retain(|r| (r.group, r.field) != (Some(group), Some(i)));
        out.group = Some(group);
        out.field = Some(i);
        let label = label_of(f);
        if !label.is_empty() {
            out.label = label;
        }
        if f.input_type == "select" {
            match option_eq(&f.options, &o.text) {
                Some(k) => {
                    out.value = Some(f.options[k].text.trim().to_owned());
                    out.option = Some(k);
                }
                None => out.skip = Some(TemplateSkip::Row(RecipeSkip::NoOption)),
            }
        } else if f.input_type == "date" && parse_iso(o.text.trim()).is_none() {
            out.skip = Some(TemplateSkip::Row(RecipeSkip::DateFormat));
        } else {
            out.value = Some(o.text.clone());
        }
        rows.push(out);
    }
}

/// What a preview writes: the rows with a value, the country first (its change may rebuild the form).
pub fn writes(plan: &[TemplatePlanRow]) -> Vec<TemplateWrite> {
    let mut out: Vec<(bool, TemplateWrite)> = plan
        .iter()
        .filter_map(|r| {
            let (Some(group), Some(field), Some(value), None) =
                (r.group, r.field, &r.value, r.skip)
            else {
                return None;
            };
            Some((
                r.id_type != Some(IdType::Country),
                TemplateWrite {
                    group,
                    field,
                    value: value.clone(),
                    option: r.option,
                },
            ))
        })
        .collect();
    out.sort_by_key(|(later, _)| *later);
    out.into_iter().map(|(_, w)| w).collect()
}

/// What [`offers`] needs of one `templates` row; other keys are ignored.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct OfferRow {
    /// Title.
    #[serde(default)]
    pub title: String,
    /// Tied to this page's host.
    #[serde(default)]
    pub site: Option<String>,
    /// The ordinary value kinds it has.
    #[serde(default)]
    pub kinds: Vec<String>,
    /// The labels of its own fields.
    #[serde(default)]
    pub labels: Vec<String>,
    /// The anchors of a saved form's rows.
    #[serde(default)]
    pub anchors: Vec<FieldAnchor>,
    /// D24: nothing about its fields is told.
    #[serde(default)]
    pub sensitive: bool,
}

/// The offer at a field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Offers {
    /// Whether templates are offered at this field by themselves (§16.3).
    pub open: bool,
    /// The rows' indices, the best first.
    pub order: Vec<usize>,
}

/// Which templates to offer at field `field` of group `group`, and in which order (§16.3). The rows are
/// those of the page's host already.
pub fn offers(page: &PageRecord, group: usize, field: usize, rows: &[OfferRow]) -> Offers {
    let class = classify(page);
    let (Some(g), Some(gc)) = (page.groups.get(group), class.groups.get(group)) else {
        return Offers::default();
    };
    let (Some(f), Some(fc)) = (g.fields.get(field), gc.fields.get(field)) else {
        return Offers::default();
    };
    let closed = !f.visible || blocked(f, fc) || !ordinary(gc.intent);
    let intents: Vec<&str> = class.groups.iter().map(|g| g.intent.as_str()).collect();
    let all = candidates(page, &intents);
    let here: Vec<&Candidate> = all.iter().filter(|c| c.group == group).collect();
    let mut open = !closed && gc.identity && fc.id_type.is_some();
    let mut order: Vec<(bool, usize, String, usize)> = Vec::with_capacity(rows.len());
    for (i, r) in rows.iter().take(MAX_OFFERS).enumerate() {
        let kinds: Vec<&str> = r.kinds.iter().map(String::as_str).collect();
        let mut hits: Vec<usize> = r
            .labels
            .iter()
            .take(MAX_OWN_FIELDS)
            .filter_map(|l| own_target(page, &here, l).map(|(_, c)| here[c].field))
            .collect();
        hits.extend(
            r.anchors
                .iter()
                .take(crate::model::MAX_RECIPE_FIELDS)
                .filter_map(|a| best_field(&all, a).map(|(_, c)| &all[c]))
                .filter(|c| c.group == group)
                .map(|c| c.field),
        );
        hits.sort_unstable();
        hits.dedup();
        let fields = if ordinary(gc.intent) {
            coverage(page, &class, group, &kinds)
        } else {
            0
        };
        open |= !closed
            && (hits.contains(&field) || (r.sensitive && r.site.is_some() && here.len() >= 2));
        order.push((
            r.site.is_none(),
            usize::MAX - (fields + hits.len()),
            r.title.to_lowercase(),
            i,
        ));
    }
    order.sort();
    Offers {
        open,
        order: order.into_iter().map(|(_, _, _, i)| i).collect(),
    }
}

fn json<T: Serialize>(v: &T) -> Result<Zeroizing<String>, RecordError> {
    serde_json::to_string(v)
        .map(Zeroizing::new)
        .map_err(|_| RecordError::Malformed)
}

/// [`plan`] over JSON: `{record, group, template, choice?}` in, `{rows, writes}` out.
///
/// # Errors
/// [`RecordError`] for a malformed or too large request.
pub fn plan_json(req: &str) -> Result<Zeroizing<String>, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        template: TemplateValues,
        #[serde(default)]
        choice: PlanChoice,
    }
    #[derive(Serialize)]
    struct Out<'a> {
        rows: &'a [TemplatePlanRow],
        writes: &'a [TemplateWrite],
    }
    if req.len() > 1024 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    let rows = plan(&r.record, r.group, &r.template, r.choice);
    json(&Out {
        rows: &rows,
        writes: &writes(&rows),
    })
}

/// [`offers`] over JSON: `{record, group, field, rows}` in, `{open, order}` out.
///
/// # Errors
/// [`RecordError`] for a malformed or too large request.
pub fn offers_json(req: &str) -> Result<String, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        field: usize,
        rows: Vec<OfferRow>,
    }
    if req.len() > 4 * 1024 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    serde_json::to_string(&offers(&r.record, r.group, r.field, &r.rows))
        .map_err(|_| RecordError::Malformed)
}

#[cfg(test)]
mod tests;
