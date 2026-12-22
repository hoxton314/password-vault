//! Payment-card fill and save (form-fill.md §12, phase F4; D69, D70): how one card maps onto a
//! classified form, first from the overview only ([`card_preview`]: the preview, nothing secret)
//! then with the values released after the PIN ([`card_fill`]: only the previewed fields, all or
//! nothing); what a submitted card form carries ([`card_capture`]) and what to offer for it
//! ([`card_save_offer`]). Pure functions; the values come from the caller (the offscreen WASM with
//! the item, or the paired daemon's `card_values`).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::cardclass::{CcType, brand_of_text};
use super::identity::{TypedField, month_of};
use super::record::{FieldRecord, OptionRecord, PageRecord};
use super::text::norm;
use super::{Classification, RecordError};

// --- numbers -----------------------------------------------------------------------------------

/// The ASCII digits of `s`.
pub fn digits_of(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.chars().filter(char::is_ascii_digit).collect())
}

/// The Luhn check over a digit string (false for anything else or an empty string).
pub fn luhn_ok(digits: &str) -> bool {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    for (i, b) in digits.bytes().rev().enumerate() {
        let mut d = u32::from(b - b'0');
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

/// A plausible card number: 12–19 digits passing Luhn (form-fill.md §12.4).
pub fn number_ok(digits: &str) -> bool {
    (12..=19).contains(&digits.len()) && luhn_ok(digits)
}

/// The brand of a card number by its prefix (`visa`, `mastercard`, `amex`, `maestro`, `discover`,
/// `jcb`, `diners`, `unionpay`), `""` when unknown.
pub fn brand_of_number(digits: &str) -> &'static str {
    let p = |n: usize| digits.get(..n).and_then(|s| s.parse::<u32>().ok());
    let n = digits.len();
    if matches!(p(2), Some(34 | 37)) && n == 15 {
        "amex"
    } else if p(1) == Some(4) {
        "visa"
    } else if matches!(p(2), Some(51..=55)) || matches!(p(4), Some(2221..=2720)) {
        "mastercard"
    } else if matches!(p(2), Some(36 | 38 | 39)) || matches!(p(3), Some(300..=305)) {
        "diners"
    } else if p(4) == Some(6011) || p(2) == Some(65) || matches!(p(3), Some(644..=649)) {
        "discover"
    } else if matches!(p(4), Some(3528..=3589)) {
        "jcb"
    } else if p(2) == Some(62) {
        "unionpay"
    } else if matches!(p(2), Some(50 | 56..=58 | 63 | 67)) {
        "maestro"
    } else {
        ""
    }
}

/// The brand's digit grouping for a number of `n` digits.
fn grouping(brand: &str, n: usize) -> Vec<usize> {
    match (brand, n) {
        ("amex", 15) => vec![4, 6, 5],
        ("diners", 14) => vec![4, 6, 4],
        _ => {
            let mut g = vec![4; n / 4];
            if !n.is_multiple_of(4) {
                g.push(n % 4);
            }
            g
        }
    }
}

/// `2028` for a stored 2- or 4-digit year.
pub(crate) fn full_year(y: u64) -> u64 {
    if y < 100 { 2000 + y } else { y }
}

/// `(year, month)` of a Unix time in milliseconds (UTC).
pub fn year_month(now_ms: u64) -> (u64, u8) {
    // Howard Hinnant's civil-from-days.
    let days = i64::try_from(now_ms / 86_400_000).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (u64::try_from(y).unwrap_or(0), u8::try_from(m).unwrap_or(1))
}

/// The first moment (UTC, Unix milliseconds) of a month, the inverse of [`year_month`]. `None` before
/// 1970, after the year 9999 or for a month that isn't 1–12.
pub(crate) fn month_start_ms(year: u64, month: u8) -> Option<u64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    // Howard Hinnant's days-from-civil, for day 1.
    let m = u64::from(month);
    let y = if m <= 2 { year - 1 } else { year };
    let (era, yoe) = (y / 400, y % 400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400_000)
}

// --- the card as the preview and the fill see it ----------------------------------------------

/// What the preview may know of a card: the overview plus two facts about the number (never the
/// number itself). The paired `cards` rows and the standalone session give exactly this.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CardMeta {
    /// `visa`, `mastercard`, … or any text.
    pub brand: String,
    /// Last four digits.
    pub last4: String,
    /// 1–12.
    pub exp_month: Option<u8>,
    /// Stored expiry year (2 or 4 digits).
    pub exp_year: Option<u64>,
    /// Name on the card.
    pub cardholder: String,
    /// A CVV is stored.
    pub has_cvv: bool,
    /// Characters in the stored CVV (0 when none), so the preview can refuse a field too short.
    pub cvv_len: usize,
    /// Digits in the stored number.
    pub number_len: usize,
    /// The stored number passes Luhn and has 12–19 digits.
    pub number_ok: bool,
}

impl CardMeta {
    /// The brand used for formatting: the stored one when known, else none.
    fn brand_key(&self) -> String {
        brand_of_text(&norm(&self.brand)).unwrap_or("").to_owned()
    }

    /// Whether the card expired before `(year, month)`.
    pub fn expired(&self, now: (u64, u8)) -> bool {
        match (self.exp_year, self.exp_month) {
            (Some(y), Some(m)) => (full_year(y), m) < now,
            _ => false,
        }
    }
}

/// The values released after the PIN (form-fill.md §12.6): never the card's PIN or "valid from".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CardValues {
    /// Card number (digits, or as stored).
    #[serde(default)]
    pub number: String,
    /// 1–12.
    #[serde(default)]
    pub exp_month: Option<u8>,
    /// Expiry year.
    #[serde(default)]
    pub exp_year: Option<u64>,
    /// Name on the card.
    #[serde(default)]
    pub cardholder: String,
    /// Brand.
    #[serde(default)]
    pub brand: String,
    /// Security code.
    #[serde(default)]
    pub cvv: String,
}

/// The value kind a card type takes (the paired `card_values` request names these).
pub fn kind_of(t: CcType) -> &'static str {
    match t {
        CcType::CcNumber | CcType::CcNumberPart => "number",
        CcType::CcExp | CcType::CcExpMonth | CcType::CcExpYear => "expiry",
        CcType::CcCvc => "cvv",
        CcType::CcName => "cardholder",
        CcType::CcBrand => "brand",
    }
}

/// Every value kind, in a fixed order.
pub const KINDS: [&str; 5] = ["number", "expiry", "cardholder", "brand", "cvv"];

/// Why a card field gets no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardSkip {
    /// A select with no option matching the value.
    NoOption,
    /// The stored number fails its check digit (or isn't 12–19 digits): Fill is disabled.
    BadNumber,
    /// The number doesn't fit the field (`maxlength`) or the boxes.
    DoesntFit,
}

/// One row of the preview.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreviewRow {
    /// Field index in the group.
    pub field: usize,
    /// Its card type.
    pub cc: CcType,
    /// Its visible label (or placeholder), for the preview.
    pub label: String,
    /// The value kind (`number`, `expiry`, `cardholder`, `brand`, `cvv`).
    pub kind: String,
    /// What the preview shows: masked for the number and CVV.
    pub display: String,
    /// Why it can't be filled.
    pub skip: Option<CardSkip>,
}

/// The preview of one card on one group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CardPreview {
    /// One row per card field with a stored value.
    pub rows: Vec<PreviewRow>,
    /// The card expired (listed with a warning, still fillable).
    pub expired: bool,
    /// Fill is possible: at least one row and no row blocks it (a bad number blocks everything).
    pub fillable: bool,
}

fn label_of(f: &FieldRecord) -> String {
    if f.label.trim().is_empty() {
        f.placeholder.trim().to_owned()
    } else {
        f.label.trim().to_owned()
    }
}

fn opt_key(s: &str) -> String {
    norm(s).trim().to_owned()
}

/// The expiry format a single field shows: `(separator, year digits)`. Only a hint with the `MM` /
/// `YY` / `RR` letters (placeholder, label or near text), or a digit example in the placeholder itself
/// ("08/28"), counts: nearby prices and years never do (review M3).
fn exp_format(f: &FieldRecord) -> (String, usize) {
    static LETTERS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static EXAMPLE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let letters = LETTERS.get_or_init(|| {
        regex::Regex::new(r"(?i)\bmm(\s*[/\-.]\s*|\s+|)(yyyy|rrrr|yy|rr)\b")
            .expect("expiry hint regex")
    });
    let example = EXAMPLE.get_or_init(|| {
        regex::Regex::new(r"^\s*(0[1-9]|1[0-2])(\s*[/\-.]\s*)(\d{4}|\d\d)\s*$")
            .expect("expiry example regex")
    });
    for t in [&f.placeholder, &f.label, &f.near] {
        if let Some(c) = letters.captures(t) {
            let y = c.get(2).map_or(2, |m| m.as_str().len());
            return (c.get(1).map_or("/", |m| m.as_str()).to_owned(), y);
        }
    }
    if let Some(c) = example.captures(&f.placeholder) {
        let y = c.get(3).map_or(2, |m| m.as_str().len());
        return (c.get(2).map_or("/", |m| m.as_str()).to_owned(), y);
    }
    match f.max_length {
        4 => (String::new(), 2),
        7 => ("/".to_owned(), 4),
        _ => ("/".to_owned(), 2),
    }
}

fn year_digits(f: &FieldRecord) -> usize {
    let p = f.placeholder.trim().to_lowercase();
    if f.max_length == 2 || matches!(p.as_str(), "yy" | "rr") {
        2
    } else {
        4
    }
}

fn year_option(opts: &[OptionRecord], y: u64) -> Option<usize> {
    let y4 = full_year(y);
    let y2 = y4 % 100;
    opts.iter().position(|o| {
        [o.text.trim(), o.value.trim()].iter().any(|s| {
            s.parse::<u64>()
                .is_ok_and(|v| v == y4 || (s.len() == 2 && v == y2))
        })
    })
}

fn month_option(opts: &[OptionRecord], m: u8) -> Option<usize> {
    opts.iter().position(|o| month_of(o) == Some(u32::from(m)))
}

fn brand_option(opts: &[OptionRecord], brand: &str) -> Option<usize> {
    if brand.is_empty() {
        return None;
    }
    opts.iter().position(|o| {
        brand_of_text(&opt_key(&o.text)) == Some(brand)
            || brand_of_text(&opt_key(&o.value)) == Some(brand)
    })
}

/// The separator a number field's placeholder shows between digit groups (`" "`, `"-"`), if any.
fn number_separator(f: &FieldRecord) -> Option<char> {
    let p = f.placeholder.trim();
    let groups: Vec<&str> = p.split([' ', '-']).filter(|s| !s.is_empty()).collect();
    let digitish = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_digit() || "•*xX0#".contains(c))
    };
    if groups.len() >= 3 && groups.iter().all(|g| digitish(g)) {
        p.chars().find(|c| *c == ' ' || *c == '-')
    } else {
        None
    }
}

/// The card fields of group `group`, in record order: `(field index, type)`.
fn card_fields(page: &PageRecord, class: &Classification, group: usize) -> Vec<(usize, CcType)> {
    let (Some(g), Some(gc)) = (page.groups.get(group), class.groups.get(group)) else {
        return Vec::new();
    };
    if !gc.card {
        return Vec::new();
    }
    g.fields
        .iter()
        .zip(&gc.fields)
        .enumerate()
        .filter(|(_, (f, c))| f.visible && c.cc_type.is_some())
        .filter_map(|(i, (_, c))| c.cc_type.map(|t| (i, t)))
        .collect()
}

/// Lengths of the number boxes, or `None` when the number doesn't fit them.
fn box_lengths(boxes: &[&FieldRecord], n: usize, brand: &str) -> Option<Vec<usize>> {
    let own: Vec<usize> = boxes
        .iter()
        .map(|f| {
            usize::try_from(f.max_length)
                .ok()
                .filter(|l| *l > 0)
                .unwrap_or(4)
        })
        .collect();
    if own.iter().sum::<usize>() == n {
        return Some(own);
    }
    let g = grouping(brand, n);
    if g.len() == boxes.len() && g.iter().zip(&own).all(|(a, b)| a <= b) {
        return Some(g);
    }
    None
}

fn brand_display(b: &str) -> String {
    match brand_of_text(&norm(b)) {
        Some("visa") => "Visa".to_owned(),
        Some("mastercard") => "Mastercard".to_owned(),
        Some("amex") => "Amex".to_owned(),
        Some("maestro") => "Maestro".to_owned(),
        Some("discover") => "Discover".to_owned(),
        Some("jcb") => "JCB".to_owned(),
        Some("diners") => "Diners Club".to_owned(),
        Some("unionpay") => "UnionPay".to_owned(),
        _ => b.trim().to_owned(),
    }
}

/// The preview of card `meta` on group `group` (form-fill.md §12.4–12.5), from the overview only.
/// No rows when the group isn't a card group.
pub fn card_preview(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    meta: &CardMeta,
    now: (u64, u8),
) -> CardPreview {
    let mut rows = Vec::new();
    let expired = meta.expired(now);
    let Some(g) = page.groups.get(group) else {
        return CardPreview {
            rows,
            expired,
            fillable: false,
        };
    };
    let fields = card_fields(page, class, group);
    let brand = meta.brand_key();
    let boxes: Vec<&FieldRecord> = fields
        .iter()
        .filter(|(_, t)| *t == CcType::CcNumberPart)
        .map(|(i, _)| &g.fields[*i])
        .collect();
    let boxes_fit = boxes.is_empty() || box_lengths(&boxes, meta.number_len, &brand).is_some();
    let masked = if meta.brand.trim().is_empty() {
        format!("•••• {}", meta.last4)
    } else {
        format!("{} •••• {}", brand_display(&meta.brand), meta.last4)
    };
    for (i, t) in fields {
        let f = &g.fields[i];
        let select = f.input_type == "select";
        let (display, skip) = match t {
            CcType::CcNumber | CcType::CcNumberPart => {
                if meta.number_len == 0 {
                    continue;
                }
                let fits = if t == CcType::CcNumberPart {
                    boxes_fit
                } else {
                    let ml = usize::try_from(f.max_length).ok().filter(|l| *l > 0);
                    !select && ml.is_none_or(|l| l >= meta.number_len)
                };
                let skip = if !meta.number_ok {
                    Some(CardSkip::BadNumber)
                } else if !fits {
                    Some(CardSkip::DoesntFit)
                } else {
                    None
                };
                (masked.clone(), skip)
            }
            CcType::CcExp | CcType::CcExpMonth | CcType::CcExpYear => {
                let (Some(m), Some(y)) = (meta.exp_month, meta.exp_year) else {
                    continue;
                };
                let y4 = full_year(y);
                // The same formatter as the fill (expiry is overview data): a field that can't take
                // it is refused here, before the PIN (review M2).
                let mut probe = CardValues::default();
                probe.exp_month = Some(m);
                probe.exp_year = Some(y);
                let skip = match fill_expiry(f, t, &probe) {
                    Ok(_) => None,
                    Err(CardFillError::DoesntFit) => Some(CardSkip::DoesntFit),
                    Err(_) => Some(CardSkip::NoOption),
                };
                let d = match t {
                    CcType::CcExpMonth => format!("{m:02}"),
                    CcType::CcExpYear => y4.to_string(),
                    _ => format!("{m:02}/{:02}", y4 % 100),
                };
                (d, skip)
            }
            CcType::CcCvc => {
                if !meta.has_cvv {
                    continue;
                }
                let ml = usize::try_from(f.max_length).ok().filter(|l| *l > 0);
                let skip = if select {
                    Some(CardSkip::NoOption)
                } else if ml.is_some_and(|l| l < meta.cvv_len) {
                    Some(CardSkip::DoesntFit)
                } else {
                    None
                };
                ("•••".to_owned(), skip)
            }
            CcType::CcName => {
                if meta.cardholder.trim().is_empty() {
                    continue;
                }
                (
                    meta.cardholder.trim().to_owned(),
                    select.then_some(CardSkip::NoOption),
                )
            }
            CcType::CcBrand => {
                if brand.is_empty() {
                    continue;
                }
                let skip = if select {
                    brand_option(&f.options, &brand)
                        .is_none()
                        .then_some(CardSkip::NoOption)
                } else {
                    None
                };
                (brand_display(&meta.brand), skip)
            }
        };
        rows.push(PreviewRow {
            field: i,
            cc: t,
            label: label_of(f),
            kind: kind_of(t).to_owned(),
            display,
            skip,
        });
    }
    let blocked = rows.iter().any(|r| r.skip == Some(CardSkip::BadNumber));
    let fillable = !blocked && rows.iter().any(|r| r.skip.is_none());
    CardPreview {
        rows,
        expired,
        fillable,
    }
}

/// One value to write.
#[derive(Debug, Clone, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct FillRow {
    /// Field index in the group.
    pub field: usize,
    /// Its card type.
    #[zeroize(skip)]
    pub cc: CcType,
    /// The text to write (a select: the chosen option's text).
    pub value: String,
    /// A select: the option index to choose.
    pub option: Option<usize>,
}

/// Why a card fill was refused (all or nothing, §12.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CardFillError {
    /// A previewed field is no longer a card field of a card group (the page changed).
    #[error("the page changed")]
    PageChanged,
    /// The stored number fails Luhn or isn't 12–19 digits.
    #[error("the card number fails its check digit")]
    BadNumber,
    /// The number doesn't fit the field or the boxes.
    #[error("the card number doesn't fit the field")]
    DoesntFit,
    /// A previewed value isn't stored, or a select has no matching option.
    #[error("a previewed value can't be filled")]
    NoValue,
}

impl CardFillError {
    /// The stable code.
    pub fn code(self) -> &'static str {
        match self {
            CardFillError::PageChanged => "page_changed",
            CardFillError::BadNumber => "bad_number",
            CardFillError::DoesntFit => "doesnt_fit",
            CardFillError::NoValue => "no_value",
        }
    }
}

fn fill_number(
    g: &super::record::GroupRecord,
    f: &FieldRecord,
    i: usize,
    t: CcType,
    boxes: &[usize],
    digits: &str,
    brand: &str,
) -> Result<String, CardFillError> {
    if !number_ok(digits) {
        return Err(CardFillError::BadNumber);
    }
    if f.input_type == "select" {
        return Err(CardFillError::NoValue);
    }
    let ml = usize::try_from(f.max_length).ok().filter(|l| *l > 0);
    if t == CcType::CcNumber {
        if let Some(sep) = number_separator(f) {
            let mut s = String::new();
            let mut at = 0;
            for (k, n) in grouping(brand, digits.len()).into_iter().enumerate() {
                if k > 0 {
                    s.push(sep);
                }
                s.push_str(&digits[at..at + n]);
                at += n;
            }
            if ml.is_none_or(|l| l >= s.len()) {
                return Ok(s);
            }
        }
        return if ml.is_none_or(|l| l >= digits.len()) {
            Ok(digits.to_owned())
        } else {
            Err(CardFillError::DoesntFit)
        };
    }
    let fs: Vec<&FieldRecord> = boxes.iter().map(|b| &g.fields[*b]).collect();
    let lens = box_lengths(&fs, digits.len(), brand).ok_or(CardFillError::DoesntFit)?;
    let k = boxes
        .iter()
        .position(|b| *b == i)
        .ok_or(CardFillError::PageChanged)?;
    let at: usize = lens[..k].iter().sum();
    Ok(digits[at..at + lens[k]].to_owned())
}

fn fill_expiry(
    f: &FieldRecord,
    t: CcType,
    v: &CardValues,
) -> Result<(String, Option<usize>), CardFillError> {
    let (Some(m), Some(y)) = (v.exp_month, v.exp_year) else {
        return Err(CardFillError::NoValue);
    };
    let y4 = full_year(y);
    let select = f.input_type == "select";
    Ok(match (t, select) {
        (CcType::CcExpMonth, true) => {
            let o = month_option(&f.options, m).ok_or(CardFillError::NoValue)?;
            (f.options[o].text.clone(), Some(o))
        }
        (CcType::CcExpYear, true) => {
            let o = year_option(&f.options, y).ok_or(CardFillError::NoValue)?;
            (f.options[o].text.clone(), Some(o))
        }
        (_, true) => return Err(CardFillError::NoValue),
        (CcType::CcExpMonth, false) => (format!("{m:02}"), None),
        (CcType::CcExpYear, false) => {
            if year_digits(f) == 2 {
                (format!("{:02}", y4 % 100), None)
            } else {
                (y4.to_string(), None)
            }
        }
        _ => {
            let (sep, yd) = exp_format(f);
            let ys = if yd == 4 {
                y4.to_string()
            } else {
                format!("{:02}", y4 % 100)
            };
            let ml = usize::try_from(f.max_length).ok().filter(|l| *l > 0);
            // The shown format first, then the compact ones before refusing (review M2).
            let y2 = format!("{:02}", y4 % 100);
            let s = [
                format!("{m:02}{sep}{ys}"),
                format!("{m:02}{}{ys}", sep.trim()),
                format!("{m:02}{}{y2}", sep.trim()),
                format!("{m:02}{y2}"),
            ]
            .into_iter()
            .find(|s| ml.is_none_or(|l| l >= s.len()))
            .ok_or(CardFillError::DoesntFit)?;
            (s, None)
        }
    })
}

/// The values for exactly the previewed fields `fields` of group `group` (form-fill.md §12.5): every
/// one must still be a card field of a card group and get a value, else nothing is filled.
///
/// # Errors
/// [`CardFillError`] when any field can't be filled.
pub fn card_fill(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    v: &CardValues,
    fields: &[usize],
) -> Result<Vec<FillRow>, CardFillError> {
    let g = page.groups.get(group).ok_or(CardFillError::PageChanged)?;
    let all = card_fields(page, class, group);
    let digits = digits_of(&v.number);
    let brand = match brand_of_text(&norm(&v.brand)) {
        Some(b) => b,
        None => brand_of_number(&digits),
    };
    let boxes: Vec<usize> = all
        .iter()
        .filter(|(_, t)| *t == CcType::CcNumberPart)
        .map(|(i, _)| *i)
        .collect();
    let mut rows = Vec::with_capacity(fields.len());
    for &i in fields {
        let t = all
            .iter()
            .find(|(j, _)| *j == i)
            .map(|(_, t)| *t)
            .ok_or(CardFillError::PageChanged)?;
        let f = &g.fields[i];
        let select = f.input_type == "select";
        let (value, option) = match t {
            CcType::CcNumber | CcType::CcNumberPart => {
                (fill_number(g, f, i, t, &boxes, &digits, brand)?, None)
            }
            CcType::CcExp | CcType::CcExpMonth | CcType::CcExpYear => fill_expiry(f, t, v)?,
            CcType::CcCvc => {
                let c = digits_of(&v.cvv);
                let ml = usize::try_from(f.max_length).ok().filter(|l| *l > 0);
                if c.is_empty() || select || ml.is_some_and(|l| l < c.len()) {
                    return Err(CardFillError::NoValue);
                }
                (c.as_str().to_owned(), None)
            }
            CcType::CcName => {
                if v.cardholder.trim().is_empty() || select {
                    return Err(CardFillError::NoValue);
                }
                (v.cardholder.trim().to_owned(), None)
            }
            CcType::CcBrand => {
                if select {
                    let o = brand_option(&f.options, brand).ok_or(CardFillError::NoValue)?;
                    (f.options[o].text.clone(), Some(o))
                } else if brand.is_empty() {
                    return Err(CardFillError::NoValue);
                } else {
                    (brand_display(brand), None)
                }
            }
        };
        rows.push(FillRow {
            field: i,
            cc: t,
            value,
            option,
        });
    }
    Ok(rows)
}

// --- save -------------------------------------------------------------------------------------

/// What a submitted card form carries (form-fill.md §12.7).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CardCaptured {
    /// Number, digits only (Luhn-checked).
    #[serde(default)]
    pub number: String,
    /// 1–12.
    #[serde(default)]
    pub exp_month: u8,
    /// Four-digit year.
    #[serde(default)]
    pub exp_year: u64,
    /// Name on the card (trimmed), may be empty.
    #[serde(default)]
    pub cardholder: String,
    /// The security code if typed (written only when the owner ticks it).
    #[serde(default)]
    pub cvv: String,
    /// Brand from the number's prefix.
    #[serde(default)]
    pub brand: String,
}

impl CardCaptured {
    /// The last four digits.
    pub fn last4(&self) -> String {
        self.number[self.number.len().saturating_sub(4)..].to_owned()
    }

    /// The title a new card gets: `<Brand> •••• last4`.
    pub fn title(&self) -> String {
        let b = brand_display(&self.brand);
        if b.is_empty() {
            format!("Card •••• {}", self.last4())
        } else {
            format!("{b} •••• {}", self.last4())
        }
    }

    /// Checks the shape (a capture that arrives over NM or from the page).
    pub fn valid(&self) -> bool {
        number_ok(&self.number)
            && (1..=12).contains(&self.exp_month)
            && (2000..=2099).contains(&self.exp_year)
            && self.cardholder.chars().count() <= 256
            && self.cvv.len() <= 4
            && self.cvv.bytes().all(|b| b.is_ascii_digit())
            && self.brand == brand_of_number(&self.number)
    }
}

fn parse_year(s: &str) -> Option<u64> {
    let d = digits_of(s);
    match d.len() {
        2 => d.parse::<u64>().ok().map(|y| 2000 + y),
        4 => d.parse::<u64>().ok().filter(|y| (2000..=2099).contains(y)),
        _ => None,
    }
}

/// Builds the capture of card group `group` from the fields the owner typed: `None` unless it holds a
/// number (12–19 digits, Luhn) and an expiry, at least one of them typed rather than vault-filled
/// and unchanged (§12.7).
pub fn card_capture(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    typed: &[TypedField],
) -> Option<CardCaptured> {
    let g = page.groups.get(group)?;
    let fields = card_fields(page, class, group);
    let mut c = CardCaptured::default();
    let mut parts = Zeroizing::new(String::with_capacity(32));
    let (mut month, mut year) = (None, None);
    let mut typed_any = false;
    for (i, t) in &fields {
        let Some(tf) = typed.iter().find(|x| x.field == *i) else {
            continue;
        };
        let f = &g.fields[*i];
        let text = if f.input_type == "select" && !tf.option_text.is_empty() {
            tf.option_text.as_str()
        } else {
            tf.value.as_str()
        };
        match t {
            CcType::CcNumber => {
                c.number = digits_of(text).as_str().to_owned();
                typed_any |= !tf.filled;
            }
            CcType::CcNumberPart => {
                parts.push_str(&digits_of(text));
                typed_any |= !tf.filled;
            }
            CcType::CcExp => {
                let d = digits_of(text);
                if d.len() >= 3 {
                    month = d[..2].parse::<u8>().ok();
                    year = parse_year(&d[2..]);
                }
                typed_any |= !tf.filled;
            }
            CcType::CcExpMonth => {
                let o = OptionRecord {
                    text: text.to_owned(),
                    value: tf.value.clone(),
                };
                month = month_of(&o).and_then(|m| u8::try_from(m).ok());
                typed_any |= !tf.filled;
            }
            CcType::CcExpYear => {
                year = parse_year(text).or_else(|| parse_year(&tf.value));
                typed_any |= !tf.filled;
            }
            CcType::CcCvc => c.cvv = digits_of(text).as_str().to_owned(),
            CcType::CcName => c.cardholder = text.trim().to_owned(),
            CcType::CcBrand => {}
        }
    }
    if c.number.is_empty() {
        c.number = parts.as_str().to_owned();
    }
    c.exp_month = month.filter(|m| (1..=12).contains(m))?;
    c.exp_year = year?;
    if !typed_any || !number_ok(&c.number) {
        return None;
    }
    if c.cvv.len() > 4 {
        c.cvv.clear();
    }
    c.brand = brand_of_number(&c.number).to_owned();
    Some(c)
}

/// A stored card the save offer dedups against.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CardCandidate {
    /// Vault id (b64url).
    #[serde(default)]
    #[zeroize(skip)]
    pub vault_id: String,
    /// Item id (b64url).
    #[serde(default)]
    #[zeroize(skip)]
    pub item_id: String,
    /// Title.
    #[serde(default)]
    #[zeroize(skip)]
    pub title: String,
    /// D24 sensitive.
    #[serde(default)]
    #[zeroize(skip)]
    pub sensitive: bool,
    /// Number, as stored.
    #[serde(default)]
    pub number: String,
    /// 1–12.
    #[serde(default)]
    pub exp_month: Option<u8>,
    /// Expiry year.
    #[serde(default)]
    pub exp_year: Option<u64>,
    /// Name on the card.
    #[serde(default)]
    pub cardholder: String,
    /// A CVV is stored.
    #[serde(default)]
    #[zeroize(skip)]
    pub has_cvv: bool,
}

/// One change an update makes (the bar lists them; the owner may untick each).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CardChange {
    /// `expiry`, `cardholder` or `cvv`.
    pub key: String,
    /// `replace` or `fill`.
    pub mode: String,
    /// The stored value it replaces (never for `cvv`; absent for a sensitive card).
    pub old: Option<String>,
    /// The new value (`•••` for `cvv`).
    pub new: String,
    /// Ticked at first (`cvv`: no).
    pub ticked: bool,
}

/// What to offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardOfferKind {
    /// Nothing new.
    None,
    /// "Save card".
    New,
    /// "Update `<card>`".
    Update,
}

/// The core's answer for a captured card (no number or CVV in it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CardSaveOffer {
    /// What to offer.
    pub kind: CardOfferKind,
    /// The title a new card gets.
    pub new_title: String,
    /// The capture holds a CVV (the bar shows the unticked "Also save the security code").
    pub has_cvv: bool,
    /// For an update: the card's vault id.
    pub vault_id: Option<String>,
    /// Item id.
    pub item_id: Option<String>,
    /// The card's title.
    pub title: Option<String>,
    /// D24 sensitive.
    pub sensitive: bool,
    /// What changes.
    pub changes: Vec<CardChange>,
}

fn exp_text(m: u8, y: u64) -> String {
    format!("{m:02}/{:02}", full_year(y) % 100)
}

/// The expiry and cardholder changes `c` makes to `x` (the CVV is added by [`card_save_offer`]).
pub fn card_changes(c: &CardCaptured, x: &CardCandidate) -> Vec<CardChange> {
    let mut out = Vec::new();
    let new_exp = exp_text(c.exp_month, c.exp_year);
    match (x.exp_month, x.exp_year) {
        (Some(m), Some(y)) if (m, full_year(y)) == (c.exp_month, c.exp_year) => {}
        (Some(m), Some(y)) => out.push(CardChange {
            key: "expiry".to_owned(),
            mode: "replace".to_owned(),
            old: Some(exp_text(m, y)),
            new: new_exp,
            ticked: true,
        }),
        _ => out.push(CardChange {
            key: "expiry".to_owned(),
            mode: "fill".to_owned(),
            old: None,
            new: new_exp,
            ticked: true,
        }),
    }
    let holder = c.cardholder.trim();
    if !holder.is_empty() && norm(holder) != norm(&x.cardholder) {
        let fill = x.cardholder.trim().is_empty();
        out.push(CardChange {
            key: "cardholder".to_owned(),
            mode: if fill { "fill" } else { "replace" }.to_owned(),
            old: (!fill).then(|| x.cardholder.trim().to_owned()),
            new: holder.to_owned(),
            ticked: true,
        });
    }
    if x.sensitive {
        for ch in &mut out {
            ch.old = None;
        }
    }
    out
}

/// What to offer for `c` against the owner's cards (§12.7): dedup by number.
pub fn card_save_offer(c: &CardCaptured, candidates: &[CardCandidate]) -> CardSaveOffer {
    let mut offer = CardSaveOffer {
        kind: CardOfferKind::New,
        new_title: c.title(),
        has_cvv: !c.cvv.is_empty(),
        vault_id: None,
        item_id: None,
        title: None,
        sensitive: false,
        changes: Vec::new(),
    };
    let same = candidates
        .iter()
        .filter(|x| *digits_of(&x.number) == c.number)
        .min_by(|a, b| a.title.cmp(&b.title));
    if let Some(x) = same {
        let mut ch = card_changes(c, x);
        if ch.is_empty() && (c.cvv.is_empty() || x.has_cvv) {
            offer.kind = CardOfferKind::None;
            offer.has_cvv = false;
            return offer;
        }
        if !c.cvv.is_empty() {
            ch.push(CardChange {
                key: "cvv".to_owned(),
                mode: if x.has_cvv { "replace" } else { "fill" }.to_owned(),
                old: None,
                new: "•••".to_owned(),
                ticked: false,
            });
        }
        offer.kind = CardOfferKind::Update;
        offer.vault_id = Some(x.vault_id.clone());
        offer.item_id = Some(x.item_id.clone());
        offer.title = Some(x.title.clone());
        offer.sensitive = x.sensitive;
        offer.changes = ch;
    }
    offer
}

/// Why a card save or update was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CardSaveError {
    /// The capture isn't a valid card (number, expiry, CVV shape).
    #[error("the capture is not a valid card")]
    BadCapture,
    /// Not a card this reader may edit, or a read-only vault.
    #[error("the card can't be changed")]
    ReadOnly,
}

impl CardSaveError {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::BadCapture => "bad_capture",
            Self::ReadOnly => "not_writable",
        }
    }
}

// --- JSON for the bindings ---------------------------------------------------------------------

const MAX_REQ: usize = 512 * 1024;

/// [`card_preview`] over JSON: `{record, group, card, now_ms}` in, the preview out.
///
/// # Errors
/// [`RecordError`] for a malformed record or request.
pub fn card_preview_json(req: &str) -> Result<String, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        card: CardMeta,
        now_ms: u64,
    }
    if req.len() > MAX_REQ {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    let class = super::classify(&r.record);
    serde_json::to_string(&card_preview(
        &r.record,
        &class,
        r.group,
        &r.card,
        year_month(r.now_ms),
    ))
    .map_err(|_| RecordError::Malformed)
}

/// [`card_fill`] over JSON: `{record, group, values, fields}` in, `{rows}` or `{error}` out.
///
/// # Errors
/// [`RecordError`] for a malformed record or request.
pub fn card_fill_json(req: &str) -> Result<Zeroizing<String>, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        values: CardValues,
        fields: Vec<usize>,
    }
    if req.len() > MAX_REQ {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    if r.fields.len() > 32 {
        return Err(RecordError::TooLarge);
    }
    let class = super::classify(&r.record);
    #[derive(Serialize)]
    struct Rows<'a> {
        rows: &'a [FillRow],
    }
    // Written into one presized buffer that is wiped on drop (no untracked copies of the values).
    let mut buf = Zeroizing::new(Vec::with_capacity(8192));
    let ok = match card_fill(&r.record, &class, r.group, &r.values, &r.fields) {
        Ok(rows) => serde_json::to_writer(&mut *buf, &Rows { rows: &rows }),
        Err(e) => serde_json::to_writer(&mut *buf, &serde_json::json!({ "error": e.code() })),
    };
    ok.map_err(|_| RecordError::Malformed)?;
    let s = std::str::from_utf8(&buf).map_err(|_| RecordError::Malformed)?;
    Ok(Zeroizing::new(s.to_owned()))
}

/// [`card_capture`] over JSON: `{record, group, typed}` in, the capture or `null` out.
///
/// # Errors
/// [`RecordError`] for a malformed request.
pub fn card_capture_json(req: &str) -> Result<Zeroizing<String>, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        typed: Vec<TypedField>,
    }
    if req.len() > MAX_REQ {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    if r.typed.len() > super::MAX_FIELDS {
        return Err(RecordError::TooLarge);
    }
    let class = super::classify(&r.record);
    serde_json::to_string(&card_capture(&r.record, &class, r.group, &r.typed))
        .map(Zeroizing::new)
        .map_err(|_| RecordError::Malformed)
}

#[cfg(test)]
mod tests;
