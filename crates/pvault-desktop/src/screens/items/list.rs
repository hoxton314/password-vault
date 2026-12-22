//! The item list: which items a filter shows (pure, tested), and the list pane's rows (44 px,
//! letter avatar, `username · host` in mono, rotation / sensitive marks), skeleton and empty
//! states (`L-Items`).

use iced::widget::{Space, column, scrollable};
use iced::{Element, Length, Padding};
use pvault_native::ipc::{ItemSummary, VaultSummary, kinds};
use pvault_ui::tokens::layout;
use pvault_ui::widget::RowMark;

use pvault_ui::Icon;
use pvault_ui::widget as ui;
use pvault_ui::{color, space};

/// Which part of the vault the list shows (the filter column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    /// Everything not trashed or archived.
    #[default]
    All,
    /// Favourites.
    Favorites,
    /// In the rotation queue (`needs_rotation`).
    NeedsRotation,
    /// Sync conflict copies (`conflict_of`).
    Conflicts,
    /// Archived.
    Archived,
    /// In the trash.
    Trash,
}

impl View {
    /// Label.
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All items",
            Self::Favorites => "Favourites",
            Self::NeedsRotation => "Needs rotation",
            Self::Conflicts => "Conflict copies",
            Self::Archived => "Archived",
            Self::Trash => "Trash",
        }
    }
}

/// The item types a user can filter by (and create, except the keyring). "Form fill" is two stored
/// types on one list (D122): `identity` stands for both here.
pub const TYPES: [&str; 6] = [
    kinds::LOGIN,
    kinds::SECURE_NOTE,
    kinds::CARD,
    kinds::IDENTITY,
    kinds::SSH_KEY,
    kinds::KEYRING_SECRET,
];

/// The type a stored item is listed under: a form saved in the browser is a form fill template like
/// the ones made here (D122).
fn listed_as(kind: &str) -> &str {
    match kind {
        kinds::FORM_RECIPE => kinds::IDENTITY,
        k => k,
    }
}

/// People's name for an item type.
pub fn type_label(kind: &str) -> &str {
    match kind {
        kinds::LOGIN => "Login",
        kinds::SECURE_NOTE => "Secure note",
        kinds::CARD => "Card",
        kinds::IDENTITY | kinds::FORM_RECIPE => "Form fill",
        kinds::SSH_KEY => "SSH key",
        kinds::KEYRING_SECRET => "Keyring secret",
        other => other,
    }
}

/// The list filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Only this vault (`None` = every vault).
    pub vault: Option<String>,
    /// Only this item type.
    pub kind: Option<String>,
    /// Which part.
    pub view: View,
    /// Search text.
    pub query: String,
}

impl Filter {
    fn wants(&self, it: &ItemSummary) -> bool {
        if self.vault.as_ref().is_some_and(|v| *v != it.vault) {
            return false;
        }
        if self
            .kind
            .as_ref()
            .is_some_and(|k| listed_as(k) != listed_as(&it.kind))
        {
            return false;
        }
        let live = !it.trashed && !it.archived;
        match self.view {
            View::All => live,
            View::Favorites => live && it.favorite,
            View::NeedsRotation => live && it.needs_rotation,
            View::Conflicts => !it.trashed && it.conflict_of.is_some(),
            View::Archived => !it.trashed && it.archived,
            View::Trash => it.trashed,
        }
    }
}

/// How well `it` matches the search terms: `None` = not at all; smaller = better.
fn rank(it: &ItemSummary, terms: &[String]) -> Option<u8> {
    if terms.is_empty() {
        return Some(1);
    }
    let title = it.title.to_lowercase();
    let mut haystack = title.clone();
    for s in it
        .subtitle
        .iter()
        .chain(it.urls.iter())
        .chain(it.tags.iter())
    {
        haystack.push('\n');
        haystack.push_str(&s.to_lowercase());
    }
    if !terms.iter().all(|t| haystack.contains(t.as_str())) {
        return None;
    }
    Some(if title.starts_with(terms[0].as_str()) {
        0
    } else {
        1
    })
}

/// The items the filter shows, in list order: search rank, then favourites, then title.
pub fn visible<'a>(items: &'a [ItemSummary], f: &Filter) -> Vec<&'a ItemSummary> {
    let terms: Vec<String> = f.query.split_whitespace().map(str::to_lowercase).collect();
    let mut v: Vec<(u8, &ItemSummary)> = items
        .iter()
        .filter(|it| f.wants(it))
        .filter_map(|it| rank(it, &terms).map(|r| (r, it)))
        .collect();
    v.sort_by(|(ra, a), (rb, b)| {
        ra.cmp(rb)
            .then(b.favorite.cmp(&a.favorite))
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    v.into_iter().map(|(_, it)| it).collect()
}

/// Counts per view for the filter column (vault and type filters applied, no search).
pub fn count(items: &[ItemSummary], f: &Filter, view: View) -> usize {
    let f = Filter {
        view,
        query: String::new(),
        ..f.clone()
    };
    items.iter().filter(|it| f.wants(it)).count()
}

/// The next selection after moving `delta` rows from `current` (clamped; `None` → the first row).
pub fn step(visible: &[&ItemSummary], current: Option<&str>, delta: i32) -> Option<String> {
    if visible.is_empty() {
        return None;
    }
    let pos = current.and_then(|c| visible.iter().position(|it| it.id == c));
    let next = match pos {
        None => 0,
        Some(p) => (p as i64 + i64::from(delta)).clamp(0, visible.len() as i64 - 1) as usize,
    };
    Some(visible[next].id.clone())
}

/// The letter group of a title in the list: its first letter, upper-cased (`Łódź` → `Ł`), or `#`
/// for a title that starts with anything else.
pub fn letter_of(title: &str) -> char {
    match title.trim_start().chars().next() {
        Some(c) if c.is_alphabetic() => c.to_uppercase().next().unwrap_or(c),
        _ => '#',
    }
}

/// Lists at least this long show the letter-group footer (no search).
pub const LETTER_FOOTER_MIN: usize = 200;

/// The run of rows sharing the letter of the row at `pos`: (letter, first index, length).
fn letter_run(visible: &[&ItemSummary], pos: usize) -> (char, usize, usize) {
    let l = letter_of(&visible[pos].title);
    let same = |i: &usize| letter_of(&visible[*i].title) == l;
    let start = (0..pos).rev().take_while(same).last().unwrap_or(pos);
    let end = (pos..visible.len()).take_while(same).last().unwrap_or(pos);
    (l, start, end - start + 1)
}

/// Ctrl+↓ / Ctrl+↑: the first row of the next letter group, or the start of this group (then the
/// previous one) going up; with no selection, the first row. Favourites sort first, so a letter can appear twice; groups are runs.
pub fn jump_letter(visible: &[&ItemSummary], current: Option<&str>, down: bool) -> Option<String> {
    if visible.is_empty() {
        return None;
    }
    // Nothing selected (or the selection isn't shown): the first row, like ↓.
    let Some(pos) = current.and_then(|c| visible.iter().position(|it| it.id == c)) else {
        return Some(visible[0].id.clone());
    };
    let (_, start, len) = letter_run(visible, pos);
    let next = if down {
        (start + len).min(visible.len() - 1)
    } else if pos > start {
        start
    } else if start == 0 {
        0
    } else {
        letter_run(visible, start - 1).1
    };
    Some(visible[next].id.clone())
}

/// The footer line of a long list: "K · 214 items · Ctrl+↓ jumps a letter" for the selected row's
/// letter group (the first row's when nothing in the list is selected).
pub fn letter_footer(visible: &[&ItemSummary], selected: Option<&str>) -> Option<String> {
    if visible.len() < LETTER_FOOTER_MIN {
        return None;
    }
    let pos = selected
        .and_then(|c| visible.iter().position(|it| it.id == c))
        .unwrap_or(0);
    let (l, _, n) = letter_run(visible, pos);
    let items = if n == 1 { "item" } else { "items" };
    Some(format!(
        "{l} · {} {items} · Ctrl+↓ jumps a letter",
        pvault_ui::v3_items::group_count(n)
    ))
}

/// The vault's name.
pub fn vault_name<'a>(vaults: Option<&'a [VaultSummary]>, id: &str) -> &'a str {
    vaults
        .and_then(|v| v.iter().find(|v| v.id == id))
        .map_or("", |v| v.name.as_str())
}

/// The sidebar's name for a type filter (plural).
pub fn type_plural(kind: &str) -> &str {
    match kind {
        kinds::LOGIN => "Logins",
        kinds::SECURE_NOTE => "Secure notes",
        kinds::CARD => "Cards",
        kinds::IDENTITY | kinds::FORM_RECIPE => "Form fill",
        kinds::SSH_KEY => "SSH keys",
        kinds::KEYRING_SECRET => "Keyring secrets",
        other => other,
    }
}

/// The icon of an item type.
pub fn type_icon(kind: &str) -> Icon {
    match kind {
        kinds::SECURE_NOTE => Icon::Note,
        kinds::CARD => Icon::Card,
        kinds::IDENTITY | kinds::FORM_RECIPE => Icon::Fill,
        kinds::SSH_KEY => Icon::SshKey,
        kinds::KEYRING_SECRET => Icon::Keyring,
        _ => Icon::Login,
    }
}

/// The icon of a view in the sidebar.
pub fn view_icon(v: View) -> Icon {
    match v {
        View::All => Icon::Menu,
        View::Favorites => Icon::Tag,
        View::NeedsRotation => Icon::Rotate,
        View::Conflicts => Icon::Copy,
        View::Archived => Icon::History,
        View::Trash => Icon::Delete,
    }
}

/// The host of a URL as typed (`https://git.example.com:8443/x` → `git.example.com:8443`), for
/// display only (matching is pvault-core's).
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..end];
    host.rsplit_once('@').map_or(host, |(_, h)| h)
}

/// A URL split for display: (scheme with `://`, host, the rest).
pub fn url_parts(url: &str) -> (&str, &str, &str) {
    let (scheme, rest) = match url.find("://") {
        Some(i) => (&url[..i + 3], &url[i + 3..]),
        None => ("", url),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    (scheme, &rest[..end], &rest[end..])
}

/// The second line of a row: `username · host`, or what there is of it.
pub fn subtitle_of(it: &ItemSummary) -> String {
    let user = it.subtitle.as_deref().filter(|s| !s.is_empty());
    let url = it
        .url_entries
        .first()
        .map(|e| e.value.as_str())
        .or_else(|| it.urls.first().map(String::as_str));
    let host = url.map(host_of).filter(|h| !h.is_empty());
    let base = match (user, host) {
        (Some(u), Some(h)) => format!("{u} · {h}"),
        (Some(u), None) => u.to_owned(),
        (None, Some(h)) => h.to_owned(),
        (None, None) => type_label(&it.kind).to_owned(),
    };
    if it.conflict_of.is_some() {
        format!("conflict copy · {base}")
    } else {
        base
    }
}

/// Characters of the row title / subtitle that fit a list `width` px wide (approximate; iced has
/// no text-overflow, so the row ends in "…").
fn fit(width: f32, per_char: f32, marks: usize) -> usize {
    (((width - 76.0 - 20.0 * marks as f32) / per_char).floor() as usize).max(8)
}

/// One 44 px row: the item's icon (else the letter avatar), title, `username · host` in mono,
/// rotation / sensitive marks.
pub fn row_view<'a, M: Clone + 'a>(
    it: &'a ItemSummary,
    selected: bool,
    width: f32,
    icon: Option<&pvault_ui::item_icon::IconImage>,
    on_press: M,
) -> Element<'a, M> {
    let mut marks = Vec::new();
    if it.needs_rotation && !it.trashed {
        marks.push(RowMark::Rotation);
    }
    if it.sensitive {
        marks.push(RowMark::Sensitive);
    }
    let title = ui::ellipsize(&it.title, fit(width, 7.6, marks.len()));
    let sub = subtitle_of(it);
    let sub = ui::ellipsize(&sub, fit(width, 7.3, marks.len()));
    ui::list_row_with_icon(&title, &sub, selected, &marks, icon, Some(on_press)).into()
}

/// The list while the first load runs: skeleton rows, never a spinner page.
pub fn skeleton<'a, M: 'a>() -> Element<'a, M> {
    column((0..9).map(|i| pvault_ui::blocks::skeleton_row(i, layout::ROW_TALL, color::raised())))
        .spacing(1)
        .into()
}

/// An empty state of the list or the pane: the 16/700 heading and a muted line.
pub fn empty_state<'a, M: 'a>(heading: String, body: String) -> Element<'a, M> {
    pvault_ui::blocks::empty_state(None, heading, color::text(), ui::muted(body).into())
}

/// What the list says when it shows nothing.
pub fn empty_text(f: &Filter, total_live: usize) -> (String, String) {
    if !f.query.trim().is_empty() {
        let trash = if f.view == View::Trash {
            ""
        } else {
            " Items in the trash aren't searched from here."
        };
        return (
            format!("No item matches “{}”", ui::ellipsize(f.query.trim(), 40)),
            format!("Search looks at titles, usernames, URLs and tags. Esc clears it.{trash}"),
        );
    }
    match (f.view, &f.kind) {
        (View::All, None) if total_live == 0 => (
            "Nothing here yet".into(),
            "Add your first item, or import a browser export.".into(),
        ),
        (View::Trash, _) => (
            "Trash is empty".into(),
            "Items you move to the trash wait here until the vault's trash retention ends.".into(),
        ),
        (View::NeedsRotation, _) => (
            "Nothing to rotate".into(),
            "Imported and leaked passwords land here until you change them.".into(),
        ),
        (View::Favorites, _) => (
            "No favourites".into(),
            "Mark an item as a favourite in its editor to keep it here.".into(),
        ),
        (View::All, None) => (
            "Nothing in this vault".into(),
            "Pick All vaults in the sidebar to see every item.".into(),
        ),
        (View::All, Some(k)) if listed_as(k) == kinds::IDENTITY => (
            "No form fill yet".into(),
            "New, then Form fill, makes one: your address and any fields of your own. The browser \
             fills them in a form."
                .into(),
        ),
        (View::All, Some(k)) => (
            format!("No items of type {}", type_label(k)),
            "Ctrl+N makes a new login; the New menu has the other types.".into(),
        ),
        (v, _) => (
            format!("Nothing in {}", v.label().to_lowercase()),
            String::new(),
        ),
    }
}

/// The rows of the list pane (scrolling), `width` px wide.
pub fn list_view<'a, M: Clone + 'a>(
    shown: &[&'a ItemSummary],
    selected: Option<&str>,
    width: f32,
    icon_of: impl Fn(&ItemSummary) -> Option<&'a pvault_ui::item_icon::IconImage>,
    on_select: impl Fn(String) -> M,
) -> Element<'a, M> {
    let rows = shown.iter().map(|it| {
        let sel = selected == Some(it.id.as_str());
        row_view(it, sel, width, icon_of(it), on_select(it.id.clone()))
    });
    scrollable(
        column(rows)
            .spacing(1)
            .padding(Padding::from([6.0, 6.0]))
            .push(Space::new().height(space::L)),
    )
    // Embedded scrollbar: rows narrow while it shows, so nothing sits under the track.
    .spacing(space::XS)
    .height(Length::Fill)
    .into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn item(id: &str, vault: &str, kind: &str, title: &str) -> ItemSummary {
        ItemSummary {
            id: id.into(),
            vault: vault.into(),
            kind: kind.into(),
            title: title.into(),
            revision: 1,
            ..ItemSummary::default()
        }
    }

    fn sample() -> Vec<ItemSummary> {
        let mut a = item("a", "v1", kinds::LOGIN, "GitHub");
        a.subtitle = Some("owner@example.invalid".into());
        a.urls = vec!["https://github.com".into()];
        a.needs_rotation = true;
        let mut b = item("b", "v1", kinds::SECURE_NOTE, "Wifi at home");
        b.favorite = true;
        b.tags = vec!["house".into()];
        let mut c = item("c", "v2", kinds::LOGIN, "Fossil");
        c.urls = vec!["https://git.example.invalid".into()];
        c.conflict_of = Some("a".into());
        let mut d = item("d", "v1", kinds::LOGIN, "Old bank");
        d.trashed = true;
        let mut e = item("e", "v1", kinds::CARD, "Visa");
        e.archived = true;
        vec![a, b, c, d, e]
    }

    fn ids(v: &[&ItemSummary]) -> Vec<String> {
        v.iter().map(|i| i.id.clone()).collect()
    }

    #[test]
    fn views_split_live_trash_and_archive() {
        let items = sample();
        let mut f = Filter::default();
        assert_eq!(
            ids(&visible(&items, &f)),
            ["b", "c", "a"],
            "favourite first"
        );
        f.view = View::Trash;
        assert_eq!(ids(&visible(&items, &f)), ["d"]);
        f.view = View::Archived;
        assert_eq!(ids(&visible(&items, &f)), ["e"]);
        f.view = View::NeedsRotation;
        assert_eq!(ids(&visible(&items, &f)), ["a"]);
        f.view = View::Conflicts;
        assert_eq!(ids(&visible(&items, &f)), ["c"]);
        f.view = View::Favorites;
        assert_eq!(ids(&visible(&items, &f)), ["b"]);
        assert_eq!(count(&items, &Filter::default(), View::Trash), 1);
    }

    #[test]
    fn vault_type_and_search_filters() {
        let items = sample();
        let mut f = Filter {
            vault: Some("v1".into()),
            ..Filter::default()
        };
        assert_eq!(ids(&visible(&items, &f)), ["b", "a"]);
        f.kind = Some(kinds::LOGIN.into());
        assert_eq!(ids(&visible(&items, &f)), ["a"]);
        let mut f = Filter {
            query: "GIT".into(),
            ..Filter::default()
        };
        // Title prefix ranks above a URL hit.
        assert_eq!(ids(&visible(&items, &f)), ["a", "c"]);
        f.query = "example house".into();
        assert!(visible(&items, &f).is_empty(), "every term must match");
        f.query = "house".into();
        assert_eq!(ids(&visible(&items, &f)), ["b"], "tags are searched");
        f.query = "owner@".into();
        assert_eq!(ids(&visible(&items, &f)), ["a"], "usernames are searched");
    }

    /// D122: what was made here and what the browser saved are one list with one name.
    #[test]
    fn form_fill_is_one_list() {
        let items = [
            item("a", "v1", kinds::IDENTITY, "Home"),
            item("b", "v1", kinds::FORM_RECIPE, "Parcel form"),
            item("c", "v1", kinds::LOGIN, "GitHub"),
        ];
        let f = Filter {
            kind: Some(kinds::IDENTITY.into()),
            ..Filter::default()
        };
        assert_eq!(ids(&visible(&items, &f)), ["a", "b"]);
        assert_eq!(count(&items, &f, View::All), 2);
        assert!(!TYPES.contains(&kinds::FORM_RECIPE));
        for it in &items[..2] {
            assert_eq!(subtitle_of(it), "Form fill");
        }
        assert_eq!(empty_text(&f, 1).0, "No form fill yet");
    }

    #[test]
    fn hosts_and_subtitles_for_display() {
        assert_eq!(
            host_of("https://git.example.com:8443/user/login"),
            "git.example.com:8443"
        );
        assert_eq!(host_of("https://alice@example.com/x"), "example.com");
        assert_eq!(host_of("example.com"), "example.com");
        assert_eq!(
            url_parts("https://git.example.com/user/login"),
            ("https://", "git.example.com", "/user/login")
        );
        assert_eq!(url_parts("^https://.*"), ("^https://", ".*", ""));
        let items = sample();
        assert_eq!(subtitle_of(&items[0]), "owner@example.invalid · github.com");
        assert_eq!(subtitle_of(&items[1]), "Secure note");
        assert_eq!(
            subtitle_of(&items[2]),
            "conflict copy · git.example.invalid"
        );
    }

    #[test]
    fn empty_states_say_why() {
        let mut f = Filter::default();
        assert_eq!(empty_text(&f, 0).0, "Nothing here yet");
        assert_eq!(empty_text(&f, 3).0, "Nothing in this vault");
        f.query = "żółw".into();
        assert_eq!(empty_text(&f, 3).0, "No item matches “żółw”");
        f.query.clear();
        f.view = View::Trash;
        assert_eq!(empty_text(&f, 3).0, "Trash is empty");
        f.view = View::All;
        f.kind = Some(kinds::SSH_KEY.into());
        assert_eq!(empty_text(&f, 3).0, "No items of type SSH key");
    }

    #[test]
    fn long_titles_fit_the_row() {
        let n = fit(340.0, 7.6, 2);
        let t = "Łódź — zgłoszenia do repozytorium gminnego i jeszcze dłuższy tytuł";
        let e = ui::ellipsize(t, n);
        assert!(e.ends_with('…') && e.chars().count() == n);
        assert!(fit(280.0, 7.6, 0) < fit(340.0, 7.6, 0));
    }

    #[test]
    fn letter_groups_jump_and_footer() {
        let titles = [
            "Alpha",
            "anchor",
            "Beta",
            "Łódź",
            "łoś",
            "1password",
            "Zeta",
        ];
        let items: Vec<ItemSummary> = titles
            .iter()
            .enumerate()
            .map(|(i, t)| item(&i.to_string(), "v1", kinds::LOGIN, t))
            .collect();
        let v: Vec<&ItemSummary> = items.iter().collect();
        assert_eq!(letter_of("łoś"), 'Ł');
        assert_eq!(letter_of("  1password"), '#');
        assert_eq!(jump_letter(&v, None, true).as_deref(), Some("0"));
        assert_eq!(jump_letter(&v, Some("0"), true).as_deref(), Some("2"));
        assert_eq!(jump_letter(&v, Some("2"), true).as_deref(), Some("3"));
        assert_eq!(jump_letter(&v, Some("3"), true).as_deref(), Some("5"));
        assert_eq!(
            jump_letter(&v, Some("6"), true).as_deref(),
            Some("6"),
            "clamps"
        );
        assert_eq!(jump_letter(&v, Some("4"), false).as_deref(), Some("3"));
        assert_eq!(jump_letter(&v, Some("3"), false).as_deref(), Some("2"));
        assert_eq!(jump_letter(&v, Some("2"), false).as_deref(), Some("0"));
        assert_eq!(jump_letter(&v, Some("0"), false).as_deref(), Some("0"));
        assert_eq!(jump_letter(&[], None, true), None);
        assert_eq!(letter_footer(&v, Some("4")), None, "short lists have none");
        let many: Vec<ItemSummary> = (0..LETTER_FOOTER_MIN + 10)
            .map(|i| item(&format!("{i:04}"), "v1", kinds::LOGIN, &format!("K{i:04}")))
            .collect();
        let v: Vec<&ItemSummary> = many.iter().collect();
        assert_eq!(
            letter_footer(&v, None).unwrap(),
            "K · 210 items · Ctrl+↓ jumps a letter"
        );
    }

    #[test]
    fn stepping_clamps() {
        let items = sample();
        let v = visible(&items, &Filter::default());
        assert_eq!(step(&v, None, 1).as_deref(), Some("b"));
        assert_eq!(step(&v, Some("b"), 1).as_deref(), Some("c"));
        assert_eq!(step(&v, Some("a"), 1).as_deref(), Some("a"));
        assert_eq!(step(&v, Some("b"), -1).as_deref(), Some("b"));
        assert_eq!(step(&v, Some("gone"), 1).as_deref(), Some("b"));
        assert_eq!(step(&[], None, 1), None);
    }
}
