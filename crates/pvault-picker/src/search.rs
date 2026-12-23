//! Search by name and the selection (url-matching §7.5: the hotkey has no trustworthy URL, so the
//! user searches; the window title never selects or filters anything).
//!
//! Matching ignores case and accents ("lodz" finds "Łódź", core's `text::fold`) over the title, then
//! the username, then the URLs' text. Every word of the query must match one of them. Ranking: title starts with the query, a title word starts
//! with it, title contains it, then username, then URL; favourites first within a rank; then by
//! title.

use pvault_core::text::fold;
use pvault_native::ipc::ItemSummary;

/// Most rows shown.
pub const MAX_RESULTS: usize = 50;

/// One item the user can pick (no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Item id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Username, if the list has it.
    pub username: Option<String>,
    /// URLs (matched as text only).
    pub urls: Vec<String>,
    /// Favourite.
    pub favorite: bool,
    folded_title: String,
    folded_user: String,
    folded_urls: String,
}

impl Candidate {
    /// From the daemon's list entry. Trashed items are dropped by the caller.
    pub fn from_summary(s: &ItemSummary) -> Self {
        Self::new(&s.id, &s.title, s.subtitle.as_deref(), &s.urls, s.favorite)
    }

    /// A candidate.
    pub fn new(
        id: &str,
        title: &str,
        username: Option<&str>,
        urls: &[String],
        favorite: bool,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            username: username.map(str::to_owned),
            urls: urls.to_vec(),
            favorite,
            folded_title: fold(title),
            folded_user: fold(username.unwrap_or_default()),
            folded_urls: fold(&urls.join(" ")),
        }
    }

    /// Rank for one query word (lower is better), or `None`.
    fn word_rank(&self, w: &str) -> Option<u8> {
        if self.folded_title.starts_with(w) {
            Some(0)
        } else if self
            .folded_title
            .split(|c: char| !c.is_alphanumeric())
            .any(|part| part.starts_with(w))
        {
            Some(1)
        } else if self.folded_title.contains(w) {
            Some(2)
        } else if self.folded_user.contains(w) {
            Some(3)
        } else if self.folded_urls.contains(w) {
            Some(4)
        } else {
            None
        }
    }

    /// Rank for a whole query: the worst word's rank, or `None` if a word matches nothing.
    fn rank(&self, words: &[String]) -> Option<u8> {
        let mut worst = 0;
        for w in words {
            worst = worst.max(self.word_rank(w)?);
        }
        Some(worst)
    }
}

/// The picker's list state.
#[derive(Debug, Default)]
pub struct SearchState {
    items: Vec<Candidate>,
    query: String,
    results: Vec<usize>,
    selected: usize,
}

impl SearchState {
    /// With these items and an empty query.
    pub fn new(items: Vec<Candidate>) -> Self {
        let mut s = Self {
            items,
            ..Self::default()
        };
        s.refresh();
        s
    }

    /// The query.
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Sets the query; the selection goes back to the top.
    pub fn set_query(&mut self, q: &str) {
        q.clone_into(&mut self.query);
        self.selected = 0;
        self.refresh();
    }

    fn refresh(&mut self) {
        let words: Vec<String> = self.query.split_whitespace().map(fold).collect();
        let mut ranked: Vec<(u8, usize)> = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.rank(&words).map(|r| (r, i)))
            .collect();
        ranked.sort_by(|a, b| {
            let (ca, cb) = (&self.items[a.1], &self.items[b.1]);
            a.0.cmp(&b.0)
                .then(cb.favorite.cmp(&ca.favorite))
                .then(ca.folded_title.cmp(&cb.folded_title))
                .then(ca.folded_user.cmp(&cb.folded_user))
        });
        self.results = ranked
            .into_iter()
            .take(MAX_RESULTS)
            .map(|(_, i)| i)
            .collect();
        if self.selected >= self.results.len() {
            self.selected = self.results.len().saturating_sub(1);
        }
    }

    /// The matching items, best first.
    pub fn results(&self) -> impl Iterator<Item = &Candidate> {
        self.results.iter().map(|&i| &self.items[i])
    }

    /// Number of matches shown.
    pub fn len(&self) -> usize {
        self.results.len()
    }

    /// Whether nothing matches.
    pub fn is_empty(&self) -> bool {
        self.results.is_empty()
    }

    /// Index of the selected row.
    pub fn selected_index(&self) -> usize {
        self.selected
    }

    /// The selected item.
    pub fn selected(&self) -> Option<&Candidate> {
        self.results.get(self.selected).map(|&i| &self.items[i])
    }

    /// Selects row `i` (clamped).
    pub fn select(&mut self, i: usize) {
        self.selected = i.min(self.results.len().saturating_sub(1));
    }

    /// Moves the selection down, wrapping.
    pub fn down(&mut self) {
        if !self.results.is_empty() {
            self.selected = (self.selected + 1) % self.results.len();
        }
    }

    /// Moves the selection up, wrapping.
    pub fn up(&mut self) {
        if !self.results.is_empty() {
            self.selected = (self.selected + self.results.len() - 1) % self.results.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: &str, title: &str, user: Option<&str>, url: &str, fav: bool) -> Candidate {
        let urls = if url.is_empty() {
            vec![]
        } else {
            vec![url.to_owned()]
        };
        Candidate::new(id, title, user, &urls, fav)
    }

    fn ids(s: &SearchState) -> Vec<&str> {
        s.results().map(|c| c.id.as_str()).collect()
    }

    fn sample() -> SearchState {
        SearchState::new(vec![
            c(
                "gh",
                "GitHub",
                Some("alice"),
                "https://github.com/login",
                false,
            ),
            c(
                "gl",
                "GitLab work",
                Some("alice.work"),
                "https://gitlab.example",
                false,
            ),
            c(
                "fg",
                "Fossil",
                Some("mallory"),
                "https://git.example.org",
                true,
            ),
            c(
                "bank",
                "My Bank",
                Some("1234"),
                "https://bank.example",
                false,
            ),
            c("ssh", "Server ssh-key passphrase", None, "", false),
        ])
    }

    #[test]
    fn empty_query_lists_favourites_then_by_title() {
        let s = sample();
        assert_eq!(ids(&s), ["fg", "gh", "gl", "bank", "ssh"]);
        assert_eq!(s.selected().unwrap().id, "fg");
    }

    #[test]
    fn ranks_prefix_then_word_then_contains_then_user_then_url() {
        let mut s = sample();
        s.set_query("git");
        // title prefix (GitHub, GitLab) before URL-only (Fossil: git.example.org).
        assert_eq!(ids(&s), ["gh", "gl", "fg"]);
        s.set_query("work");
        assert_eq!(ids(&s), ["gl"]);
        s.set_query("bank");
        assert_eq!(ids(&s), ["bank"]); // word start ("My Bank")
        s.set_query("mallory");
        assert_eq!(ids(&s), ["fg"]); // username
        s.set_query("ssh pass");
        assert_eq!(ids(&s), ["ssh"]);
    }

    #[test]
    fn every_word_must_match_and_case_is_ignored() {
        let mut s = sample();
        s.set_query("GIT alice");
        assert_eq!(ids(&s), ["gh", "gl"]);
        s.set_query("git nobody");
        assert!(s.is_empty());
        assert!(s.selected().is_none());
    }

    #[test]
    fn non_ascii_titles() {
        let mut s = SearchState::new(vec![
            c("a", "Żabka", None, "", false),
            c("b", "Poczta Polska", Some("łukasz"), "", false),
        ]);
        s.set_query("żab");
        assert_eq!(ids(&s), ["a"]);
        s.set_query("ŁUK");
        assert_eq!(ids(&s), ["b"]);
    }

    #[test]
    fn accents_dont_matter_and_l_with_a_stroke_sorts_with_l() {
        let mut s = SearchState::new(vec![
            c("m", "Mail", None, "", false),
            c("lodz", "Łódź tram", Some("żółw"), "", false),
            c("lab", "Lab", None, "", false),
            c("ls", "Lunch", None, "", false),
        ]);
        assert_eq!(ids(&s), ["lab", "lodz", "ls", "m"]);
        s.set_query("lodz");
        assert_eq!(ids(&s), ["lodz"]);
        s.set_query("zolw");
        assert_eq!(ids(&s), ["lodz"]);
        // An accent typed in the query finds plain text too.
        s.set_query("łab");
        assert_eq!(ids(&s), ["lab"]);
    }

    #[test]
    fn selection_moves_wraps_and_resets() {
        let mut s = sample();
        s.down();
        s.down();
        assert_eq!(s.selected().unwrap().id, "gl");
        s.up();
        s.up();
        s.up();
        assert_eq!(s.selected().unwrap().id, "ssh");
        s.set_query("git");
        assert_eq!(s.selected_index(), 0);
        s.select(99);
        assert_eq!(s.selected().unwrap().id, "fg");
        let mut empty = SearchState::new(vec![]);
        empty.down();
        empty.up();
        assert!(empty.selected().is_none());
    }

    #[test]
    fn results_are_capped() {
        let items = (0..200)
            .map(|i| c(&i.to_string(), &format!("item {i:03}"), None, "", false))
            .collect();
        let s = SearchState::new(items);
        assert_eq!(s.len(), MAX_RESULTS);
    }
}
