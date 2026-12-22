//! Cards that expire soon (form-fill.md §15, D118): read from the card's overview only, so nothing
//! secret is needed. A card is valid to the last day of its expiry month (UTC).

use crate::encoding::ItemId;
use crate::formfill::card::{full_year, month_start_ms};
use crate::model::{Ms, Overview, OverviewBody};

/// A card is listed this long before its last valid day ends: 60 days.
pub const CARD_SOON_MS: Ms = 60 * 86_400_000;

/// One listed card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiringCard {
    /// The item.
    pub item_id: ItemId,
    /// Its title.
    pub title: String,
    /// Last four digits of the number.
    pub last4: String,
    /// Expiry month, 1–12.
    pub exp_month: u8,
    /// Expiry year, four digits.
    pub exp_year: u64,
    /// The expiry month has ended; otherwise it ends within [`CARD_SOON_MS`].
    pub expired: bool,
}

/// The cards among `items` that have expired or do so within [`CARD_SOON_MS`], the earliest expiry
/// first. Trashed and archived cards, and cards without a full expiry date, are left out.
pub fn expiring_cards<'a>(
    items: impl IntoIterator<Item = (ItemId, &'a Overview)>,
    now: Ms,
) -> Vec<ExpiringCard> {
    let mut out: Vec<ExpiringCard> = items
        .into_iter()
        .filter(|(_, ov)| !ov.common.is_archived() && !ov.common.is_trashed())
        .filter_map(|(item_id, ov)| {
            let OverviewBody::Card(c) = &ov.body else {
                return None;
            };
            let (month, year) = (c.exp_month?, full_year(c.exp_year?));
            // The first moment after the last valid day.
            let end = match month {
                12 => month_start_ms(year.checked_add(1)?, 1)?,
                m => month_start_ms(year, m + 1)?,
            };
            (end <= now.saturating_add(CARD_SOON_MS)).then(|| ExpiringCard {
                item_id,
                title: ov.common.title.clone(),
                last4: c.last4.clone(),
                exp_month: month,
                exp_year: year,
                expired: end <= now,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        (a.exp_year, a.exp_month, &a.title, a.item_id.as_bytes()).cmp(&(
            b.exp_year,
            b.exp_month,
            &b.title,
            b.item_id.as_bytes(),
        ))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CardOverview, CommonOverview};

    const DAY: Ms = 86_400_000;

    fn card(title: &str, month: Option<u8>, year: Option<u64>) -> Overview {
        Overview::new(
            CommonOverview::new(title, 1),
            OverviewBody::Card(CardOverview {
                brand: "visa".into(),
                last4: "4242".into(),
                cardholder: None,
                exp_month: month,
                exp_year: year,
            }),
        )
    }

    fn list(ov: &Overview, now: Ms) -> Option<bool> {
        let r = expiring_cards([(ItemId::from_bytes([1; 16]), ov)], now);
        r.first().map(|c| c.expired)
    }

    #[test]
    fn a_card_is_valid_to_the_last_day_of_its_month() {
        let end = month_start_ms(2028, 9).unwrap();
        for year in [28, 2028] {
            let c = card("Bank", Some(8), Some(year));
            assert_eq!(list(&c, end - 60 * DAY - 1), None);
            assert_eq!(list(&c, end - 60 * DAY), Some(false));
            assert_eq!(list(&c, end - 1), Some(false), "31 August still works");
            assert_eq!(list(&c, end), Some(true));
        }
        // December ends with the year.
        let dec = card("Bank", Some(12), Some(2028));
        let end = month_start_ms(2029, 1).unwrap();
        assert_eq!(list(&dec, end - 1), Some(false));
        assert_eq!(list(&dec, end), Some(true));
    }

    #[test]
    fn cards_without_a_date_and_hidden_ones_are_left_out() {
        let now = month_start_ms(2030, 1).unwrap();
        assert_eq!(list(&card("a", None, Some(2028)), now), None);
        assert_eq!(list(&card("a", Some(1), None), now), None);
        assert_eq!(list(&card("a", Some(12), Some(u64::MAX)), now), None);
        let mut archived = card("a", Some(1), Some(2028));
        archived.common.archived_at = Some(1);
        assert_eq!(list(&archived, now), None);
        let mut trashed = card("a", Some(1), Some(2028));
        trashed.common.trashed_at = Some(1);
        assert_eq!(list(&trashed, now), None);
    }

    #[test]
    fn earliest_first() {
        let now = month_start_ms(2028, 9).unwrap();
        let (a, b, c) = (
            card("A", Some(9), Some(2028)),
            card("B", Some(8), Some(28)),
            card("C", Some(12), Some(2027)),
        );
        let ids = [1, 2, 3].map(|n| ItemId::from_bytes([n; 16]));
        let r = expiring_cards([(ids[0], &a), (ids[1], &b), (ids[2], &c)], now);
        let got: Vec<_> = r.iter().map(|c| (c.title.as_str(), c.expired)).collect();
        assert_eq!(got, [("C", true), ("B", true), ("A", false)]);
        assert_eq!(r[1].exp_year, 2028);
    }
}
