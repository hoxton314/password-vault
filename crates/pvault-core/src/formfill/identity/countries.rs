//! Country names for `country` fields (form-fill.md §11.4): ISO 3166-1 alpha-2 code, the English
//! name and the Polish name, plus a few common aliases. Matching is on text normalised as §6.1.

use super::super::text::norm;

/// `(code, English, Polish, aliases separated by '|')`.
const COUNTRIES: &[(&str, &str, &str, &str)] = &[
    ("AD", "Andorra", "Andora", ""),
    (
        "AE",
        "United Arab Emirates",
        "Zjednoczone Emiraty Arabskie",
        "UAE|Emiraty Arabskie",
    ),
    ("AL", "Albania", "Albania", ""),
    ("AM", "Armenia", "Armenia", ""),
    ("AR", "Argentina", "Argentyna", ""),
    ("AT", "Austria", "Austria", ""),
    ("AU", "Australia", "Australia", ""),
    ("AZ", "Azerbaijan", "Azerbejdżan", ""),
    ("BA", "Bosnia and Herzegovina", "Bośnia i Hercegowina", ""),
    ("BE", "Belgium", "Belgia", ""),
    ("BG", "Bulgaria", "Bułgaria", ""),
    ("BR", "Brazil", "Brazylia", ""),
    ("BY", "Belarus", "Białoruś", ""),
    ("CA", "Canada", "Kanada", ""),
    ("CH", "Switzerland", "Szwajcaria", ""),
    ("CL", "Chile", "Chile", ""),
    ("CN", "China", "Chiny", ""),
    ("CY", "Cyprus", "Cypr", ""),
    ("CZ", "Czechia", "Czechy", "Czech Republic|Republika Czeska"),
    ("DE", "Germany", "Niemcy", "Deutschland"),
    ("DK", "Denmark", "Dania", ""),
    ("EE", "Estonia", "Estonia", ""),
    ("EG", "Egypt", "Egipt", ""),
    ("ES", "Spain", "Hiszpania", "España"),
    ("FI", "Finland", "Finlandia", ""),
    ("FR", "France", "Francja", ""),
    (
        "GB",
        "United Kingdom",
        "Wielka Brytania",
        "UK|Great Britain|Zjednoczone Królestwo",
    ),
    ("GE", "Georgia", "Gruzja", ""),
    ("GR", "Greece", "Grecja", ""),
    ("HR", "Croatia", "Chorwacja", ""),
    ("HU", "Hungary", "Węgry", ""),
    ("IE", "Ireland", "Irlandia", ""),
    ("IL", "Israel", "Izrael", ""),
    ("IN", "India", "Indie", ""),
    ("IS", "Iceland", "Islandia", ""),
    ("IT", "Italy", "Włochy", "Italia"),
    ("JP", "Japan", "Japonia", ""),
    (
        "KR",
        "South Korea",
        "Korea Południowa",
        "Korea, Republic of",
    ),
    ("KZ", "Kazakhstan", "Kazachstan", ""),
    ("LI", "Liechtenstein", "Liechtenstein", ""),
    ("LT", "Lithuania", "Litwa", ""),
    ("LU", "Luxembourg", "Luksemburg", ""),
    ("LV", "Latvia", "Łotwa", ""),
    ("MC", "Monaco", "Monako", ""),
    ("MD", "Moldova", "Mołdawia", ""),
    ("ME", "Montenegro", "Czarnogóra", ""),
    ("MK", "North Macedonia", "Macedonia Północna", "Macedonia"),
    ("MT", "Malta", "Malta", ""),
    ("MX", "Mexico", "Meksyk", ""),
    (
        "NL",
        "Netherlands",
        "Holandia",
        "Niderlandy|Holland|The Netherlands",
    ),
    ("NO", "Norway", "Norwegia", ""),
    ("NZ", "New Zealand", "Nowa Zelandia", ""),
    ("PL", "Poland", "Polska", "Rzeczpospolita Polska"),
    ("PT", "Portugal", "Portugalia", ""),
    ("RO", "Romania", "Rumunia", ""),
    ("RS", "Serbia", "Serbia", ""),
    ("RU", "Russia", "Rosja", "Russian Federation"),
    ("SE", "Sweden", "Szwecja", ""),
    ("SI", "Slovenia", "Słowenia", ""),
    ("SK", "Slovakia", "Słowacja", ""),
    ("SM", "San Marino", "San Marino", ""),
    ("TR", "Turkey", "Turcja", "Türkiye"),
    ("UA", "Ukraine", "Ukraina", ""),
    (
        "US",
        "United States",
        "Stany Zjednoczone",
        "USA|United States of America|US",
    ),
    ("VA", "Vatican City", "Watykan", ""),
    ("ZA", "South Africa", "Republika Południowej Afryki", "RPA"),
];

fn key(s: &str) -> String {
    norm(s).trim().to_owned()
}

/// The code for a country name in any listed language or alias (normalised text).
pub fn country_by_name(text: &str) -> Option<&'static str> {
    let k = key(text);
    if k.is_empty() {
        return None;
    }
    COUNTRIES.iter().find_map(|(c, en, pl, al)| {
        let hit =
            key(en) == k || key(pl) == k || al.split('|').any(|a| !a.is_empty() && key(a) == k);
        hit.then_some(*c)
    })
}

/// The listed code equal (ignoring case) to `code`.
pub fn country_by_code(code: &str) -> Option<&'static str> {
    let c = code.trim();
    COUNTRIES
        .iter()
        .map(|(x, ..)| *x)
        .find(|x| x.eq_ignore_ascii_case(c))
}

/// The country's name in Polish (`polish`) or English; the code itself when it isn't listed.
pub(crate) fn country_name(code: &str, polish: bool) -> String {
    COUNTRIES
        .iter()
        .find(|(c, ..)| c.eq_ignore_ascii_case(code))
        .map_or_else(
            || code.to_ascii_uppercase(),
            |(_, en, pl, _)| (if polish { *pl } else { *en }).to_owned(),
        )
}

/// Whether `text` names the country `code` (code, name or alias).
pub(crate) fn names_country(text: &str, code: &str) -> bool {
    country_by_code(text).is_some_and(|c| c.eq_ignore_ascii_case(code))
        || country_by_name(text).is_some_and(|c| c.eq_ignore_ascii_case(code))
}
