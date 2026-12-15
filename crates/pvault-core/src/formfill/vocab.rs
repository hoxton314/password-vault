//! The classifier's vocabulary (form-fill.md §6.1): one regular expression per concept, English and
//! Polish, matched against text normalised by [`super::text`] (lower case, no diacritics, `ł` → `l`,
//! single spaces). Words live only here: the extension has none (form-fill.md §7.4).

use std::sync::OnceLock;

use regex::Regex;

/// What a piece of field text can mention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Concept {
    /// An account identifier word: username, login, client number, identyfikator.
    User,
    /// E-mail.
    Email,
    /// A phone number.
    Phone,
    /// Password.
    Password,
    /// Current / old password.
    Current,
    /// New / choose / create.
    New,
    /// Repeat / confirm.
    Confirm,
    /// A one-time code.
    Otp,
    /// Codes that are not one-time codes: postcode, promo, captcha, card security code.
    NotOtp,
    /// Search.
    Search,
    /// Personal and address data: names, street, city, PESEL, company.
    Identity,
    /// Newsletter or subscription.
    Newsletter,
}

impl Concept {
    /// Every field concept, in feature order.
    pub(crate) const ALL: [Concept; 12] = [
        Concept::User,
        Concept::Email,
        Concept::Phone,
        Concept::Password,
        Concept::Current,
        Concept::New,
        Concept::Confirm,
        Concept::Otp,
        Concept::NotOtp,
        Concept::Search,
        Concept::Identity,
        Concept::Newsletter,
    ];

    /// The feature-name fragment.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Concept::User => "user",
            Concept::Email => "email",
            Concept::Phone => "phone",
            Concept::Password => "password",
            Concept::Current => "current",
            Concept::New => "new",
            Concept::Confirm => "confirm",
            Concept::Otp => "otp",
            Concept::NotOtp => "not_otp",
            Concept::Search => "search",
            Concept::Identity => "identity",
            Concept::Newsletter => "newsletter",
        }
    }

    fn pattern(self) -> &'static str {
        match self {
            Concept::User => {
                r"\b(user ?name|user ?id|user|login|logon|log in name|sign in name|nick|nickname|account (name|number|id)|member (name|number|id)|customer (number|id)|client (number|id)|nazwa uzytkownika|uzytkownik\w*|identyfikator\w*|id klienta|numer klienta|nr klienta|numer konta klienta|login id)\b"
            }
            Concept::Email => {
                r"\b(e ?mail\w*|email address|mail|adres e ?mail|adres poczty|poczta)\b"
            }
            Concept::Phone => {
                r"\b(phone|telephone|mobile|cell|tel|telefon\w*|komork\w*|numer telefonu|nr telefonu)\b"
            }
            Concept::Password => {
                r"\b(password\w*|passwd|pass ?word|pass|pwd|pw|passphrase|haslo|hasla|hasle|haslem)\b"
            }
            Concept::Current => {
                r"\b(current|old|existing|previous|present|obecne\w*|aktualne\w*|dotychczasowe\w*|stare\w*)\b"
            }
            Concept::New => {
                r"\b(new|create|choose|pick|set|nowe\w*|nowy|utworz|ustaw|wybierz|wymysl|zaloz)\b"
            }
            Concept::Confirm => {
                r"\b(confirm\w*|repeat|retype|re ?type|re ?enter|reenter|again|verify|verification password|powtorz\w*|powtorzone|potwierdz\w*|ponownie|jeszcze raz)\b"
            }
            Concept::Otp => {
                r"\b(otp|totp|one ?time|2fa|two ?factor|2 ?step|two ?step|mfa|verification|verify code|security code|authentication code|auth code|authenticator|passcode|sms|code|digit|digits|kod|kodu|kodem|token|weryfikac\w*|jednorazow\w*|autoryzac\w*|uwierzytelni\w*)\b"
            }
            Concept::NotOtp => {
                r"\b(zip|postal|post ?code|postcode|pocztow\w*|promo\w*|rabat\w*|coupon|voucher|discount|gift|captcha|obrazk\w*|cvc|cvv|cvv2|cvn|card|karty|karta|karcie|blik|zabezpieczajac\w*|expir\w*|waznosci|kupon\w*|referral|polecaj\w*|security answer|odpowiedz)\b"
            }
            Concept::Search => r"\b(search|szukaj|wyszukaj|wyszukiwanie|query|find)\b",
            Concept::Identity => {
                r"\b(first name|last name|full name|given name|family name|surname|name|imie|nazwisko|nazwa firmy|street address|home address|postal address|mailing address|shipping address|billing address|delivery address|address line|address 1|address 2|adres zamieszkania|adres zameldowania|adres dostawy|adres do korespondencji|adres pocztowy|street|ulica|city|town|miasto|miejscowosc|country|kraj|company|firma|nip|pesel|birth|urodzenia|apartment|lokalu|domu|state|wojewodztwo|comment|komentarz|message|wiadomosc|subject|temat)\b"
            }
            Concept::Newsletter => {
                r"\b(newsletter\w*|subscribe|subscription|zapisz sie|subskrybuj|subskrypcj\w*|nowosci|promocje|updates)\b"
            }
        }
    }

    /// Whether normalised `text` mentions this concept.
    pub(crate) fn hit(self, text: &str) -> bool {
        static RES: OnceLock<Vec<Regex>> = OnceLock::new();
        let res = RES.get_or_init(|| {
            Concept::ALL
                .iter()
                .map(|c| Regex::new(c.pattern()).expect("vocab regex"))
                .collect()
        });
        let i = Concept::ALL.iter().position(|c| *c == self).unwrap_or(0);
        res.get(i).is_some_and(|r| r.is_match(text))
    }
}

/// What a group's headings and buttons can say about the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cue {
    /// Sign in.
    Login,
    /// Sign up / create an account.
    Signup,
    /// Change / reset / set a password.
    Change,
    /// Two-step verification.
    OtpStep,
    /// "Forgot password?"
    Forgot,
    /// Next / continue (a multi-step form).
    Next,
    /// A form that isn't about an account: contact, comment, newsletter, order, application.
    NotAccount,
    /// An address or personal-details form: delivery, shipping, billing, invoice data (§11.5).
    Address,
    /// A card payment form: payment, card details, pay (§12.1).
    Payment,
}

impl Cue {
    /// Every cue, in feature order.
    pub(crate) const ALL: [Cue; 9] = [
        Cue::Login,
        Cue::Signup,
        Cue::Change,
        Cue::OtpStep,
        Cue::Forgot,
        Cue::Next,
        Cue::NotAccount,
        Cue::Address,
        Cue::Payment,
    ];

    /// The feature-name fragment.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Cue::Login => "login",
            Cue::Signup => "signup",
            Cue::Change => "change",
            Cue::OtpStep => "otp_step",
            Cue::Forgot => "forgot",
            Cue::Next => "next",
            Cue::NotAccount => "not_account",
            Cue::Address => "address",
            Cue::Payment => "payment",
        }
    }

    fn pattern(self) -> &'static str {
        match self {
            Cue::Login => {
                r"\b(log ?in|log ?on|sign ?in|sign ?on|zaloguj\w*|logowanie|logowania|zalogowac|wejdz|welcome back|witaj ponownie)\b"
            }
            Cue::Signup => {
                r"\b(sign ?up|register|registration|create (an |your |new )?account|join|get started|zarejestruj\w*|rejestracj\w*|zaloz (nowe )?konto|utworz (nowe )?konto|nowe konto|new account|create account|zakladanie konta)\b"
            }
            Cue::Change => {
                r"\b((change|update|reset|set|choose|create) (your |a |new )*password|new password|password reset|zmien haslo|zmiana hasla|zmienic haslo|nowe haslo|ustaw (nowe )?haslo|resetuj haslo|reset hasla|resetowanie hasla|odzyskiwanie hasla)\b"
            }
            Cue::OtpStep => {
                r"\b(verif\w*|two ?step|2 ?step|two ?factor|2fa|mfa|one ?time|authenticat\w*|security code|weryfik\w*|kod sms|kod z aplikacji|kod jednorazowy|uwierzytelni\w*|autoryzac\w*|potwierdz logowanie)\b"
            }
            Cue::Forgot => {
                r"\b(forgot\w*|trouble signing in|can t sign in|nie pamietasz|zapomnial\w*|przypomnij)\b"
            }
            Cue::Next => r"\b(next|continue|dalej|kontynuuj|przejdz dalej)\b",
            Cue::NotAccount => {
                r"\b(contact( us)?|kontakt\w*|comment\w*|komentarz\w*|leave a reply|message|wiadomosc\w*|send message|wyslij wiadomosc|newsletter\w*|subscribe|subskrybuj|zapisz sie|zapytanie|question|pytanie|calculat\w*|kalkulator\w*|oblicz|wniosek|wniosku|application|apply|checkout|shipping|delivery|dostaw\w*|zamowieni\w*|order|place order|zamow\w*|kup\w*|pay|zaplac\w*|platnosc\w*|payment|rezerwacj\w*|booking|book now|search|szukaj)\b"
            }
            Cue::Address => {
                r"\b(address\w*|adres\w*|shipping|delivery|billing|invoice|checkout|dostaw\w*|wysylk\w*|faktur\w*|dane osobowe|dane do \w+|personal (details|information|data)|your details|contact details|dane kontaktowe|twoje dane|dane klienta|dane zamawiajacego|odbiorc\w*|recipient|zameldowani\w*|zamieszkani\w*|korespondenc\w*)\b"
            }
            Cue::Payment => {
                r"\b(pay|pay now|payment\w*|platnosc\w*|platnosci|zaplac\w*|oplac\w*|card details|card information|card info|dane karty|karta platnicza|karta kredytowa|karta debetowa|credit card|debit card|credit or debit card|place order and pay|zamawiam i place|kupuje i place|pay with card|zaplac karta|platnosc karta)\b"
            }
        }
    }

    /// Whether normalised `text` carries this cue.
    pub(crate) fn hit(self, text: &str) -> bool {
        static RES: OnceLock<Vec<Regex>> = OnceLock::new();
        let res = RES.get_or_init(|| {
            Cue::ALL
                .iter()
                .map(|c| Regex::new(c.pattern()).expect("cue regex"))
                .collect()
        });
        let i = Cue::ALL.iter().position(|c| *c == self).unwrap_or(0);
        res.get(i).is_some_and(|r| r.is_match(text))
    }
}

/// Whether normalised button text reads like a submit of a login, sign-up, change or code form.
pub(crate) fn submit_text(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"\b(log ?in|log ?on|sign ?in|sign ?on|sign ?up|register|submit|continue|next|save|change|update|create( an| your)? account|join|enter|go|ok|verify|confirm|send|zaloguj\w*|zarejestruj\w*|dalej|kontynuuj|zapisz|zmien|wyslij|zatwierdz|potwierdz\w*|zaloz konto|utworz konto|wejdz|weryfikuj|gotowe)\b",
        )
        .expect("submit regex")
    });
    re.is_match(text)
}

#[cfg(test)]
mod tests {
    use super::super::text::norm;
    use super::*;

    fn hit(c: Concept, s: &str) -> bool {
        c.hit(&norm(s))
    }

    #[test]
    fn polish_words() {
        assert!(hit(Concept::Password, "Hasło"));
        assert!(hit(Concept::Confirm, "Powtórz hasło"));
        assert!(hit(Concept::New, "Nowe hasło"));
        assert!(hit(Concept::Current, "Obecne hasło"));
        assert!(hit(Concept::User, "Nazwa użytkownika"));
        assert!(hit(Concept::User, "Numer klienta lub login"));
        assert!(hit(Concept::Otp, "Kod SMS"));
        assert!(hit(Concept::NotOtp, "Kod pocztowy"));
        assert!(hit(Concept::NotOtp, "Kod rabatowy"));
        assert!(Cue::Login.hit(&norm("Zaloguj się")));
        assert!(Cue::Signup.hit(&norm("Załóż konto")));
        assert!(Cue::Change.hit(&norm("Zmiana hasła")));
        assert!(submit_text(&norm("Zaloguj się")));
    }

    #[test]
    fn english_words() {
        assert!(hit(Concept::Email, "Email address"));
        assert!(hit(Concept::Email, "E-mail"));
        assert!(hit(Concept::Otp, "Enter the 6-digit code"));
        assert!(!hit(Concept::Password, "Passport number"));
        assert!(Cue::Signup.hit(&norm("Create your account")));
        assert!(Cue::Change.hit(&norm("Change password")));
        assert!(!submit_text(&norm("Cancel")));
    }
}
