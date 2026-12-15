//! What a pick types, from the fields the item has.

use pvault_native::ipc::{FillWhat, ItemView, kinds};

/// Which fields an item has (from `GetItem`; no values).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fields {
    /// Has a username.
    pub username: bool,
    /// Has a password.
    pub password: bool,
    /// Has a TOTP seed.
    pub otp: bool,
}

impl Fields {
    /// From the item view.
    pub fn of(view: &ItemView) -> Self {
        let has = |k: &str| view.fields.iter().any(|f| f.kind == k);
        Self {
            username: has(kinds::USERNAME),
            password: has(kinds::PASSWORD),
            otp: has(kinds::OTP),
        }
    }

    /// Whether `what` can be typed for this item.
    pub fn allows(self, what: FillWhat) -> bool {
        match what {
            FillWhat::Username => self.username,
            FillWhat::Password => self.password,
            FillWhat::Otp => self.otp,
            FillWhat::UsernameTabPassword => self.username && self.password,
            FillWhat::Unknown => false,
        }
    }

    /// What Enter types: username ⇥ password, else the password, else the username, else the code.
    pub fn default_choice(self) -> Option<FillWhat> {
        [
            FillWhat::UsernameTabPassword,
            FillWhat::Password,
            FillWhat::Username,
            FillWhat::Otp,
        ]
        .into_iter()
        .find(|&w| self.allows(w))
    }

    /// The choices to offer, in button order.
    pub fn choices(self) -> Vec<FillWhat> {
        [
            FillWhat::UsernameTabPassword,
            FillWhat::Password,
            FillWhat::Username,
            FillWhat::Otp,
        ]
        .into_iter()
        .filter(|&w| self.allows(w))
        .collect()
    }
}

/// Button label and key hint.
pub fn label(what: FillWhat) -> &'static str {
    match what {
        FillWhat::UsernameTabPassword => "User ⇥ Password",
        FillWhat::Password => "Password",
        FillWhat::Username => "Username",
        FillWhat::Otp => "One-time code",
        FillWhat::Unknown => "?",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_native::ipc::{FieldView, ItemSummary};

    fn view(kinds_: &[&str]) -> ItemView {
        ItemView {
            summary: ItemSummary {
                id: "i".into(),
                vault: "v".into(),
                kind: kinds::LOGIN.into(),
                title: "t".into(),
                subtitle: None,
                urls: vec![],
                favorite: false,
                trashed: false,
                revision: 1,
                sensitive: false,
                ..ItemSummary::default()
            },
            fields: kinds_
                .iter()
                .map(|k| FieldView {
                    id: (*k).into(),
                    label: (*k).into(),
                    kind: (*k).into(),
                    concealed: *k != kinds::USERNAME,
                    value: None,
                })
                .collect(),
            attachments: vec![],
            field_corrections: Vec::new(),
        }
    }

    #[test]
    fn defaults_follow_the_fields() {
        let all = Fields::of(&view(&[kinds::USERNAME, kinds::PASSWORD, kinds::OTP]));
        assert_eq!(all.default_choice(), Some(FillWhat::UsernameTabPassword));
        assert_eq!(all.choices().len(), 4);
        let pw = Fields::of(&view(&[kinds::PASSWORD]));
        assert_eq!(pw.default_choice(), Some(FillWhat::Password));
        assert!(!pw.allows(FillWhat::UsernameTabPassword));
        let user = Fields::of(&view(&[kinds::USERNAME]));
        assert_eq!(user.default_choice(), Some(FillWhat::Username));
        let otp = Fields::of(&view(&[kinds::OTP]));
        assert_eq!(otp.default_choice(), Some(FillWhat::Otp));
        assert_eq!(otp.choices(), vec![FillWhat::Otp]);
        let none = Fields::of(&view(&[kinds::NOTE_BODY]));
        assert_eq!(none.default_choice(), None);
        assert!(none.choices().is_empty());
        assert!(!all.allows(FillWhat::Unknown));
    }
}
