//! The D56 master-password strength meter. The rule lives in `pvault-core::strength` (the daemon
//! applies it again before anything is sent); this only runs it off the UI thread and keeps the
//! parts the meter shows. Nothing of the password is kept.

use iced::Task;
use pvault_core::strength::{MIN_MP_DICEWARE_WORDS, StrengthMethod, estimate_master_password};

use crate::secret_input::SecretInput;

/// What the meter shows.
#[derive(Debug, Clone, PartialEq)]
pub struct StrengthView {
    /// Meets D56.
    pub accepted: bool,
    /// The input was empty.
    pub empty: bool,
    /// Estimated bits (for display; `accepted` decides).
    pub bits: f64,
    /// zxcvbn's warning.
    pub warning: Option<String>,
    /// zxcvbn's suggestions.
    pub suggestions: Vec<String>,
    /// Distinct words from the EFF list found (the teaching message counts them).
    pub words: usize,
    /// The estimate came from list words.
    pub diceware: bool,
    /// The estimate came from the character-class rule (long random text).
    pub charset: bool,
}

impl StrengthView {
    /// The meter's message: what passes, in the design's words (`L-Components`, "Master password
    /// strength"). Built from the estimate only; the rule itself is core's.
    pub fn message(&self) -> String {
        if self.empty {
            return "Empty. Use 7 random words from the list, or 20+ truly random characters."
                .into();
        }
        if self.accepted {
            return if self.diceware {
                format!("{} words from the list", self.words)
            } else if self.charset {
                "Random characters, long enough".into()
            } else {
                "Strong enough".into()
            };
        }
        let tail = "There is no override.";
        if self.words > 0 {
            let more = MIN_MP_DICEWARE_WORDS.saturating_sub(self.words).max(1);
            let w = |n: usize| if n == 1 { "word" } else { "words" };
            return format!(
                "{} {} from the list. Add {more} more {}, or use 20+ truly random characters. {tail}",
                self.words,
                w(self.words),
                w(more)
            );
        }
        let mut msg = String::new();
        if let Some(w) = &self.warning {
            msg.push_str(w.trim_end_matches('.'));
            msg.push_str(". ");
        }
        msg.push_str("Use 7 random words from the list, or 20+ truly random characters. ");
        msg.push_str(tail);
        msg
    }
}

/// Runs the estimate now (blocking; tests and small inputs).
pub fn estimate(mp: &SecretInput, user_inputs: &[&str]) -> StrengthView {
    let s = estimate_master_password(&mp.to_core(), user_inputs);
    StrengthView {
        accepted: s.is_accepted(),
        empty: mp.is_empty(),
        bits: s.bits,
        warning: s.warning,
        suggestions: s.suggestions,
        words: s.diceware_words,
        diceware: s.method == StrengthMethod::Diceware,
        charset: s.method == StrengthMethod::Charset,
    }
}

/// Runs the estimate on a blocking thread. `generation` lets the caller drop stale answers (the
/// user typed on).
pub fn task<M: Send + 'static>(
    mp: SecretInput,
    user_input: String,
    generation: u64,
    on_done: fn(u64, StrengthView) -> M,
) -> Task<M> {
    Task::perform(
        async move {
            tokio::task::spawn_blocking(move || {
                let inputs: Vec<&str> = if user_input.is_empty() {
                    Vec::new()
                } else {
                    vec![user_input.as_str()]
                };
                estimate(&mp, &inputs)
            })
            .await
            .unwrap_or(StrengthView {
                accepted: false,
                empty: false,
                bits: 0.0,
                warning: Some("The strength check failed.".into()),
                suggestions: Vec::new(),
                words: 0,
                diceware: false,
                charset: false,
            })
        },
        move |v| on_done(generation, v),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_password_is_refused_and_seven_words_pass() {
        let weak = estimate(&SecretInput::new("correct horse".into()), &[]);
        assert!(!weak.accepted);
        // Seven distinct EFF long-list words (synthetic).
        let strong = estimate(
            &SecretInput::new("abacus zoom abdomen fiddle gravy nutmeg uptown".into()),
            &[],
        );
        assert!(strong.accepted, "bits {}", strong.bits);
        assert!(estimate(&SecretInput::default(), &[]).empty);
        assert_eq!(strong.message(), "7 words from the list");
    }

    #[test]
    fn teaching_message_counts_words() {
        let four = estimate(&SecretInput::new("abacus zoom abdomen fiddle".into()), &[]);
        assert!(!four.accepted);
        assert_eq!(
            four.message(),
            "4 words from the list. Add 3 more words, or use 20+ truly random characters. There \
             is no override."
        );
        let none = estimate(&SecretInput::new("password1".into()), &[]);
        assert!(none.message().ends_with("There is no override."));
    }
}
