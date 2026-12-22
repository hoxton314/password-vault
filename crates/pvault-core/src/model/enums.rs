//! Text enums of the model. Every one keeps an unknown value verbatim (data-model.md §1.2 rule 2); the
//! doc of each type says what an unknown value means (always the most restrictive reading).

use ciborium::Value;

use super::ModelError;
use super::cbor::ZVal;

macro_rules! text_enum {
    (
        $(#[$meta:meta])*
        $name:ident { $( $(#[$vmeta:meta])* $variant:ident = $s:literal ),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
            /// A value this reader doesn't know, kept verbatim.
            Unknown(String),
        }

        impl $name {
            /// The CBOR text value.
            pub fn as_str(&self) -> &str {
                match self {
                    $( Self::$variant => $s, )+
                    Self::Unknown(s) => s,
                }
            }

            /// Parses a CBOR text value; never fails (unknown values are kept).
            pub fn parse(s: String) -> Self {
                match s.as_str() {
                    $( $s => Self::$variant, )+
                    _ => Self::Unknown(s),
                }
            }

            /// Whether this is a value the v1 schema defines.
            pub fn is_known(&self) -> bool {
                !matches!(self, Self::Unknown(_))
            }

            pub(crate) fn read(z: ZVal) -> Result<Self, ModelError> {
                z.text().map(Self::parse)
            }

            pub(crate) fn value(&self) -> Value {
                Value::Text(self.as_str().to_owned())
            }
        }
    };
}

text_enum!(
    /// Web URL entry match mode (url-matching.md §5). Default [`Host`](Self::Host) (D7). Unknown =
    /// **inert**: never matches, never a sibling.
    WebMode {
        /// Exact host, the default.
        Host = "host",
        /// Exact host and port.
        HostPort = "host+port",
        /// Registrable domain.
        Domain = "domain",
        /// URL prefix.
        Prefix = "prefix",
        /// Regular expression.
        Regex = "regex",
        /// Never fill.
        Never = "never",
    }
);

text_enum!(
    /// OTP kind. Unknown = the code is hidden.
    OtpKind {
        /// RFC 6238.
        Totp = "totp",
        /// RFC 4226.
        Hotp = "hotp",
    }
);

text_enum!(
    /// OTP HMAC algorithm, default SHA-1. Unknown = the code is hidden.
    OtpAlg {
        /// HMAC-SHA-1, the default.
        Sha1 = "sha1",
        /// HMAC-SHA-256.
        Sha256 = "sha256",
        /// HMAC-SHA-512.
        Sha512 = "sha512",
    }
);

text_enum!(
    /// Why a password went into history. Unknown = shown as "other".
    HistoryReason {
        /// Edited by hand.
        Edited = "edited",
        /// Replaced by a rotation.
        Rotated = "rotated",
        /// A rotation candidate that was never used.
        UnusedCandidate = "unused_candidate",
        /// A candidate the site rejected.
        RejectedCandidate = "rejected_candidate",
        /// A candidate whose outcome was never resolved.
        UnresolvedCandidate = "unresolved_candidate",
        /// An imported password that conflicted with the vault value.
        ImportedConflict = "imported_conflict",
        /// The losing side of a sync conflict.
        SyncConflict = "sync_conflict",
    }
);

text_enum!(
    /// Who made a history change. Unknown = shown as "other".
    HistoryVia {
        /// The user.
        Manual = "manual",
        /// The rotation agent (reserved, D50).
        Agent = "agent",
        /// An import.
        Import = "import",
    }
);

text_enum!(
    /// Who made a rotation attempt. `agent` is reserved until agent mode exists (D50). Unknown = shown as
    /// "other".
    AttemptVia {
        /// The user.
        Manual = "manual",
        /// The agent (reserved).
        Agent = "agent",
    }
);

text_enum!(
    /// Custom field kind. Unknown = treated as [`Hidden`](Self::Hidden) (masked).
    FieldKind {
        /// Plain text.
        Text = "text",
        /// Masked by default.
        Hidden = "hidden",
        /// A URL (never matched for autofill).
        Url = "url",
        /// An email address.
        Email = "email",
        /// A phone number.
        Phone = "phone",
        /// A date.
        Date = "date",
        /// A number.
        Number = "number",
    }
);

impl FieldKind {
    /// Whether the UI masks the value by default (`hidden`, and any unknown kind).
    pub fn masked_by_default(&self) -> bool {
        matches!(self, Self::Hidden | Self::Unknown(_))
    }
}

text_enum!(
    /// Import provenance (rotation-agent.md §1.5).
    SourceKind {
        /// Microsoft Edge CSV.
        Edge = "edge",
        /// Apple Passwords CSV.
        Apple = "apple",
        /// Bitwarden CSV (D117).
        Bitwarden = "bitwarden",
        /// 1Password CSV (D117).
        OnePassword = "onepassword",
        /// KeePassXC or KeePass 2 CSV (D117).
        KeePass = "keepass",
        /// Firefox CSV (D117).
        Firefox = "firefox",
        /// An `otpauth-migration://` export (data-model §21.4).
        Import = "import",
    }
);

text_enum!(
    /// Why an item is in the rotation queue. `agent_exposure` is reserved (D50).
    RotationReason {
        /// Imported from a plaintext file (D12).
        Imported = "imported",
        /// Password reused.
        Reused = "reused",
        /// Password weak.
        Weak = "weak",
        /// Password in a breach.
        Breached = "breached",
        /// Added by hand.
        Manual = "manual",
        /// Exposed to an agent (reserved).
        AgentExposure = "agent_exposure",
    }
);

text_enum!(
    /// Rotation queue state (rotation-agent.md §2.3).
    RotationState {
        /// Waiting.
        Pending = "pending",
        /// Being rotated.
        InProgress = "in_progress",
        /// Done.
        Rotated = "rotated",
        /// Skipped by the user.
        Skipped = "skipped",
        /// The site's change flow is broken.
        SiteBroken = "site_broken",
        /// The account no longer exists.
        AccountClosed = "account_closed",
    }
);

text_enum!(
    /// Rotation sub-step (rotation-agent.md §2.3).
    SubStep {
        /// Finding the change page.
        Locating = "locating",
        /// Signing in.
        SigningIn = "signing_in",
        /// The candidate is saved (needs `has_candidate`).
        CandidateSaved = "candidate_saved",
        /// Submitted to the site (needs `has_candidate`).
        Submitted = "submitted",
        /// Checking the new password (needs `has_candidate`).
        Verifying = "verifying",
    }
);

impl SubStep {
    /// Whether this sub-step requires a saved candidate (data-model.md §3.2 invariant).
    pub fn needs_candidate(&self) -> bool {
        matches!(
            self,
            Self::CandidateSaved | Self::Submitted | Self::Verifying
        )
    }
}

text_enum!(
    /// Why a rotation was closed.
    ClosedReason {
        /// The account was closed.
        Closed = "closed",
        /// The user gave up.
        Abandoned = "abandoned",
    }
);

text_enum!(
    /// How the change page was found (rotation-agent.md §2.4).
    FoundBy {
        /// Learned from an earlier rotation.
        Learned = "learned",
        /// From the quirks list.
        Quirks = "quirks",
        /// `/.well-known/change-password`.
        WellKnown = "well_known",
        /// Page heuristics.
        Heuristics = "heuristics",
        /// The user found it.
        ByHand = "by_hand",
    }
);

text_enum!(
    /// ssh-agent confirmation policy (TM-R22). Unknown = treated as [`EachUse`](Self::EachUse).
    ConfirmMode {
        /// Confirm every signature, the default.
        EachUse = "each_use",
        /// Confirm once per session.
        PerSession = "per_session",
    }
);

impl ConfirmMode {
    /// The policy to apply: an unknown mode is treated as `each_use`, the most restrictive.
    pub fn effective(&self) -> ConfirmMode {
        match self {
            Self::PerSession => Self::PerSession,
            _ => Self::EachUse,
        }
    }
}

/// What to do with a rotation candidate that is not promoted (data-model.md §3.2): it moves to
/// `history` with the matching reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateFate {
    /// Never used (`unused_candidate`).
    Unused,
    /// Rejected by the site (`rejected_candidate`).
    Rejected,
    /// Outcome never resolved (`unresolved_candidate`).
    Unresolved,
}

impl CandidateFate {
    /// The history reason recorded for this fate.
    pub fn history_reason(self) -> HistoryReason {
        match self {
            Self::Unused => HistoryReason::UnusedCandidate,
            Self::Rejected => HistoryReason::RejectedCandidate,
            Self::Unresolved => HistoryReason::UnresolvedCandidate,
        }
    }
}
