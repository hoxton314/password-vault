//! The error model (api.md §1.7): one type, one stable `code` per row of the table.
//!
//! ```json
//! { "error": { "code": "manifest_conflict", "message": "Vault changed on the server.",
//!              "retry_after_s": null, "details": { "head_seq": 812 } } }
//! ```
//!
//! `message` is fixed English per code (or a fixed string the caller passes): never request data, never
//! a secret. `details` is per code and never contains secrets either (api.md §1.9). Construct errors
//! with the named constructors; `with_details` adds the per-code details.

use std::borrow::Cow;

use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde_json::{Value, json};

/// `Result` with [`ApiError`].
pub type ApiResult<T> = Result<T, ApiError>;

/// An API error: HTTP status, stable code, fixed message, optional `retry_after_s` and `details`.
#[derive(Debug, Clone)]
pub struct ApiError {
    /// HTTP status.
    pub status: StatusCode,
    /// Stable code (api.md §1.7).
    pub code: &'static str,
    /// English for logs and developers; fixed text, never request data.
    pub message: Cow<'static, str>,
    /// For `rate_limited` (also sent as `Retry-After`).
    pub retry_after_s: Option<u64>,
    /// Per-code details; never secrets.
    pub details: Option<Value>,
}

macro_rules! ctor {
    ($(#[$m:meta])* $name:ident, $status:ident, $code:literal, $msg:literal) => {
        $(#[$m])*
        pub fn $name() -> Self {
            Self::new(StatusCode::$status, $code, $msg)
        }
    };
}

impl ApiError {
    /// Any status and code with a fixed message.
    pub fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message: Cow::Borrowed(message),
            retry_after_s: None,
            details: None,
        }
    }

    /// Adds `details` (a JSON object; never secrets).
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Replaces the message with another fixed string.
    pub fn with_message(mut self, message: &'static str) -> Self {
        self.message = Cow::Borrowed(message);
        self
    }

    ctor!(
        /// 400 `bad_request`: malformed JSON, unknown field, bad base64, wrong lengths.
        bad_request,
        BAD_REQUEST,
        "bad_request",
        "Malformed request."
    );
    ctor!(
        /// 401 `unauthenticated`: no or unknown token.
        unauthenticated,
        UNAUTHORIZED,
        "unauthenticated",
        "Not signed in."
    );
    ctor!(
        /// 401 `session_node_mismatch`: token used from another tailnet node.
        session_node_mismatch,
        UNAUTHORIZED,
        "session_node_mismatch",
        "Session belongs to another device on the network."
    );
    ctor!(
        /// 401 `invalid_credentials`: wrong `AuthKey`/`RecoveryAuthKey`, unknown account, bad challenge.
        invalid_credentials,
        UNAUTHORIZED,
        "invalid_credentials",
        "Invalid credentials."
    );
    ctor!(
        /// 401 `signature_invalid`: device signature doesn't verify, or challenge expired/used/wrong purpose.
        signature_invalid,
        UNAUTHORIZED,
        "signature_invalid",
        "Device signature invalid."
    );
    ctor!(
        /// 403 `gate_denied` (api.md §1.2). Body without detail.
        gate_denied,
        FORBIDDEN,
        "gate_denied",
        "Forbidden."
    );
    ctor!(
        /// 403 `csrf`: missing `Pvault-Csrf: 1`.
        csrf,
        FORBIDDEN,
        "csrf",
        "Missing CSRF header."
    );
    ctor!(
        /// 403 `forbidden`: authenticated but not allowed (vault role, session kind, account state).
        forbidden,
        FORBIDDEN,
        "forbidden",
        "Not allowed."
    );
    ctor!(
        /// 403 `webauthn_required`.
        webauthn_required,
        FORBIDDEN,
        "webauthn_required",
        "A security key is required."
    );
    ctor!(
        /// 403 `signup_closed`.
        signup_closed,
        FORBIDDEN,
        "signup_closed",
        "Sign-up is closed."
    );
    ctor!(
        /// 403 `setup_token_invalid`.
        setup_token_invalid,
        FORBIDDEN,
        "setup_token_invalid",
        "Setup token invalid."
    );
    ctor!(
        /// 404 `not_found`: unknown id within the caller's account (also unknown routes).
        not_found,
        NOT_FOUND,
        "not_found",
        "Not found."
    );
    ctor!(
        /// 405 `method_not_allowed` (not in §1.7's table: axum's method mismatch, mapped to the JSON form).
        method_not_allowed,
        METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "Method not allowed."
    );
    ctor!(
        /// 409 `already_processed`: retry of a session-creating request (api.md §1.6).
        already_processed,
        CONFLICT,
        "already_processed",
        "Request already processed."
    );
    ctor!(
        /// 410 `ceremony_expired`.
        ceremony_expired,
        GONE,
        "ceremony_expired",
        "Ceremony expired."
    );
    ctor!(
        /// 410 `cursor_expired`.
        cursor_expired,
        GONE,
        "cursor_expired",
        "Cursor expired; fetch everything."
    );
    ctor!(
        /// 413 `too_large`: body or part over the limit.
        too_large,
        PAYLOAD_TOO_LARGE,
        "too_large",
        "Request too large."
    );
    ctor!(
        /// 422 `idempotency_mismatch`.
        idempotency_mismatch,
        UNPROCESSABLE_ENTITY,
        "idempotency_mismatch",
        "Idempotency key reused with a different request."
    );
    ctor!(
        /// 422 `manifest_invalid`.
        manifest_invalid,
        UNPROCESSABLE_ENTITY,
        "manifest_invalid",
        "Manifest invalid."
    );
    ctor!(
        /// 422 `kdf_below_floor`.
        kdf_below_floor,
        UNPROCESSABLE_ENTITY,
        "kdf_below_floor",
        "KDF parameters below the floor."
    );
    ctor!(
        /// 422 `webauthn_failed`.
        webauthn_failed,
        UNPROCESSABLE_ENTITY,
        "webauthn_failed",
        "Security key check failed."
    );
    ctor!(
        /// 426 `client_too_old` (api.md §1.4).
        client_too_old,
        UPGRADE_REQUIRED,
        "client_too_old",
        "Client too old; update it."
    );
    ctor!(
        /// 502 `upstream_unavailable`: HIBP unreachable.
        upstream_unavailable,
        BAD_GATEWAY,
        "upstream_unavailable",
        "Upstream unavailable."
    );
    ctor!(
        /// 503 `unavailable`: DB locked/unwritable, shim down.
        unavailable,
        SERVICE_UNAVAILABLE,
        "unavailable",
        "Service unavailable."
    );
    ctor!(
        /// Forbidden `feature_disabled`: A feature switched off on this server (install-policy §3.10).
        feature_disabled,
        FORBIDDEN,
        "feature_disabled",
        "Feature disabled on this server."
    );
    ctor!(
        /// Forbidden `hardware_key_required`: A hardware device key is required (software keys refused: keyless accounts, `devices.software_keys = refuse`; api §19.1).
        hardware_key_required,
        FORBIDDEN,
        "hardware_key_required",
        "Hardware device key required."
    );
    ctor!(
        /// Service Unavailable `mds_unavailable`: No verified FIDO metadata and `without_mds = refuse` (api §20.2).
        mds_unavailable,
        SERVICE_UNAVAILABLE,
        "mds_unavailable",
        "FIDO metadata unavailable."
    );
    ctor!(
        /// Conflict `keyless_account`: The operation needs a security key; a keyless account uses a delayed action (api §19.1).
        keyless_account,
        CONFLICT,
        "keyless_account",
        "Keyless account."
    );
    ctor!(
        /// Unauthorized `approval_required`: An approval-key signature or `AuthKey` is missing, or the approval isn't approved (api §19.1).
        approval_required,
        UNAUTHORIZED,
        "approval_required",
        "Approval required."
    );
    ctor!(
        /// Forbidden `approval_denied`: The approval was denied (api §19.3).
        approval_denied,
        FORBIDDEN,
        "approval_denied",
        "Approval denied."
    );
    ctor!(
        /// Gone `approval_expired`: The approval expired (api §19.3).
        approval_expired,
        GONE,
        "approval_expired",
        "Approval expired."
    );
    ctor!(
        /// Unprocessable Entity `approval_code_invalid`: Wrong approval code (api §19.3).
        approval_code_invalid,
        UNPROCESSABLE_ENTITY,
        "approval_code_invalid",
        "Wrong approval code."
    );
    ctor!(
        /// Forbidden `attestation_required`: Platform key attestation is required (crypto §26.11).
        attestation_required,
        FORBIDDEN,
        "attestation_required",
        "Attestation required."
    );
    ctor!(
        /// Unprocessable Entity `attestation_invalid`: The platform key attestation failed (crypto §26.11).
        attestation_invalid,
        UNPROCESSABLE_ENTITY,
        "attestation_invalid",
        "Attestation invalid."
    );
    ctor!(
        /// Forbidden `source_not_allowed`: Not an allowed network source for a keyless enrolment or web sign-in (crypto §26.4).
        source_not_allowed,
        FORBIDDEN,
        "source_not_allowed",
        "Network source not allowed."
    );
    ctor!(
        /// Forbidden `not_senior`: Only the initiator or a senior device may cancel (crypto §26.3.2).
        not_senior,
        FORBIDDEN,
        "not_senior",
        "Not senior."
    );
    ctor!(
        /// Forbidden `device_under_revocation`: A senior device's open revoke freezes this device (crypto §26.3.2).
        device_under_revocation,
        FORBIDDEN,
        "device_under_revocation",
        "Device under revocation."
    );
    ctor!(
        /// Conflict `recovery_not_cancellable`: A recovery started on a keyless account can't be cancelled (D83).
        recovery_not_cancellable,
        CONFLICT,
        "recovery_not_cancellable",
        "Recovery not cancellable."
    );
    ctor!(
        /// Conflict `approval_key_required`: The calling device needs an approval key (crypto §26.6).
        approval_key_required,
        CONFLICT,
        "approval_key_required",
        "Approval key required."
    );
    ctor!(
        /// Conflict `software_key_devices`: A native device still has a software key (crypto §26.6).
        software_key_devices,
        CONFLICT,
        "software_key_devices",
        "Software-key devices enrolled."
    );
    ctor!(
        /// Conflict `client_policy`: The client build doesn't allow keyless mode (api §19.1).
        client_policy,
        CONFLICT,
        "client_policy",
        "Client build refuses keyless mode."
    );
    ctor!(
        /// Conflict `min_security_keys`: The server's `min_security_keys` forbids this (crypto §26.6).
        min_security_keys,
        CONFLICT,
        "min_security_keys",
        "Minimum security keys."
    );
    ctor!(
        /// Conflict `recovery_pending`: A recovery is open (crypto §26.3.2).
        recovery_pending,
        CONFLICT,
        "recovery_pending",
        "Recovery pending."
    );
    ctor!(
        /// 500 `internal`: a bug or an unexpected I/O failure (not in §1.7's table; never carries detail).
        internal,
        INTERNAL_SERVER_ERROR,
        "internal",
        "Internal error."
    );

    /// 401 `session_expired`; `refreshable` = only the 5-min token TTL passed (api.md §1.7).
    pub fn session_expired(refreshable: bool) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "session_expired",
            "Session expired.",
        )
        .with_details(json!({ "refreshable": refreshable }))
    }

    /// 401 `session_ended` with `details.reason`.
    pub fn session_ended(reason: &str) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "session_ended", "Session ended.")
            .with_details(json!({ "reason": reason }))
    }

    /// 401 `device_revoked` with `details.reason` and `details.at` (callers add `chain` for recovery).
    pub fn device_revoked(reason: &str, at: i64) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "device_revoked",
            "Device revoked.",
        )
        .with_details(json!({ "reason": reason, "at": at }))
    }

    /// 401 `mp_required` with `details.reason` ∈ `mp_age`, `restart`, `mp_changed`, `not_supported`.
    pub fn mp_required(reason: &str) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "mp_required",
            "Master password required.",
        )
        .with_details(json!({ "reason": reason }))
    }

    /// 403 `native_app_required` with `details.role` (api.md §4.16).
    pub fn native_app_required(role: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "native_app_required",
            "Use the Password Vault app for this.",
        )
        .with_details(json!({ "role": role }))
    }

    /// 403 `stepup_required` with `details.purpose`.
    pub fn stepup_required(purpose: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "stepup_required",
            "A fresh security-key confirmation is required.",
        )
        .with_details(json!({ "purpose": purpose }))
    }

    /// 409 `manifest_conflict` with `details.head_seq`.
    pub fn manifest_conflict(head_seq: i64) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "manifest_conflict",
            "Vault changed on the server.",
        )
        .with_details(json!({ "head_seq": head_seq }))
    }

    /// 409 with any other conflict code of the table (`item_conflict`, `item_deleted`,
    /// `min_security_keys`, `recovery_pending`, `recovery_cancelled`); add details with
    /// [`with_details`](Self::with_details).
    pub fn conflict(code: &'static str, message: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    /// 429 `rate_limited` with `retry_after_s` (≥ 1) and a `Retry-After` header.
    pub fn rate_limited(retry_after_s: u64) -> Self {
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests.",
        );
        e.retry_after_s = Some(retry_after_s.max(1));
        e
    }

    /// The JSON body of api.md §1.7.
    pub fn body(&self) -> Value {
        json!({ "error": {
            "code": self.code,
            "message": self.message,
            "retry_after_s": self.retry_after_s,
            "details": self.details,
        }})
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.code)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = crate::http::encoding::json_response(self.status, &self.body());
        if let Some(s) = self.retry_after_s
            && let Ok(v) = HeaderValue::from_str(&s.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp.extensions_mut().insert(ErrorCode(self.code));
        resp
    }
}

/// Response extension carrying the error code, for the access log.
#[derive(Debug, Clone, Copy)]
pub struct ErrorCode(pub &'static str);

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        crate::db::map_sqlite_error(&e)
    }
}

impl From<pvault_core::rng::RngError> for ApiError {
    fn from(_: pvault_core::rng::RngError) -> Self {
        tracing::error!("RNG failure");
        Self::internal()
    }
}

impl ApiError {
    /// 409 `action_pending` (api §19.1), `details.action_id`.
    pub fn action_pending(action_id: &str) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "action_pending",
            "An account change of this kind is pending.",
        )
        .with_details(json!({ "action_id": action_id }))
    }

    /// 409 `action_not_ready` (api §19.1), `details.not_before`.
    pub fn action_not_ready(not_before: i64) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "action_not_ready",
            "The account change isn't ready yet.",
        )
        .with_details(json!({ "not_before": not_before }))
    }

    /// 409 `action_params_mismatch` (api §19.1 row 26): the commit's declared `params_hash` isn't
    /// the one the `policy` action fixed.
    pub fn action_params_mismatch() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "action_params_mismatch",
            "The written record doesn't match the account change that was started.",
        )
    }

    /// 409 `action_cancelled` (api §19.1), `details.reason` ∈ `cancelled`, `superseded`, `expired`,
    /// `finished`.
    pub fn action_cancelled(reason: &str) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "action_cancelled",
            "The account change has ended.",
        )
        .with_details(json!({ "reason": reason }))
    }
}
