-- Migration 2 (signup_webauthn feature): research/webauthn-spike.md §5.1, §7, §9 rows 4, 8, 10;
-- api.md §2, §4.5, §4.11; data-model §5.2 `webauthn_credentials`, `ceremonies`.
--
-- * `webauthn_credentials.sign_count`: the server's own copy of the authenticator's sign counter,
--   raised by a compare-and-set in the same transaction as the ceremony that used the key
--   (`UPDATE … WHERE credential_id = ? AND (?new = 0 OR sign_count < ?new)`; 0 rows with ?new > 0 →
--   `possible_clone`). The crate's own check runs against the credential copy inside the ceremony
--   state, taken at begin, so two overlapping ceremonies could otherwise both pass with one counter.
-- * The `attestation_serial` index goes: YubiKey attestation certificates are per batch, so the serial
--   can't tell two keys apart and must never be used for uniqueness (spike §5.1). The column stays as
--   information (NULL today); `excludeCredentials` + the credential-id primary key are the guarantee.
-- * `ceremonies.options`: the WebAuthn options JSON sent at begin, served again by
--   `GET /v1/ceremonies/{id}` to the handoff page (api.md §4.5). Not secret (the challenge in it is
--   what the authenticator signs). SPEC-DEVIATION (data-model §5.2): column not in the spec table.

ALTER TABLE webauthn_credentials ADD COLUMN sign_count INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0);
DROP INDEX webauthn_credentials_serial;
ALTER TABLE ceremonies ADD COLUMN options TEXT;
