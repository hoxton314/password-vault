-- IP-2b: FIDO metadata (api.md §20, data-model §20.4).

-- The verified BLOB in use (singleton). Re-verified at every load. No bundled snapshot (D86): `source`
-- is `fetched` or `imported`.
CREATE TABLE mds_cache (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    no           INTEGER NOT NULL CHECK (no >= 0),
    next_update  TEXT NOT NULL,
    etag         TEXT,
    fetched_at   INTEGER NOT NULL,
    verified_at  INTEGER NOT NULL,
    source       TEXT NOT NULL CHECK (source IN ('fetched', 'imported')),
    blob         BLOB NOT NULL,
    crls         BLOB
) STRICT;

-- data-model §20.4: per-credential MDS facts. `active` is 0 for a keyless `key_add` still pending
-- (crypto §26.6); every existing row stays 1.
ALTER TABLE webauthn_credentials ADD COLUMN cert_level TEXT CHECK (cert_level IS NULL OR cert_level IN ('L1', 'L1plus', 'L2', 'L2plus', 'L3', 'L3plus'));
ALTER TABLE webauthn_credentials ADD COLUMN mds_no INTEGER;
ALTER TABLE webauthn_credentials ADD COLUMN mds_flag TEXT;
ALTER TABLE webauthn_credentials ADD COLUMN active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1));
