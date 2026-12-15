-- IP-2a: install policy and gate modes (install-policy.md, api.md §21, data-model §20.1, §20.5).

-- data-model §20.5: the session's peer binding. With gate `tailscale` the value stays the node StableID
-- (copied, no rewrite); with gate `none` it is the address per `sessions.peer_binding`.
ALTER TABLE sessions RENAME COLUMN node_stable_id TO peer_key;

-- data-model §20.1: account mode and the policy flags of GET /v1/session.
--   action_delay_s: the keyless delay (crypto §26.3.1); NULL while the account has keys.
--   mode: derived (`keyed` = at least one active key), changed only by crypto §26.6's transitions.
--   below_key_count: fewer keys than `min_security_keys` (install-policy §3.1), refreshed at start.
--   keys_below_authenticator_policy: a key doesn't meet a later-tightened `authenticators` (api §20.3).
ALTER TABLE accounts ADD COLUMN action_delay_s INTEGER CHECK (action_delay_s IS NULL OR action_delay_s BETWEEN 0 AND 1209600);
ALTER TABLE accounts ADD COLUMN mode TEXT NOT NULL DEFAULT 'keyed' CHECK (mode IN ('keyed', 'keyless'));
ALTER TABLE accounts ADD COLUMN below_key_count INTEGER NOT NULL DEFAULT 0 CHECK (below_key_count IN (0, 1));
ALTER TABLE accounts ADD COLUMN keys_below_authenticator_policy INTEGER NOT NULL DEFAULT 0 CHECK (keys_below_authenticator_policy IN (0, 1));
