-- D100 F2: a keyless sign-up says so at `signup/begin` (`keyless: true`, api.md §3 and §19.1); the
-- server then starts no security-key ceremony (so it never needs FIDO metadata) and `signup/finish`
-- accepts only the keyless form for it (0 keys and an approval key), and only the keyed form for the
-- others.
ALTER TABLE signups ADD COLUMN keyless INTEGER NOT NULL DEFAULT 0 CHECK (keyless IN (0, 1));
