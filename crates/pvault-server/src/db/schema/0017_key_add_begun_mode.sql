-- D105 (a), audit run 2: a `key_add` ceremony records the account mode it was begun under
-- (1 keyless, 0 keyed; NULL for every other kind). `security-keys/finish` refuses a ceremony whose
-- recorded mode is not the account's mode at finish (api.md §4.11, §19.1 rows 20–21).
ALTER TABLE ceremonies ADD COLUMN begun_keyless INTEGER CHECK (begun_keyless IS NULL OR begun_keyless IN (0, 1));
