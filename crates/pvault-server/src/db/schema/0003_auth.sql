-- Migration 3 (auth feature, api.md §4.10): revoking a device ends its sessions
-- (`UPDATE sessions … WHERE device_id = ?`) and drops its ceremonies (`DELETE FROM ceremonies WHERE
-- device_id = ?`). Neither column leads an existing index (`sessions_account_device` starts with
-- `account_id`), so both were full scans.

CREATE INDEX sessions_device ON sessions (device_id);
CREATE INDEX ceremonies_device ON ceremonies (device_id);
