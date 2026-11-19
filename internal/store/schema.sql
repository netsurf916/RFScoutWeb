CREATE TABLE IF NOT EXISTS devices (
    device_id   TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL,
    nickname    TEXT,
    status      TEXT NOT NULL DEFAULT 'pending', -- pending | approved | revoked
    created_at  INTEGER NOT NULL,
    approved_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_devices_token_hash ON devices(token_hash);

CREATE TABLE IF NOT EXISTS records (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id      TEXT NOT NULL REFERENCES devices(device_id),
    seq            INTEGER NOT NULL,
    received_at    INTEGER NOT NULL,
    type           TEXT,
    utc            INTEGER,
    lat            REAL,
    lon            REAL,
    bssid          TEXT,
    ssid           TEXT,
    rssi           INTEGER,
    classification TEXT,
    raw            TEXT,
    UNIQUE(device_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_records_bssid ON records(bssid);
CREATE INDEX IF NOT EXISTS idx_records_type ON records(type);
CREATE INDEX IF NOT EXISTS idx_records_device ON records(device_id);

-- Admin accounts for the /admin/ approval UI. Managed with
-- `rfscoutweb create-user` / `list-users` / `delete-user`, never by hand-
-- editing the config file.
CREATE TABLE IF NOT EXISTS admin_users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);
