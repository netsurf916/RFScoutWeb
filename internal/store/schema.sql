CREATE TABLE IF NOT EXISTS devices (
    device_id   TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL,
    nickname    TEXT,
    status      TEXT NOT NULL DEFAULT 'pending', -- pending | approved | revoked
    created_at  INTEGER NOT NULL,
    approved_at INTEGER,
    enroll_ip   TEXT, -- client address of the first enrollment knock (added by migration on older DBs)
    last_knock_at INTEGER, -- latest knock while pending; stale pending rows expire (added by migration)
    -- Random ID issued at each approval and returned by /enroll. A device keeps
    -- one upload cursor per (endpoint, enrollment_id), so a new approval (for
    -- example after the database was wiped) makes it resend everything it holds.
    enrollment_id TEXT -- added by migration on older DBs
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
    -- For a Wi-Fi station record: the AP BSSID the station was last seen
    -- exchanging frames with, so stations can be grouped by network. NULL
    -- when unknown. Added by migration on older DBs; its index is created
    -- in Go after that migration (see Store.Open).
    associated_bssid TEXT,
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

-- Derived, disposable position-estimate cache: one row per BSSID,
-- rebuilt from that BSSID's complete history in `records` every time new
-- data arrives for it (see Store.RecomputeEstimateForBSSID), or in bulk
-- via `rfscoutweb recompute-estimates`. Never hand-edited, and safe to
-- drop and rebuild entirely from `records` at any time.
CREATE TABLE IF NOT EXISTS bssid_estimates (
    bssid          TEXT PRIMARY KEY,
    center_lat     REAL NOT NULL,
    center_lon     REAL NOT NULL,
    radius_meters  REAL NOT NULL,
    method         TEXT NOT NULL, -- "multilateration" or "centroid"
    observations   INTEGER NOT NULL,
    best_rssi      INTEGER,
    ssid           TEXT,
    classification TEXT,
    last_seen      INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

-- One row per archived raw PCAPNG upload (see POST /v1/import-pcap).
-- hash is the sha256 of the complete upload and doubles as its filename
-- on disk under the configured pcap_archive_dir, so re-uploading the
-- same file is a metadata no-op, never a second copy on disk.
CREATE TABLE IF NOT EXISTS pcap_imports (
    hash        TEXT PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    filename    TEXT,
    size_bytes  INTEGER NOT NULL,
    uploaded_at INTEGER NOT NULL
);
