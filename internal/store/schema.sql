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
    radius_meters  REAL NOT NULL, -- observed footprint (see internal/geo)
    uncertainty_meters REAL,      -- estimated center error; NULL before estimator v2
    method         TEXT NOT NULL, -- "multilateration", "weighted-centroid" or "centroid"
    observations   INTEGER NOT NULL,
    best_rssi      INTEGER,
    ssid           TEXT,
    classification TEXT,
    last_seen      INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

-- Which geo.Version last rebuilt every row of bssid_estimates; the server
-- recomputes them all in the background when it differs.
CREATE TABLE IF NOT EXISTS estimator_state (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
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

-- Everything below is derived from archived captures by the analysis worker
-- (internal/analysis) and is rebuilt whenever analysis.Version changes; it
-- is safe to drop. pcap_imports gains analyzer_version, analyzed_at,
-- analysis_error, stats and track columns by migration (see Store.Open).

-- One row per identity (address type + MAC, the firmware's canonical key)
-- per capture.
CREATE TABLE IF NOT EXISTS capture_devices (
    capture          TEXT NOT NULL,
    mac              TEXT NOT NULL,
    addr_type        INTEGER NOT NULL,
    sources          INTEGER NOT NULL, -- 1 Wi-Fi, 2 BLE
    kind             TEXT NOT NULL,    -- ap | station | ble
    vendor           TEXT,
    randomized       INTEGER NOT NULL,
    first_seen       INTEGER,
    last_seen        INTEGER,
    packets          INTEGER NOT NULL,
    best_rssi        INTEGER,
    ssid             TEXT,
    auth             TEXT,
    name             TEXT,
    class            TEXT, -- surveillance class at the default (Possible) threshold
    brand            TEXT,
    score            INTEGER NOT NULL DEFAULT 0,
    associated_bssid TEXT,
    details          TEXT, -- JSON
    PRIMARY KEY (capture, mac, addr_type)
);
CREATE INDEX IF NOT EXISTS idx_capture_devices_mac ON capture_devices(mac);
CREATE INDEX IF NOT EXISTS idx_capture_devices_assoc ON capture_devices(associated_bssid);

CREATE TABLE IF NOT EXISTS capture_events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    capture  TEXT NOT NULL,
    type     TEXT NOT NULL,
    severity TEXT NOT NULL,
    utc      INTEGER,
    lat      REAL,
    lon      REAL,
    mac      TEXT,
    peer     TEXT,
    details  TEXT
);
CREATE INDEX IF NOT EXISTS idx_capture_events_capture ON capture_events(capture);
CREATE INDEX IF NOT EXISTS idx_capture_events_mac ON capture_events(mac);
CREATE INDEX IF NOT EXISTS idx_capture_events_peer ON capture_events(peer);

-- Decoded Open Drone ID location reports.
CREATE TABLE IF NOT EXISTS remote_id_reports (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    capture      TEXT NOT NULL,
    mac          TEXT NOT NULL,
    utc          INTEGER,
    rx_lat       REAL,
    rx_lon       REAL,
    rssi         INTEGER,
    transport    TEXT,
    lat          REAL NOT NULL,
    lon          REAL NOT NULL,
    alt_m        REAL,
    height_m     REAL,
    speed_ms     REAL,
    direction    INTEGER,
    status       TEXT,
    operator_lat REAL,
    operator_lon REAL,
    uas_id       TEXT,
    id_type      TEXT,
    ua_type      TEXT,
    operator_id  TEXT,
    self_id      TEXT
);
CREATE INDEX IF NOT EXISTS idx_remote_id_capture ON remote_id_reports(capture);
CREATE INDEX IF NOT EXISTS idx_remote_id_mac ON remote_id_reports(mac);

-- One row per identity across every capture: the merged view the map uses.
CREATE TABLE IF NOT EXISTS device_summary (
    mac          TEXT NOT NULL,
    addr_type    INTEGER NOT NULL,
    sources      INTEGER NOT NULL,
    kind         TEXT NOT NULL,
    vendor       TEXT,
    randomized   INTEGER NOT NULL,
    first_seen   INTEGER,
    last_seen    INTEGER,
    captures     INTEGER NOT NULL,
    packets      INTEGER NOT NULL,
    best_rssi    INTEGER,
    ssid         TEXT,
    auth         TEXT,
    class        TEXT,
    brand        TEXT,
    score        INTEGER NOT NULL DEFAULT 0,
    following    INTEGER NOT NULL DEFAULT 0,
    details      TEXT, -- JSON: names, tags, facts, probes, associations, follow analysis, ...
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (mac, addr_type)
);
CREATE INDEX IF NOT EXISTS idx_device_summary_class ON device_summary(class);

-- Device data other than surveillance sightings, routed here by record type
-- at ingest (see devicedata.go) so it never reaches the surveillance map,
-- its estimates or its counts. seq is the device's idempotency key, unique
-- per device across every type, so each table dedups on (device_id, seq).

-- The device's own log lines (record type "log"); raw is the line as the
-- device wrote it. segment and line come from seq: the log file's sequence
-- number and the line's index in it, so ORDER BY seq is device order.
-- Searched through the contentless device_logs_fts index (created in Go).
CREATE TABLE IF NOT EXISTS device_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    seq         INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    utc         INTEGER,
    type        TEXT,
    app         TEXT,
    segment     INTEGER NOT NULL,
    line        INTEGER NOT NULL,
    raw         TEXT NOT NULL,
    UNIQUE(device_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_device_logs_utc ON device_logs(utc);
CREATE INDEX IF NOT EXISTS idx_device_logs_type ON device_logs(type);

-- GPS breadcrumbs (record type "breadcrumb"): where the device was.
CREATE TABLE IF NOT EXISTS breadcrumbs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    seq         INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    utc         INTEGER,
    lat         REAL NOT NULL,
    lon         REAL NOT NULL,
    speed_mph   REAL,
    raw         TEXT,
    UNIQUE(device_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_breadcrumbs_utc ON breadcrumbs(device_id, utc);

-- Hotspots data (record types "hotspot_*"): validated history
-- (characterization, location, summary), independent sightings
-- (observation) and gateway probe reports (gateway_probe). Networks and
-- BSSID groupings are derived from these at read time.
CREATE TABLE IF NOT EXISTS hotspot_records (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    seq         INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    type        TEXT NOT NULL,
    utc         INTEGER,
    lat         REAL,
    lon         REAL,
    bssid       TEXT,
    ssid        TEXT,
    rssi        INTEGER,
    raw         TEXT,
    UNIQUE(device_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_hotspot_records_bssid ON hotspot_records(bssid);

-- LoRa packets heard by a device's passive 915 MHz scanner (record type
-- lora_packet), one row per packet with its journal line as raw. lat/lon
-- are the observer's own fix, not the transmitter's. node_key names the
-- transmitter the packet was attributed to (see lora_nodes), or is NULL
-- for a packet no node could be read from. msg_key is "<sender>:<packet
-- id>" of a Meshtastic packet; is_repeat marks a packet whose msg_key was
-- already stored within ten minutes (a relayed copy, or the same message
-- heard by another receiver), which no node or count includes. Older
-- databases gain both columns in migrateLora.
CREATE TABLE IF NOT EXISTS lora_packets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    seq         INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    utc         INTEGER,
    lat         REAL,
    lon         REAL,
    rssi        INTEGER,
    proto       TEXT,
    node_key    TEXT,
    raw         TEXT,
    msg_key     TEXT,
    is_repeat   INTEGER NOT NULL DEFAULT 0,
    UNIQUE(device_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_lora_packets_node ON lora_packets(node_key);

-- One row per LoRa transmitter, derived from lora_packets as packets
-- arrive (and rebuilt from them when empty). node_key is
-- "meshtastic:!a1b2c3d4", "lorawan:addr:260B1234" or "lorawan:eui:<DevEUI>".
-- node_lat/node_lon are the node's own last reported position (Meshtastic
-- POSITION), never an observer's; where it was heard is read from
-- lora_packets. hops are hop_start - hop_limit (0 = heard directly).
CREATE TABLE IF NOT EXISTS lora_nodes (
    node_key       TEXT PRIMARY KEY,
    protocol       TEXT NOT NULL,
    node_id        TEXT NOT NULL,
    long_name      TEXT,
    short_name     TEXT,
    hw_model       TEXT,
    role           TEXT,
    info_utc       INTEGER,
    node_lat       REAL,
    node_lon       REAL,
    node_alt       REAL,
    precision_bits INTEGER,
    pos_utc        INTEGER,
    first_heard    INTEGER,
    last_heard     INTEGER,
    packets        INTEGER NOT NULL DEFAULT 0,
    best_rssi      INTEGER,
    last_hops      INTEGER,
    min_hops       INTEGER,
    last_port      TEXT,
    battery        REAL,
    voltage        REAL,
    mtype          TEXT
);

-- One row per archived Recorder WAV upload (see POST /v1/import-audio),
-- stored under <pcap_archive_dir>/audio/<hash>.wav. Listed only in the
-- admin area. wav_error is set when the upload was not a readable WAV.
CREATE TABLE IF NOT EXISTS audio_imports (
    hash        TEXT PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    filename    TEXT,
    size_bytes  INTEGER NOT NULL,
    uploaded_at INTEGER NOT NULL,
    format      INTEGER,
    channels    INTEGER,
    sample_rate INTEGER,
    bits        INTEGER,
    duration_ms INTEGER,
    wav_error   TEXT
);
