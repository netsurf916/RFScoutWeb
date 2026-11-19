# RFScoutWeb

A small ingestion + visualization server for [RFScout](https://github.com/netsurf916/RFScout)
devices: it accepts the small JSONL-shaped detection/location records
RFScout's firmware already produces on-device (Wi-Fi/BLE surveillance
location sightings, Hotspots sightings/history, GPS breadcrumbs, etc.),
and plots them on a map, flagging BSSIDs with accumulated surveillance
evidence.

**Out of scope, deliberately:** RFScout's Wardriving app writes large raw
PCAPNG packet captures (up to tens of GB) to its own SD card. Uploading
those from an ESP32-S3 over the open internet isn't practical and isn't
needed here — this service only ingests the small structured records,
which are already geo-tagged and classified on-device.

## How it works

One Go binary, one SQLite database, one JSON config file. It serves three
route groups:

- `POST /enroll`, `POST /v1/records` — device-facing ingestion API.
- `/admin/` — HTTP Basic Auth-protected page to approve/revoke devices.
- `/map/` — the Leaflet map viewer and its read-only JSON data API.

### Device enrollment ("knock and approve")

1. A device generates its own random bearer token once and stores it
   locally. It "knocks" with `POST /enroll {device_id, token, nickname}`.
   The server records the device as `pending`.
2. An admin opens `/admin/` and clicks **Approve** for that device_id.
3. The device's existing token now works for `POST /v1/records` — there is
   no second round-trip back to the device. The server never generates or
   sees a device's token in plain text at rest (only its SHA-256 hash is
   stored).

```sh
# Device enrolls (do this once per device):
curl -s https://support.example.net/rfscout-api/enroll \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"rfscout-01","token":"<32+ random bytes, base64/hex>","nickname":"pocket unit"}'

# After an admin approves it in /admin/, the device can push batches:
curl -s https://support.example.net/rfscout-api/v1/records \
  -H "Authorization: Bearer <token>" \
  -H 'Content-Type: application/json' \
  -d '{"records":[
        {"seq":1,"type":"surveillance_location","utc":1732000000,
         "lat":37.1234567,"lon":-122.1234567,"bssid":"aa:bb:cc:dd:ee:ff",
         "rssi":-61,"classification":"Camera / doorbell"}
      ]}'
```

`seq` is the device's own monotonically increasing per-record counter; it
is the idempotency key, so retrying a batch after a dropped connection
never double-inserts. Any field not yet modeled by the server can be
passed through verbatim inside an optional `"raw": {...}` object.

## Build & run

```sh
go build -o rfscoutweb ./cmd/rfscoutweb

# Generate a bcrypt hash for the admin page's password (reads from stdin,
# never from an argument, so it never lands in shell history):
./rfscoutweb hash-password

cp configs/rfscoutweb.example.json rfscoutweb.json
# edit rfscoutweb.json: set admin_username and admin_password_hash

./rfscoutweb -config rfscoutweb.json
```

The server listens on plain HTTP at `listen_addr` (default
`127.0.0.1:8980`) and is meant to sit behind a reverse proxy that
terminates TLS — it is not meant to be exposed directly to the internet.

## Deployment (support -> cube)

This runs on `cube`; `support`'s nginx reverse-proxies to it. Example
`nginx` location blocks for `support`:

```nginx
location /rfscout-api/ {
    proxy_pass http://cube.lan:8980/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    # Device-facing: auth is the bearer token, not Basic Auth.
    auth_basic off;
}

location /rfscout-map/ {
    proxy_pass http://cube.lan:8980/map/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    # Keep this behind Basic Auth (or an IP allowlist) - it's for you,
    # not for devices.
}
```

`/admin/` is intentionally **not** proxied publicly in this example;
reach it over the LAN directly (`http://cube.lan:8980/admin/`) or add your
own restricted location block for it.

> **Note:** `support` currently also has an older, unrelated
> `location /rfscout/ { auth_basic off; alias /opt/rfscout/; }` block
> serving static files with no authentication at all. That's a leftover
> from before this project existed and should be secured or removed as a
> separate cleanup — it isn't used by anything here.

## Status

Proof-of-concept. Not yet handling: rate limiting, TLS termination (left
to the reverse proxy), pagination on `/map/api/bssids`, or a real
migration story for the SQLite schema beyond `CREATE TABLE IF NOT EXISTS`.
