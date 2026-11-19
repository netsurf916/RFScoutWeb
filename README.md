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
curl -s http://cube.lan:8980/enroll \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"rfscout-01","token":"<32+ random bytes, base64/hex>","nickname":"pocket unit"}'

# After an admin approves it in /admin/, the device can push batches:
curl -s http://cube.lan:8980/v1/records \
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

### Admin accounts

Admin accounts (for `/admin/`) live in the database, not the config file,
so they can be created and rotated without editing config or restarting
the server:

```sh
./rfscoutweb create-user -config rfscoutweb.json admin   # prompts for a password on stdin
./rfscoutweb list-users  -config rfscoutweb.json
./rfscoutweb delete-user -config rfscoutweb.json admin
```

Passwords are always read from stdin, never passed as an argument, so
they never land in shell history or `ps` output. `create-user` also
resets the password of an existing account.

## Build & run

```sh
go build -o rfscoutweb ./cmd/rfscoutweb

cp configs/rfscoutweb.example.json rfscoutweb.json
./rfscoutweb create-user -config rfscoutweb.json admin

./rfscoutweb -config rfscoutweb.json
```

## Current stage: LAN-only, no reverse proxy yet

For now this is meant to be reached directly on the LAN (`cube.lan:8980`)
for testing, with nothing public-facing and nothing in `support`'s nginx
config pointing at it yet. `listen_addr` in the example config
(`0.0.0.0:8980`) binds every interface so it's reachable from other LAN
hosts during this phase; tighten it to `127.0.0.1:8980` once a reverse
proxy on the same host is the only intended path in.

Because devices authenticate with their own bearer token (not HTTP Basic
Auth), **`support`'s nginx-level `auth_basic` must stay off for the
ingestion path** whenever it is eventually wired up — that's a separate,
deliberate decision from the `/admin/` and `/map/` paths, which should
stay behind *some* access control (Basic Auth, an IP allowlist, or
similar) since they're for you, not for devices.

## Operating from a different root

`route_prefix` in the config (default `""`, meaning "serve from `/`")
mounts every route under a path prefix instead, e.g. `"/rfscout"` makes
the app serve `/rfscout/enroll`, `/rfscout/admin/`, `/rfscout/map/`, etc.
The embedded admin and map pages use relative links/fetches throughout,
so they work under any prefix with no further changes.

This exists for whichever way the eventual reverse-proxy mapping on
`support` ends up working:

- **Proxy strips the location prefix before forwarding** (the common
  `proxy_pass http://cube.lan:8980/;` pattern, trailing slash included) —
  leave `route_prefix` empty; the app never sees `support`'s external
  path at all.
- **Proxy forwards the original path unchanged** — set `route_prefix` to
  match whatever external path `support` uses, e.g. `/rfscout`, and point
  `proxy_pass` at `http://cube.lan:8980` (no trailing slash, no path
  rewriting).

No nginx config exists for this yet; this section just documents both
options so the app doesn't need to change later no matter which one gets
picked.

## Status

Proof-of-concept. Not yet handling: rate limiting, TLS termination (left
to the reverse proxy, once one exists), pagination on
`/map/api/bssids`, or a real migration story for the SQLite schema
beyond `CREATE TABLE IF NOT EXISTS`.
