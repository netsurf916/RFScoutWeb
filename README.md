# RFScoutWeb

A small ingestion + visualization server for [RFScout](https://github.com/netsurf916/RFScout)
devices: it accepts the small JSONL-shaped detection/location records
RFScout's firmware already produces on-device (Wi-Fi/BLE surveillance
location sightings, Hotspots sightings/history, GPS breadcrumbs, etc.),
and plots them on a map, flagging BSSIDs with accumulated surveillance
evidence.

It also archives the raw Wardriving PCAPNG captures devices upload and
analyzes them in the background with the same analytics the firmware runs
live, plus deeper ones an ESP32 has no room for (see "Capture analysis").

## How it works

One Go binary, one SQLite database, one JSON config file. It serves three
route groups:

- `POST /enroll`, `POST /v1/records`, `POST /v1/import-pcap`,
  `POST /v1/import-audio` —
  device-facing ingestion API, authenticated by each device's own bearer
  token (no user credentials on devices).
- `/admin/` — pages to approve/revoke devices, search the devices' own
  logs and listen to their recordings, protected by the app's own HTTP Basic Auth against the
  database accounts below.
- `/map/` — the Leaflet map viewer and its read-only JSON data API.
  **The app does not authenticate this path itself**; the reverse proxy
  must (see "Deployment behind nginx").

### Device enrollment ("knock and approve")

1. A device generates its own random bearer token once and stores it
   locally. It "knocks" with `POST /enroll {device_id, token, nickname}`.
   The server records the device as `pending`, together with that token
   and the address it knocked from.
2. An admin opens `/admin/`, checks the entry's token fingerprint (first
   eight bytes of SHA-256 of the token, shown as `xxxx-xxxx-xxxx-xxxx`) against the
   device, and clicks **Approve**.
3. The device's existing token now works for `POST /v1/records` — there is
   no second round-trip back to the device. The server never generates or
   sees a device's token in plain text at rest (only its SHA-256 hash is
   stored).
4. Each approval issues a random `enrollment_id` (32 hex digits). Every
   approved `/enroll` answer carries it:
   `{"status":"approved","enrollment_id":"..."}`. The device keeps a
   separate upload cursor for each endpoint and enrollment ID, so a new
   approval makes it resend everything it holds. This is how you start
   over: archive and wipe the database, then approve the device again.

```sh
# Device enrolls (do this once per device):
curl -s http://cube.lan:8980/enroll \
  -H 'Content-Type: application/json' \
  -d '{"device_id":"rfscout-01","token":"<32+ random bytes, base64/hex>","nickname":"pocket unit"}'

# After an admin approves it in /admin/, the device can push batches:
curl -s http://cube.lan:8980/v1/records \
  -H "Authorization: Bearer <token>" \
  -H 'Content-Type: application/json' \
  -d '{"schema":2,"records":[
        {"seq":1,"type":"surveillance_location","utc":1732000000,
         "lat":37.1234567,"lon":-122.1234567,"bssid":"aa:bb:cc:dd:ee:ff",
         "rssi":-61,"classification":"Camera / doorbell"}
      ]}'
```

`/enroll` is unauthenticated by design, so it is hardened instead:

- **A pending entry's token is fixed at first knock.** A later knock for
  the same `device_id` with a *different* token gets `409 Conflict`
  instead of replacing it. Device IDs derive from the device's MAC
  address, which it broadcasts, so otherwise anyone nearby could swap in
  their own token while the real device waits, and the admin would
  approve the attacker's token. If a device genuinely lost its token,
  click **Remove** on its pending entry in `/admin/` and let it enroll
  again. Re-knocking with the same token is fine (it just refreshes the
  nickname).
- At most 50 enrollments can be pending at once, and at most 3 from one
  client address (`503` beyond either). A pending entry that has not
  knocked for 24 hours expires; a real device re-knocks on every upload,
  so only abandoned or hostile entries lapse. Each client address gets 30
  knocks per 10 minutes (`429`).
- Requests with an unknown or unapproved bearer token are limited to 30
  per client address per 15 minutes (`429`).

`seq` is the device's own monotonically increasing per-record counter; it
is the idempotency key, so retrying a batch after a dropped connection
never double-inserts. Any field not yet modeled by the server can be
passed through verbatim inside an optional `"raw": {...}` object.

`bssid` is the detected device's own address: it is what the map plots
and what position estimates are keyed by. A Wi-Fi station record may also
carry `associated_bssid`, the AP that station was last seen exchanging
frames with (RFScout firmware sends it when it has seen one). It must be
a colon-separated MAC address (`400` otherwise) and is stored lowercased
in its own indexed `records.associated_bssid` column, so stations can be
grouped by the network they use. `GET /map/api/associations` returns
that grouping: one entry per AP (with its most recent SSID when any
record for the AP itself carries one) listing each station's address,
latest classification, record count and last-seen time.

`schema` is the device-pushed wire-format version; this server only accepts the current value (presently `3`; 2 added `associated_bssid`, 3 the device data below) and rejects the whole batch otherwise. RFScout is pre-1.0.0 and makes no backward-compatibility promise here, so an older device build talking an older shape is rejected outright rather than silently mishandled.

### Device data beside surveillance sightings

RFScout also uploads what else its SD card holds, through the same
`/v1/records` endpoint, each record carrying its source line unchanged in
`raw`. These go to their own tables by record type, so none of them reach
the surveillance map, its position estimates or its counts:

| Record type | Table | What it is |
| --- | --- | --- |
| `log` | `device_logs` (+ the `device_logs_fts` search index) | The device's own JSON log lines |
| `breadcrumb` | `breadcrumbs` | GPS breadcrumbs: where the device was, about once a minute while moving |
| `hotspot_characterization`, `hotspot_location`, `hotspot_summary` | `hotspot_records` | Hotspots validated history: a network check's result and identity (gateway, netmask, DNS, gateway MAC, public IP, colo, NTP), later sightings, and compacted summaries |
| `hotspot_observation` | `hotspot_records` | Hotspots sightings of eligible access points, checked or not |
| `hotspot_gateway_probe` | `hotspot_records` | A saved HTTP HEAD probe of a hotspot's DHCP gateway (`raw.name`, `raw.text`) |
| `lora_packet` (any `lora_*`) | `lora_packets` (+ the derived `lora_nodes`) | One packet heard by the passive 915 MHz LoRa scanner: Meshtastic, LoRaWAN uplink or join request, or undecodable |

The device numbers each source separately inside `seq` (bits 48 and up
name the source, 32 to 47 the file or segment, the rest the line), so
`seq` stays unique per device and re-sent lines are ignored as before.
For a log line, `segment` and `line` are kept as columns, so lines read
back in device order with `ORDER BY seq`.

**Device logs** are searched at `/admin/logs`: free text (every word must
match the start of a value: a MAC, an event, a number), device, type, app
and time filters, a timeline of the matches (click a bar to zoom in), and
each line as key=value pairs with its JSON and the lines around it on the
device. Log batches publish no live events; a first upload of a device's
log ring is thousands of batches.

**Hotspots** are grouped into networks at read time, the way the
firmware's History view groups them: access points with the same SSID and
security are one network unless their gateway and subnet or gateway MAC
disagree (missing evidence is unknown, not a conflict; saved profiles
never leave the device). A characterization joins an earlier identity of
its BSSID when every attribute both know agrees, and fills in what it
lacks; a summary replaces the characterizations it compacted. A BSSID's
status is its latest check's, beside the last check that confirmed
Internet access. The map's Hotspots tab and layer show the networks;
`/map/api/hotspots` lists them and `/map/api/hotspot?bssid=` returns one
BSSID with its identities, gateway probes and sightings.

**LoRa** packets (`seq` source tag 6) keep the observer's own fix in
`lat`/`lon`, `rssi`, and the scanner's journal line as `raw`. Each new
packet is also folded into one `lora_nodes` row per transmitter: a
Meshtastic node by its `from` number, a LoRaWAN device by DevAddr (or
DevEUI for a join request). A node keeps its newest names, hardware model
and role, its newest self-reported position (`node_lat`/`node_lon`, never
an observer's), first and last time heard, packet count, best RSSI and
hops (`hop_start - hop_limit`); packets that arrive out of order never
overwrite newer values. Over-the-air strings are validated (identifiers)
or stripped of control characters and truncated (names), and the map
escapes them. Meshtastic nodes rebroadcast each other's packets, so the
same message (same sender and packet id) can arrive more than once, relayed
or from a second receiver. A copy heard within 10 minutes of one already
stored is kept but marked `is_repeat` and counted nowhere: not in a node,
its observer positions or the packet totals (`/map/api/lora` reports them
as `repeats`). An empty `lora_nodes` is rebuilt from the packets on start,
as are `msg_key` and `is_repeat` for packets stored before them.
`/map/api/lora` lists the nodes with the observer positions that heard
each (rounded to about 10 m). The map's LoRa layer draws a Meshtastic node
at its own position report (solid marker), and every other node - always
a LoRaWAN device - at the signal-weighted centroid of where it was heard
(dashed marker and footprint circle; `geo.EstimateCentroid`, since the
Wi-Fi estimator's 400 m footprint limit would reject kilometer-range
LoRa). Its popup shows name, hardware, hops, last heard, packets and best
RSSI, and draws the observer positions while open.

**Breadcrumbs** are drawn with the drive tracks, one dashed line per
device and day (`/map/api/breadcrumbs`). They also fill a capture's
track: wherever the capture has no position for 20 s or more within its
start and end time, the uploading device's breadcrumbs from that stretch
are inserted (`track_filled` in `/map/api/captures?tracks=1` counts them).

### Recorder audio

`POST /v1/import-audio` takes one Recorder WAV file, with the same
contract as a capture import: the untouched upload is archived under
`<pcap_archive_dir>/audio/<sha256>.wav` and answered
`{"archived_as":"<sha256>"}`, or `422` with the same receipt when it is
not a readable WAV. Recordings are listed only on `/admin/audio`
(length, format, a player and a download link), never on the map. The
device sends them only when Audio is turned on in its upload settings.
nginx needs a `location = /rfscout/v1/import-audio` block like the
import-pcap one, with the same `client_max_body_size`.

### Importing a Wardriving capture

An already-approved device can also upload one of RFScout's own
Wardriving PCAPNG captures (RFScout's OTA app does this from its Upload
menu). Every Wi-Fi frame and BLE advertisement in it is analyzed (see
"Capture analysis") and the devices, positions, associations and
surveillance cases found are ingested alongside live `/v1/records` data:

```sh
curl -s http://cube.lan:8980/v1/import-pcap \
  -H "Authorization: Bearer <token>" \
  -H "X-Filename: drive-00000101.pcapng" \
  --data-binary @drive-00000101.pcapng
```

`X-Filename` is optional and only used as a human-readable label in
`/admin/`'s list of archived captures - see "Raw PCAPNG uploads are
archived, not just parsed" below for what actually gets kept.

The upload is archived and answered at once with
`{"archived_as":"<sha256>","status":"queued"}`; a body that is not
PCAPNG at all is still archived and answered `422` with the same
`archived_as`, so a device that only checks for its receipt does not
resend it forever. Analysis runs afterwards in a background worker (see
"Capture analysis"), and its results are attributed to whichever
device's token uploaded the capture - see the RSSI-calibration note in
the Position estimation section below for why that matters. Re-uploading
the same file is idempotent.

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

Failed `/admin/` logins are limited to 10 per client address per 15
minutes (`429` with `Retry-After`), and each one is logged with the
username tried. The approve, revoke, and remove forms reject requests a
browser sends on behalf of another site (`403`), since browsers attach
cached Basic Auth credentials automatically.

## Build & run

```sh
go build -o rfscoutweb ./cmd/rfscoutweb

cp configs/rfscoutweb.example.json rfscoutweb.json
./rfscoutweb create-user -config rfscoutweb.json admin

./rfscoutweb -config rfscoutweb.json
```

### The database files

The database runs in SQLite's write-ahead-log mode, so while the server is
up there are three files: the database at `db_path`, plus `-wal` and
`-shm` files beside it. Device uploads write through one connection and
the map and admin pages read through a separate pool, so a slow page never
makes a device wait (a device gives up on a request after 15 seconds).

Keep `db_path` on a local disk. SQLite changes the file in place and waits
for each change to reach the disk, which a network or versioned filesystem
makes slow: on a secnet mount, a one-row commit to a 40 MB database took 2 to
18 seconds. Such a mount is a good place for copies of the database.

To back up, stop the server first (it folds the log into the database
file on a normal stop, leaving one complete file to copy), or copy all
three files together. A copy of the database file alone, taken while the
server runs, can be missing the most recent uploads.

## Deployment behind nginx

The server is published through `support`'s nginx, which terminates TLS.
Direct LAN access to `cube.lan:8980` is an accepted risk; note that it
bypasses the map login below.

Authentication is split by audience:

| Path | Who | Authenticated by |
| --- | --- | --- |
| `POST /enroll`, `POST /v1/records`, `POST /v1/import-pcap` | devices | the app (bearer token). **No `auth_basic`** |
| `/admin/` | you | the app (Basic Auth, database accounts). **No `auth_basic`**: two Basic Auth layers on one path fight over the single `Authorization` header |
| `/map/` | you | **nginx `auth_basic`**. The app has no auth here |
| anything else | — | nginx returns 404 without contacting the app |

The proxy config is an allowlist: only the three device endpoints skip
nginx's login, each matched exactly and only for `POST`, and any path
the app might gain later stays unreachable until it is added here on
purpose. Example for `route_prefix: "/rfscout"` (the proxy forwards the
path unchanged). Adjust the upstream to match your existing `proxy_pass`:

```nginx
# Optional: throttle map password guessing. Needs this in the http {}
# context (e.g. a file in /etc/nginx/conf.d/) plus the limit_req line
# in the map location below; leave both out otherwise.
#   limit_req_zone $binary_remote_addr zone=rfscout_map:10m rate=30r/m;

# Default: nothing under /rfscout/ is proxied unless listed below.
location /rfscout/ {
    return 404;
}

# Device endpoints: bearer token checked by the app, no nginx login.
# Exact-match locations win over every prefix and regex location.
location = /rfscout/enroll {
    auth_basic off;
    limit_except POST { deny all; }
    proxy_pass http://cube:8980;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
location = /rfscout/v1/records {
    auth_basic off;
    limit_except POST { deny all; }
    proxy_pass http://cube:8980;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
location = /rfscout/v1/import-pcap {
    auth_basic off;
    limit_except POST { deny all; }
    # nginx's default body limit is 1m; raise it only if devices
    # should upload PCAPNG captures through nginx:
    # client_max_body_size 256m;
    proxy_pass http://cube:8980;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}

# Admin: the app does its own Basic Auth, so nginx must not add one.
# ^~ stops any regex location from taking over these paths.
location ^~ /rfscout/admin/ {
    auth_basic off;
    limit_except GET POST { deny all; }
    proxy_pass http://cube:8980;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}

# Map: nginx login; the app has none here.
location ^~ /rfscout/map/ {
    auth_basic "RFScout map";
    auth_basic_user_file /etc/nginx/rfscout-map.htpasswd;
    # Optional, only with the limit_req_zone above:
    # limit_req zone=rfscout_map burst=20 nodelay;
    limit_except GET { deny all; }
    proxy_pass http://cube:8980;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

Create the map login with `htpasswd -B -c /etc/nginx/rfscout-map.htpasswd <user>`
(bcrypt; confirm a login works, since nginx relies on the system
`crypt()` for it). `auth_basic off` is spelled out on the device and
admin locations because a `server`-level `auth_basic` would otherwise be
inherited by them. `limit_except GET` also allows `HEAD`.

After reloading nginx, check from outside the LAN:

- `curl -i https://<host>/rfscout/map/` → 401 (nginx login)
- `curl -i https://<host>/rfscout/admin/` → 401 with `WWW-Authenticate: Basic realm="RFScoutWeb admin"` (the app's login)
- `curl -i -X POST https://<host>/rfscout/v1/records` → 401 from the app (no bearer token)
- `curl -i https://<host>/rfscout/v1/records` → 403 (`GET` denied by nginx)
- `curl -i https://<host>/rfscout/anything-else` → 404

Then tell the app which proxy to believe about client addresses (used
for rate limiting, enrollment addresses, and logs). Without this every
proxied request looks like it came from `support`, so one client
tripping a rate limit would block everyone:

```json
"trusted_proxies": ["<support's LAN address>"],
"client_ip_header": "X-Real-IP"
```

`proxy_set_header Host $host` matters too: the admin forms' cross-site
check falls back to comparing `Origin` with `Host` for browsers that
don't send `Sec-Fetch-Site`.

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

## Position estimation

Raw records are never discarded or summarized away — `records` keeps
every ingested row (including the original payload in `raw`) for as long
as the database exists. `bssid_estimates` is a separate, derived, fully
disposable table: one estimated position per BSSID, rebuilt from that
BSSID's *entire* stored history every time new data arrives for it (see
`Store.RecomputeEstimateForBSSID`, called from `InsertRecords`), not just
computed from whatever happened to be in the latest batch. It's safe to
drop that table or change the estimation code and rebuild it from
scratch at any time with:

```sh
./rfscoutweb recompute-estimates -config rfscoutweb.json
```

(Also useful after bulk-loading historical records, as with the Kansas
City demo dataset, which predated this table.)

The server also rebuilds every estimate in the background at startup
whenever `geo.Version` differs from the version recorded in
`estimator_state` by the last full rebuild, so an estimator upgrade
refreshes the map on its own (about two minutes for ~50k BSSIDs); the
map serves the previous estimates until each one is replaced.

The estimator (`internal/geo`, version 2) fits a log-distance path-loss
model, `rssi = P0 - 10 n log10(d)`, directly in the RSSI domain, where
shadowing is roughly Gaussian in dB. Each BSSID gets its own `P0`
(transmit power and antennas vary a lot; a Gaussian prior of 6 dB around
-50 dBm keeps it from trading off freely against distance), `n` is 2.0,
and the solve is Levenberg-Marquardt with Huber reweighting, so a few
multipath outliers count linearly instead of quadratically. A weak
Gaussian prior (30 m) pulls the position toward the RSSI-weighted
centroid of the sightings: with every sighting on one street the offset
across the street is otherwise undetermined, and with good geometry the
data overwhelms it. With fewer than three RSSI-bearing, spread-out
sightings it falls back to that RSSI-weighted centroid, and with no RSSI
at all to the plain centroid.

Each estimate carries two sizes that answer different questions:

- `radius_meters`, which the map draws, is the **observed footprint**:
  the radius around the center holding 75% of the sightings' signal
  weight (each weighs `10^((rssi - best)/20)`, so one 20 dB weaker than
  the best counts a tenth). Three sightings along a street get a circle
  about as wide as those sightings; a well-observed AP is not inflated
  by a tail of faint far-off sightings. An AP heard only from a few
  hundred meters away, along a long stretch of road, gets a circle that
  big: that is where it was heard. Floor 10 m.
- `uncertainty_meters`, shown in the detail panel as ±, is how far off
  the center itself may be: for a fit, the position block of the
  covariance scaled by the reduced chi-square, so a poor fit reports a
  poor position; otherwise the larger of the footprint and the
  strongest sighting's RSSI-implied range. Floor 10 m.

Version 1 drew the formal `sqrt(trace((JᵀJ)⁻¹))` of a distance-domain fit
as the circle. That was not scaled by the residuals and blew up for a
few nearly collinear sightings, so the map showed circles up to 300 m
across around sightings that sat well inside them, and the rule that
then rejected any radius over 150 m threw away about 2,200 ordinary
sparse BSSIDs (8%).

Measured on a copy of the live database (2026-11-22) against 108 BSSIDs
whose strongest sightings (at least -50 dBm, within 25 m of each other)
pin down where they are, re-estimated from only part of their data
(median center error, version 1 → version 2; "rejected" is the share
each version refused to map):

| Data used | v1 error | v2 error | v1 rejected | v2 rejected |
|---|---|---|---|---|
| everything | 15 m | 6 m | 10% | 4% |
| only sightings > 20 m from the AP | 44 m | 26 m | 12% | 5% |
| only sightings > 40 m from the AP | 69 m | 48 m | 9% | 5% |
| 10 consecutive sightings | 50 m | 39 m | 12% | 4% |
| 5 consecutive sightings | 62 m | 56 m | 18% | 2% |
| 3 consecutive sightings | 65 m | 68 m | 23% | 2% |

On the cases both versions mapped, v2 is equal or better in every row.
Version 1's drawn circle contained the AP 13-42% of the time, usually
while claiming ±10 m. Version 2's footprint contains it 74-96% of the
time in the first three rows; for 3-10 consecutive sightings, a short
stretch of road, it contains it 10-42% of the time. That is expected,
because the footprint shows where the AP was heard, not where it might
be; `uncertainty_meters` covers that.

Across the whole database no version 2 circle is wider than 1.25 times
the distance to its farthest sighting (version 1: 518 were, 94 of them
more than twice as wide). The median drawn radius stays at 10 m; the
90th percentile goes from 65 to 78 m, because well-observed APs heard
across a wide area no longer get version 1's 10 m floor. The four rejected
truth-set BSSIDs (both versions reject them) were heard strongly 1-9
km apart. The path-loss constants are not finely tuned: every `P0`
from -45 to -55 and `n` from 1.8 to 2.2 landed within a few meters of
each other, and the old -40/2.5 pair was among the worst tried.

**Tried and reverted: weighting by how many raw samples share a
position.** `dedupeByPosition` collapses repeat observations at the
exact same GPS fix into one, and every distinct position is weighted
equally after that - not by how many raw samples it represents. Giving
it that weight (in both the position solve and the clipping step above)
was tried, on the reasoning that many confirming observations are real
evidence, not noise to flatten away. It broke a confirmed non-stationary
BSSID: a heavily-repeated-but-still-wrong cluster (most likely the
following vehicle idling near the receiver at a stop, generating many
packets at nearly the same relative position) got enough leverage to
pull the fit toward itself and make the genuinely contradictory points
look like outliers - iterative outlier rejection can "cherry-pick its
way to false consistency" when a repeated-but-wrong cluster is given
extra weight. Properly accounting for repeat observations needs more
care than a raw count multiplier (a real RSSI-based model, per the
gap above, would be the more principled way to do this) - until then,
equal weight per distinct position is the safer default, even though it
does discard real information about how often something was confirmed.
(This was tested against version 1's sigma-clipping, which version 2
replaced with a Huber loss; the reasoning still holds.)

**Known gap: no altitude/topography data exists anywhere to use.**
Line-of-sight terrain would meaningfully improve the path-loss model
(RFScout firmware is wardriven through plenty of non-flat terrain), but
there's nothing to use it with yet: RFScout's own Wardriving GPS option
only ever serializes latitude/longitude ("Only latitude and longitude
are serialized in the current custom GPS option" — Wardriving.md), and
none of the ingested formats carry altitude either, even though RFScout's
GPS service does read it from GGA sentences on-device. Worth revisiting
if a data source ever carries it.

**Known gap: RSSI isn't mixed across devices yet, and arguably
shouldn't be without more care.** The estimator currently treats every
geotagged RSSI sample for a BSSID as comparable, regardless of which
device reported it - but RSSI isn't portable across radios (antenna,
chipset, and firmware all shift the absolute numbers), so literally
mixing two different devices' readings into one distance-constraint fit
is a real source of error, not just noise. `records.device_id` already
has what's needed to separate this properly; the fix isn't implemented
yet:

- Prefer solving multilateration per-device (only combining ranging
  constraints that share a `device_id`), then fusing the resulting
  *positions* across devices rather than fusing raw RSSI directly.
- A promising refinement for later: when two devices report the same
  BSSID close together in time, the difference in their RSSI for that
  shared sighting is itself evidence of their *relative* calibration at
  that moment - but only at that moment. A device's effective RSSI
  behavior drifts with handling (pocket vs. dashboard vs. open air), so
  any such offset should be scoped to a time window around the
  co-observation, never stored as a permanent per-device correction.
  This also needs real multi-device, overlapping data to be worth
  building against, which doesn't exist yet.

**Known gap: no GPS accuracy signal exists anywhere yet.** Neither
RFScout firmware nor this server currently captures GPS HDOP/fix
accuracy per record - confirmed against `main`: `main/services/location/gps.c`
parses the GGA fix-quality indicator but no DOP value, and RFScout's own
`docs/ROADMAP.md` already lists capturing GGA HDOP / GSA DOP as planned
work, explicitly noting accuracy should come from "a defensible receiver
accuracy measurement, never from DOP alone." Until that exists on the
device side, there's no accuracy number for the server to weight
position samples by, so it doesn't try to - every geotagged sample is
currently treated as equally trustworthy. Add `accuracy_meters` (or
similar) once the firmware side emits one, and fold it into both the
multilateration weighting and the centroid fallback.

This also limits how principled the robust loss can be: its threshold
is a multiple of an assumed RSSI scatter rather than each point's own
known measurement uncertainty - the right question is "is this point
farther off than its own GPS accuracy would explain," and that question
can't be asked yet.

## Randomized addresses are excluded from the map, not from the data

`bssid_estimates` (and so the map) only covers addresses whose
multicast/locally-administered bit is clear (`Store.isLikelyRandomMAC`),
plus BLE static random addresses (see "Capture analysis") -
the same IEEE 802 bit RFScout's own firmware already uses to decide when
vendor/OUI attribution doesn't apply. A set bit most commonly means a
privacy-randomized client or peripheral address (Wi-Fi randomized probe
addresses, BLE random addresses used by trackers, smart glasses, etc.),
which can legitimately belong to a different physical device each time
it's seen - RFScout's own WiFi/BLE docs call this out directly:
"Randomized addresses therefore remain evidence rather than proof of
physical identity." Accumulating position evidence under such an
address as if it were one stable thing would be actively misleading, so
`RecomputeEstimateForBSSID` withholds (or deletes) its `bssid_estimates`
row entirely rather than plotting something unreliable.

This never touches `records` - every raw sighting is kept regardless of
its address, for whenever there's a reason to look at it directly (the
CLI only rebuilds the derived cache, so this is also easy to revisit:
loosen or change the rule and `recompute-estimates` rebuilds everything
from the untouched raw data).

## "Following" detection

The same withhold-the-estimate-not-the-data treatment also applies to a
BSSID whose own sightings genuinely can't be explained by any single
fixed point - something riding along with the receiver, not sitting
still at one place. `MethodRejected` (`internal/geo`) is this case: a
multilateration fit was attempted and converged, but the result still
misses the RSSI-implied distances by far more than the RSSI itself
allows for.

This went through two earlier, weaker attempts first, both abandoned
after checking them against the imported Wardriving captures rather than
trusting the idea on its own:

1. **Fraction of the receiver's own GPS ticks that heard this BSSID.**
   Didn't discriminate at all - channel-hopping means even something
   glued to the receiver is only heard an unpredictable fraction of the
   time, same as any ordinary BSSID.
2. **Raw geographic span** (a BSSID heard across more ground than a
   stationary thing could plausibly reach - 400m was flagged as
   "following"). This worked on the one case tested, but a direct
   challenge exposed why it's the wrong basis: span alone can't tell a
   following device from a legitimately long-range fixed AP in open,
   flat terrain (exactly the Kansas geography this data is from, where
   rural point-to-point Wi-Fi routinely exceeds 1km) - "it's far" isn't
   evidence of motion by itself.

The fix: look at what the RSSI itself implies, not just where it was
heard. Every legitimate BSSID's multilateration fit misses by 5-11m,
itself a small fraction of its own RSSI-implied distance (that's what
"it fits" means). The one confirmed non-stationary BSSID missed by
**1,670m on an implied distance of 47m** - the RSSI said "I'm always
about 50m from the receiver," which cannot be true of any single fixed
point across a 4.7km drive. That's a positive finding (the data *rules
out* a fixed point), not just low confidence, so it gets the same
exclusion as a randomized address rather than falling back to a
(equally untrustworthy) centroid guess. The thresholds
(`rejectAbsResidualM`, `rejectResidualRatio`) sit with a wide margin
above every legitimate case and far below the confirmed-bad one, but
they're still a judgment call pending more real-world examples to
calibrate against.

Version 2 fits each BSSID's transmit power, which lets that check
explain "about equally strong everywhere" as one unusually loud
transmitter. So it adds a second test (`maxFootprintM`): an estimate
whose signal-weighted footprint is wider than 400 m is rejected. This
is not the raw span rule above: a rural AP heard faintly from far away
passes, because its far sightings carry little weight; something heard
*well* across kilometers does not. On the live data it catches BLE
trackers and phone and car hotspots heard strongly across 1-9 km of
driving, while touching 0.2% of the BSSIDs version 1 mapped.

Because this is intrinsic to the fit itself rather than a
geography-specific rule, it applies identically to every address type
that reaches `RecomputeEstimateForBSSID` - Wi-Fi or BLE, infrastructure
or peripheral - not something special-cased for Wi-Fi BSSIDs.

One limitation this doesn't address: it only has space and RSSI to work
with, not time, so the same real fixed AP heard on two far-apart
occasions (driving the same road on different days) could in principle
look similar to "following" if that ever shows up in practice. Worth
revisiting with each sighting's own timestamp if it does.

## Raw PCAPNG uploads are archived, not just parsed

`POST /v1/import-pcap` saves the complete, untouched upload to
`pcap_archive/<sha256>.pcapng` (configurable via `pcap_archive_dir`)
*before* extracting anything from it, via a temp-file-plus-rename so a
crash mid-write never leaves a truncated archive. Content-addressed
naming means re-uploading the same capture never writes a second copy.
`/admin/` lists every archived capture (hash, filename, size, uploading
device, upload time) with a download link, and `rfscoutweb` itself
never deletes one. Every response, success or `422`, includes
`archived_as`, the SHA-256 of exactly what was stored; RFScout firmware
compares it with the digest it computed while streaming and only then
marks the capture as uploaded.

The archive is the source of truth for everything derived from a
capture: every row the analyzer writes can be rebuilt from it, and is,
whenever the analyzer changes (see "Capture analysis").

## Capture analysis

`internal/analysis` streams each archived capture (it never holds the
file in memory) and `store.AnalysisWorker` stores the result. The worker
starts with the server, wakes on every upload, and processes captures one
at a time, oldest first. Each `pcap_imports` row records the
`analyzer_version` that processed it; when `analysis.Version` is bumped,
every archive is reanalyzed on the next start and its derived rows are
replaced. `rfscoutweb reanalyze -config ... [-all]` does the same from the
command line, and `rfscoutweb analyze <file.pcapng>` prints an analysis
as JSON without touching any database.

**Firmware parity.** These follow RFScout's code closely enough that a
capture reaches the conclusions the device would have reached live (on
the first real captures, every address both sides classified got the
same class):

- 802.11 address and role rules for management, data and control frames
  (`radio_monitor.c`): which addresses are access points, which are
  stations, and which BSSID a station was exchanging frames with. Group
  addresses are ignored; the server also drops the all-zero address.
- The strict beacon / probe response decoder (`wifi_ap_observation.c`):
  SSID and authentication class from RSN/WPA/privacy evidence.
- BLE advertisement normalization (`ble_monitor.c`) with its limits
  (name, first 12 16-bit services, 128-bit services, company ID,
  manufacturer data) and the Find My / Find Hub / Open Drone ID
  validators (`ble_protocol_decoder.c`).
- IEEE vendor lookup with 36/28/24-bit longest-prefix precedence, skipped
  for group, locally administered and BLE random addresses.
- Surveillance fact matching against the firmware's own
  `data/surveillance_signatures.csv`, including its bounded regex dialect,
  and case scoring: unique fact weights per signature, alternative SSID
  patterns counting once, earlier signature wins ties, classified at the
  firmware's default *Possible* (score 2) threshold. A case covers one
  identity (address type + MAC) for the whole capture, where the firmware
  expires it after its retention timeout; `device_summary` also scores
  the evidence an identity gathered across every capture.

Copies of the fact database and the IEEE registries are embedded under
`internal/analysis/data/`. Refresh them with
`python3 tools/sync_firmware_data.py --rfscout <RFScout checkout>` and
bump `analysis.Version`.

**Server-only analytics:**

- Full ASTM F3411 Open Drone ID decoding from BLE service data and Wi-Fi
  beacon vendor elements: UAS ID, type, drone position, altitude, speed,
  heading, operator position and operator ID (`remote_id_reports`).
- Station details: networks used (with counts), networks probed for, and
  a probe request fingerprint (rates, capabilities, vendor elements) that
  groups randomized MACs likely to be one device.
- Access point details: hidden SSIDs recovered from probe responses and
  association requests, country, WPS device name/model/manufacturer,
  HT/VHT/HE and protected management frames.
- Events (`capture_events`): surveillance classification, EAPOL 4-way
  handshakes and PMKIDs captured, deauthentication/disassociation floods,
  karma-style APs answering probes for many SSIDs, evil twin suspects
  (one SSID both open and secured), beacon floods, and Remote ID drones.
- "Travelling with you": an address heard continuously for 5+ minutes
  while the receiver covers 1.5+ km, or at 3+ places 2+ km apart on
  separate occasions, using every stored sighting's own timestamp. This
  is the time-aware check the "Following" section below lacked, and it
  catches an item tracker riding along with the receiver.
- Server-side format tags (iBeacon, Eddystone, Tile, SmartTag, AirPods,
  Fast Pair, ...), which are labels only and never feed scoring.
- The receiver's GPS track and capture statistics (frame types, channel
  use, distance, devices) per capture.

**Storage.** Each device is stored once per capture (`capture_devices`)
and merged across captures (`device_summary`). Position samples become
ordinary `wardrive_sighting` records - one per device per GPS fix, with
the strongest RSSI heard there, the station's associated BSSID and the
capture's classification - so the position estimator and the
associations API below use them unchanged. A capture's records occupy a
`seq` range derived from its SHA-256, which is how a reanalysis finds and
replaces them, including rows written by the beacon-only importer this
replaced. BLE static random addresses (top two bits set) now get position
estimates; resolvable and non-resolvable ones still do not.

## Map viewer

The marker for each address encodes two things at once:

- **Hue = category**: the surveillance class (`ALPR`, `Body camera`,
  `Drone`, `Camera / doorbell`, `Smart glasses`, `Acoustic sensor`,
  `Tracker`, `Surveillance`), or for unclassified addresses the radio:
  Unclassified Wi-Fi, Unclassified BLE, or Unclassified (other) for live
  records whose radio is unknown.
- **Opacity = signal strength** (best RSSI), dashed when there is none. A
  thick black outline marks an address travelling with a receiver.

The left panel filters the map: free-text search (MAC, SSID, BLE name,
vendor, brand, tag; Enter frames the matches or opens a single one, and
also opens an unmapped MAC), category checkboxes with counts, radio and
role chips, minimum evidence level, brand checkboxes, IEEE vendor, and
hiding randomized addresses or showing only travelling ones. Layers add
drive tracks with GPS breadcrumbs, Hotspots networks, LoRa nodes, Remote ID drones
(with lines to their operators) and security events. The Hotspots tab
lists validated networks; a network opens its access points, and each
access point its identity, gateway probes and sightings. The Alerts tab lists travelling devices, events, drones
and fingerprint groups; the Captures tab lists uploads with their
analysis statistics and frames a capture's track. Filters and the last
map view are remembered per browser (`localStorage`).

Clicking a point (or picking one of several overlapping points) opens the
device panel: identity, vendor, SSID and security, every matched
surveillance fact with its weight and provenance, movement analysis, BLE
advertising details, networks used or clients seen (each a link to that
device), networks probed for, events, Remote ID data, the captures it
appears in, and its observations. Each observation is also drawn on the
map at the receiver position where the device was heard, colored by RSSI;
the panel's RSSI scale is that color key in dBm, with a tick for every
reading (the best one taller).

**Live updates.** The viewer keeps a Server-Sent Events stream open
(`/map/api/live`, `internal/live`) and shows a live/offline indicator.
The server announces uploads, each capture's analysis progress (reading
packets, storing, estimating positions, merging device history), its
result, failures, records pushed by devices, and alerts: devices newly
classified or newly travelling with a receiver, plus a new capture's
security events (a reanalysis after an analyzer upgrade does not repeat
those). After any change the viewer refreshes the points, the open device
panel, the open tab and the enabled layers in place, keeping filters and
view. A viewer that reconnects gets the events it missed from a short
replay buffer, and refreshes fully after a gap or a server restart.

The stream needs no nginx change: each response sets
`X-Accel-Buffering: no` and a comment is sent every 15 s, inside nginx's
default 60 s `proxy_read_timeout`. It sits under `/map/`, so it shares the
map's login.

**Loading by region and type.** The viewer does not fetch the map in one
piece. A region is a cell of a fixed grid, 1/50 of a degree on a side (about
2.2 km by 1.7 km here), and a chunk is the devices of one type (`ap`,
`station`, `ble`, or `other` for those no capture has seen) in one region.
`regions` lists every chunk with its size and a version, and
`points?chunks=6448_4261:ap,6448_4261:ble` returns the devices of up to 64
chunks. Devices with surveillance evidence, or that travel with a receiver,
are few and are what the map is for: they are one chunk, `all:evidence`,
that covers the whole map and is always loaded. The viewer then loads the
regions in view, nearest the center first, and only the types the filters
let through. At most 100,000 devices are loaded for one view; regions beyond
that are shaded with their device count until you zoom in or ask for them.
Text and vendor searches run on the server (`search?q=&vendor=`, at most
5,000 results), so they cover the whole map whatever is loaded. After new
data arrives, only chunks whose version changed are fetched again.

Data endpoints, all read-only under `/map/api/`: `regions`, `points?chunks=`,
`search?q=&vendor=`, `bssids` (every point at once, for scripts), `device?mac=`,
`associations`, `events[?type=]`, `remote-id`, `captures[?tracks=1]`,
`followers`, `fingerprints`, `facts`, `hotspots`, `hotspot?bssid=`,
`breadcrumbs`, `lora`, and the `live` event stream. `#lat,lon` in the map's URL
centers it there (the log viewer links positions this way).

## Status

Proof-of-concept. Not yet handling: TLS termination (left to the reverse
proxy), map authentication (likewise), a real migration story for the SQLite schema beyond
`CREATE TABLE IF NOT EXISTS`. `bssid` and `associated_bssid` are
validated and stored lowercased on ingestion, so letter case no longer
splits one physical BSSID into two.
