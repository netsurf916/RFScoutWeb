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

- `POST /enroll`, `POST /v1/records`, `POST /v1/import-pcap` —
  device-facing ingestion API, authenticated by each device's own bearer
  token (no user credentials on devices).
- `/admin/` — page to approve/revoke devices, protected by the app's own
  HTTP Basic Auth against the database accounts below.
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

`schema` is the device-pushed wire-format version; this server only accepts the current value (presently `2`, which added `associated_bssid`) and rejects the whole batch otherwise. RFScout is pre-1.0.0 and makes no backward-compatibility promise here, so an older device build talking an older shape is rejected outright rather than silently mishandled.

### Importing a Wardriving capture

An already-approved device can also upload one of RFScout's own
Wardriving PCAPNG captures (e.g. pulled off its SD card), and have the AP
sightings in it - BSSID, SSID, RSSI, and GPS position when the capture
carries a Kismet-style GPS option - extracted and ingested the same way
a live `/v1/records` push would be:

```sh
curl -s http://cube.lan:8980/v1/import-pcap \
  -H "Authorization: Bearer <token>" \
  -H "X-Filename: drive-00000101.pcapng" \
  --data-binary @drive-00000101.pcapng
```

`X-Filename` is optional and only used as a human-readable label in
`/admin/`'s list of archived captures - see "Raw PCAPNG uploads are
archived, not just parsed" below for what actually gets kept.

`internal/pcapimport` is a from-scratch PCAPNG + Radiotap + 802.11
parser scoped specifically to what RFScout's own firmware writes (see
`docs/apps/Wardriving.md` in the RFScout repo) - not a general-purpose
pcap library. It only reads Beacon/Probe-Response frames (enough to get
a BSSID and SSID), the Radiotap antenna-signal field, and RFScout's
Kismet-compatible GPS custom option; anything else in the capture is
skipped, not an error. Extracted sightings are stored as
`type: "wardrive_sighting"` and never carry a `classification` - this
endpoint does not run RFScout's surveillance fact-matching, only the
live on-device classifier does that. A file that is archived but cannot
be parsed is answered `422` with the same `archived_as` digest, so a
device that only checks for its receipt does not resend it forever.
Re-uploading the same file is
idempotent (each sighting's `seq` is derived from the file's own content
hash, so a repeat upload reports `accepted: 0`), and the records are
attributed to whichever device's token uploaded it, exactly like any
other ingested data - see the RSSI-calibration note in the Position
estimation section below for why that attribution matters.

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

The estimator (`internal/geo`) is weighted nonlinear least squares
multilateration: when enough geographically-spread receiver fixes carry
RSSI, each is converted to a rough distance via a log-distance path-loss
model (uncalibrated defaults: -40 dBm reference at 1 m, path-loss
exponent 2.5 — tune these once real hardware data is available), and a
damped Gauss-Newton solve finds the position that best fits those
distance constraints, weighted toward the stronger/closer readings. The
reported radius comes from the solve's own covariance estimate. Without
enough RSSI-bearing, well-spread samples (as with the Kansas City demo
data, which carries no RSSI at all) it falls back to the plain centroid
of receiver positions, with the RMS distance from that centroid as the
radius — still a real improvement over a bounding-box center, just a
different one. Either way: this is where receivers *heard* the BSSID
from, not a verified transmitter location, and the radius is a rough
uncertainty indicator, not a confidence interval.

An estimate is rejected outright (`geo.MethodRejected`, same
withhold-not-delete-the-data treatment as a randomized address or a
"following" fit) whenever its own radius exceeds `maxTrustworthyRadiusM`
(150m by default) — regardless of which method produced it. This caught
a real failure mode in the imported pcap data that the fit-rejection
check above doesn't: a handful of samples (nearby traffic passing
briefly, most likely) can converge with deceptively *small* residuals —
too few points to meaningfully contradict each other — while still being
geometrically underdetermined, producing a multi-hundred-to-thousand-
meter "could be anywhere in here" circle. Observation count alone
doesn't predict this (some 3-sample fits were tight, some 118-sample
fits weren't), but the radius the fit already reports is a direct,
already-computed answer to "was this realistically mapped to a point" —
so that's what gates it, applied uniformly to every address regardless
of how many samples went in or which data source they came from.

Before either of those checks run, `clipOutliers` iteratively excludes
any point whose residual exceeds `sigmaClipK` (2.5) times the current
MAD-based spread of residuals, re-fitting on what's left each time -
WiGLE's own published FAQ for their "weighted-centroid trilateration"
describes clustering observations and keeping only the "best" cluster,
though not how "best" is chosen or how (if at all) they handle
outliers/mobile signals; this is this project's own answer to the same
problem, adapted to the distance-constraint model already in place here
rather than their flat RSSI²-weighted centroid. It's a real but narrower
improvement than it might sound: validated against real data, it only
trims genuine stragglers from an *otherwise consistent* fit (one
confirmed-good AP tightened from ~10m to ~3.8m mean residual after
excluding 72 of 241 points) - it cannot rescue a uniformly-inconsistent
fit (a confirmed non-stationary BSSID excluded 0 of 227 points, since
every point disagreed with any fixed point roughly equally, leaving no
consistent majority to separate from) or a uniformly-sparse one (another
excluded 0 of 7 - the residuals were already small, the problem was
never noise). Both of those still need the wellExplained-ratio and
max-radius checks above; clipping feeds them cleaner data when there's
contamination to clean, it doesn't replace them.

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

This also limits how principled the outlier-trimming below can be: it
has to use a threshold derived from the data's own spread (MAD-based
sigma-clipping), rather than each point's own known measurement
uncertainty - the right question is "is this point farther off than its
own GPS accuracy would explain," and that question can't be asked yet.

## Randomized addresses are excluded from the map, not from the data

`bssid_estimates` (and so the map) only ever covers addresses whose
multicast/locally-administered bit is clear (`Store.isLikelyRandomMAC`) -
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

This matters because today's extractor only looks at Beacon/Probe-
Response frames on the Wi-Fi/Radiotap interface - everything else in a
capture (BLE advertisements, data/control frames, anything a future
extractor might want) is currently discarded after `/v1/records`
ingestion, the same way any other raw-but-unused field is kept in
`records.raw` rather than thrown away. Station/AP associations in data
frames are the obvious next thing to extract from these archives into
the same grouping that live `associated_bssid` records feed. The archived file is where that
same "keep it in case we want it later" principle lives for the parts of
a capture nothing extracts yet.

## Map viewer

The marker for each BSSID encodes two things at once, so they don't
compete for the same color channel:

- **Hue = surveillance category** (`ALPR`, `Body camera`, `Drone`,
  `Camera / doorbell`, `Smart glasses`, `Acoustic sensor`, `Tracker` —
  taken from RFScout firmware's `data/surveillance_signatures.csv`
  categories as of `main`; re-check that file if categories are added
  later). An unclassified BSSID uses the baseline blue.
- **Opacity = signal strength** (best RSSI observed), with a dashed
  border marking a BSSID with no RSSI data at all, distinct from a
  genuinely weak signal.

A "Show range circles" toggle (top right, remembered per-browser) swaps
between plotting each BSSID's real-world uncertainty circle and just its
estimated center point as a small fixed-size marker.

Clicking the map does its own hit-testing against every plotted point,
rather than relying on Leaflet's normal per-shape click dispatch — markers
are drawn non-interactive specifically so this is the only thing deciding
what got clicked. That's what makes an overlapping/occluded circle still
reachable: a click lists every point under the cursor and opens a small
picker when there's more than one, instead of only ever reaching whichever
shape happened to be drawn on top.

## Status

Proof-of-concept. Not yet handling: TLS termination (left to the reverse
proxy), map authentication (likewise), pagination on
`/map/api/bssids`, a real migration story for the SQLite schema beyond
`CREATE TABLE IF NOT EXISTS`. `bssid` and `associated_bssid` are
validated and stored lowercased on ingestion, so letter case no longer
splits one physical BSSID into two.
