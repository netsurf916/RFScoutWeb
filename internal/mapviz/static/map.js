// RFScout map viewer. Everything is built with DOM APIs and event
// listeners (no inline script) so the page CSP can forbid inline script.
'use strict';

// Hue encodes the surveillance category (RFScout's
// data/surveillance_signatures.csv classes); unclassified points are split
// by radio so Wi-Fi and BLE clutter can be hidden independently. Fill
// opacity separately encodes signal strength.
const CATEGORY_COLORS = {
  'Camera / doorbell': '#e03131',
  'ALPR':              '#f08c00',
  'Body camera':       '#f59f00',
  'Drone':             '#0c8599',
  'Smart glasses':     '#9c36b5',
  'Acoustic sensor':   '#795548',
  'Tracker':           '#e64980',
  'Surveillance':      '#c2255c',
  'Unclassified Wi-Fi': '#1971c2',
  'Unclassified BLE':   '#2f9e44',
  'Unclassified (other)': '#868e96',
};
const SOURCES = [['wifi', 'Wi-Fi'], ['ble', 'BLE'], ['unknown', 'Unknown']];
const KINDS = [['ap', 'Access point'], ['station', 'Wi-Fi client'], ['ble', 'BLE device'], ['unknown', 'Unknown']];
const RSSI_MIN = -95, RSSI_MAX = -30;
const LEVELS = [[6, 'Distinctive'], [4, 'Probable'], [2, 'Possible'], [1, 'Everything']];

// ---------- helpers ----------
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function $(id) { return document.getElementById(id); }
function el(html) { const d = document.createElement('div'); d.innerHTML = html; return d; }
function fmtTime(sec) { return sec ? new Date(sec * 1000).toLocaleString() : '--'; }
function levelName(score) { for (const [s, n] of LEVELS) if (score >= s) return n; return 'None'; }
function category(p) {
  if (p.classification) return p.classification;
  if (p.source === 'wifi' || p.source === 'both') return 'Unclassified Wi-Fi';
  if (p.source === 'ble') return 'Unclassified BLE';
  return 'Unclassified (other)';
}
function color(p) { return CATEGORY_COLORS[category(p)] || CATEGORY_COLORS['Unclassified (other)']; }
function strengthOpacity(rssi) {
  if (rssi === null || rssi === undefined) return 0.2;
  const t = Math.max(0, Math.min(1, (rssi - RSSI_MIN) / (RSSI_MAX - RSSI_MIN)));
  return 0.2 + t * 0.65;
}
function rssiColor(rssi) {
  if (rssi === null || rssi === undefined) return '#868e96';
  const t = Math.max(0, Math.min(1, (rssi - RSSI_MIN) / (RSSI_MAX - RSSI_MIN)));
  const stops = [[76, 110, 245], [18, 184, 134], [250, 176, 5], [224, 49, 49]];
  const f = t * (stops.length - 1), i = Math.min(stops.length - 2, Math.floor(f)), u = f - i;
  const c = stops[i].map((v, k) => Math.round(v + (stops[i + 1][k] - v) * u));
  return `rgb(${c[0]},${c[1]},${c[2]})`;
}
function label(p) { return p.ssid || p.name || p.bssid; }

// rssiScale is the color key for the observation dots on the map, in dBm,
// with a tick above it for every reading and a taller one for the best.
function rssiScale(values) {
  const vals = values.filter(v => v !== null && v !== undefined);
  const pos = v => (Math.max(0, Math.min(1, (v - RSSI_MIN) / (RSSI_MAX - RSSI_MIN))) * 100).toFixed(2) + '%';
  let ticks = '';
  const best = vals.length ? Math.max(...vals) : null;
  // One tick per distinct value keeps hundreds of readings legible.
  for (const v of [...new Set(vals)]) {
    const n = vals.filter(x => x === v).length;
    ticks += `<i class="tick${v === best ? ' best' : ''}" style="left:${pos(v)}" title="${v} dBm × ${n}"></i>`;
  }
  let axis = '';
  for (let v = -90; v <= -30; v += 10) axis += `<span style="left:${pos(v)}">${v}</span>`;
  let sum = '';
  if (vals.length) {
    const sorted = [...vals].sort((a, b) => a - b), median = sorted[Math.floor(sorted.length / 2)];
    sum = `${vals.length} reading${vals.length === 1 ? '' : 's'}: ${sorted[0]} to ${best} dBm, median ${median}` +
      (vals.length < values.length ? ` &middot; ${values.length - vals.length} without RSSI` : '');
  } else sum = 'No RSSI readings.';
  return `<div class="rssi" title="Dot color on the map: weak (blue) to strong (red)">${ticks}<div class="bar"></div>` +
    `<div class="axis">${axis}</div></div><div class="rssi-sum">${sum} &middot; dBm, weak to strong; dots on the map use these colors</div>`;
}
async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}
function store(key, val) { try { localStorage.setItem('rfscout_' + key, JSON.stringify(val)); } catch (e) {} }
function load(key, def) {
  try { const v = localStorage.getItem('rfscout_' + key); return v === null ? def : JSON.parse(v); } catch (e) { return def; }
}

// ---------- state ----------
const DEFAULTS = {
  search: '', hiddenCats: [], sources: ['wifi', 'ble', 'unknown'], kinds: ['ap', 'station', 'ble', 'unknown'],
  minScore: 0, hiddenBrands: [], vendor: '', hideRandom: false, onlyFollowing: false,
  range: true, rangeOpacity: 0.3, tracks: false, drones: true, events: false, hotspots: true, lora: true,
};
const state = Object.assign({}, DEFAULTS, load('filters', {}));
state.range = load('showRangeCircles', state.range);
function saveState() { store('filters', state); store('showRangeCircles', state.range); }

// allPoints is what has been loaded so far, not the whole map: see
// "loading points" below.
let allPoints = [], shown = [];

// ---------- map ----------
const map = L.map('map', { preferCanvas: true, zoomControl: false });
// The last view is remembered per browser, like the filters.
const savedView = load('view', null);
if (savedView) map.setView([savedView.lat, savedView.lng], savedView.zoom);
else map.setView([0, 0], 2);
map.on('moveend', () => {
  const c = map.getCenter();
  store('view', { lat: +c.lat.toFixed(6), lng: +c.lng.toFixed(6), zoom: map.getZoom() });
});
L.control.zoom({ position: 'bottomleft' }).addTo(map);
L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
  maxZoom: 19,
  attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
}).addTo(map);
// Range circle fills are drawn fully opaque into their own pane, and the
// pane itself is translucent: where circles overlap, the top one simply
// covers the others instead of the fills adding up, so the combined fill
// never gets darker than the pane opacity and the base map always shows
// through. Outlines get the same treatment in a pane above the fills, so
// thousands of overlapping edges cap out as a faint mesh rather than
// drawing over the map; only devices travelling with you keep a solid
// outline in the normal overlay pane.
map.createPane('rangeFill').style.zIndex = 390;
map.createPane('rangeLine').style.zIndex = 395;
const rangeFillRenderer = L.canvas({ pane: 'rangeFill' });
const rangeLineRenderer = L.canvas({ pane: 'rangeLine' });
function applyRangeOpacity() {
  map.getPane('rangeFill').style.opacity = String(state.rangeOpacity);
  map.getPane('rangeLine').style.opacity = String(Math.min(1, state.rangeOpacity * 1.5));
}
applyRangeOpacity();
const pointLayer = L.layerGroup().addTo(map);
const obsLayer = L.layerGroup().addTo(map);
const trackLayer = L.layerGroup();
const droneLayer = L.layerGroup();
const eventLayer = L.layerGroup();
const popup = L.popup({ maxWidth: 300 });

// ---------- filtering ----------
function passes(p, ignoreCat) {
  if (!ignoreCat && state.hiddenCats.includes(category(p))) return false;
  const src = p.source || 'unknown';
  if (src === 'both') {
    if (!state.sources.includes('wifi') && !state.sources.includes('ble')) return false;
  } else if (!state.sources.includes(src)) return false;
  if (!state.kinds.includes(p.kind || 'unknown')) return false;
  if (state.minScore > 0) {
    const sc = p.score || (p.classification ? 2 : 0); // live-only records are classified at Possible or higher
    if (sc < state.minScore) return false;
  }
  if (state.hiddenBrands.includes(p.brand || '(no brand)')) return false;
  if (state.vendor && !(p.vendor || '').toLowerCase().includes(state.vendor.toLowerCase())) return false;
  if (state.hideRandom && p.randomized) return false;
  if (state.onlyFollowing && !p.following) return false;
  if (state.search) {
    const q = state.search.toLowerCase();
    const hay = [p.bssid, p.ssid, p.name, p.vendor, p.brand, p.classification, ...(p.tags || [])].join(' ').toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

// tint mixes a #rrggbb color toward white; amount 1 is the color itself.
// Opaque range fills show signal strength this way instead of by alpha.
function tint(hex, amount) {
  const n = parseInt(hex.slice(1), 16);
  const mix = c => Math.round(255 - (255 - c) * amount);
  return `rgb(${mix(n >> 16)}, ${mix((n >> 8) & 255)}, ${mix(n & 255)})`;
}

function render() {
  pointLayer.clearLayers();
  shown = allPoints.filter(p => passes(p));
  if (!state.range) {
    for (const p of shown) {
      pointLayer.addLayer(L.circleMarker([p.center_lat, p.center_lon], {
        interactive: false, color: p.following ? '#000' : '#222', weight: p.following ? 2.5 : 1.2,
        fillColor: color(p), fillOpacity: strengthOpacity(p.best_rssi), radius: 6,
        dashArray: (p.best_rssi === null || p.best_rssi === undefined) ? '3,3' : null,
      }));
    }
  } else {
    // Largest first, so smaller circles stay visible on top of bigger ones.
    const byRadius = shown.slice().sort((a, b) => (b.radius_meters || 0) - (a.radius_meters || 0));
    for (const p of byRadius) {
      const c = [p.center_lat, p.center_lon], radius = Math.max(p.radius_meters || 0, 3);
      const noRSSI = p.best_rssi === null || p.best_rssi === undefined;
      pointLayer.addLayer(L.circle(c, {
        interactive: false, renderer: rangeFillRenderer, pane: 'rangeFill', stroke: false,
        fillColor: tint(color(p), strengthOpacity(p.best_rssi)), fillOpacity: 1, radius,
      }));
      pointLayer.addLayer(L.circle(c, p.following
        ? { interactive: false, fill: false, radius, color: '#000', weight: 2.5, opacity: 0.9, dashArray: noRSSI ? '3,3' : null }
        : { interactive: false, fill: false, radius, renderer: rangeLineRenderer, pane: 'rangeLine',
            color: color(p), weight: 1, opacity: 1, dashArray: noRSSI ? '3,3' : null }));
    }
  }
  $('count').textContent = `${shown.length.toLocaleString()} shown`;
  renderFacetCounts();
}

// ---------- loading points ----------
// The map is loaded in chunks: the devices of one type in one region (a cell
// of a fixed grid). api/regions lists every chunk with its size and version.
// Devices with surveillance evidence are one chunk for the whole map and come
// first; the rest is fetched for the regions in view, nearest the center
// first, and only the types the filters let through. Text and vendor searches
// cover the whole map on the server instead.
const MAX_IN_VIEW = 100000;  // unclassified devices loaded for one view, unless asked for all
const MAX_KEPT = 150000;     // beyond this, chunks out of view are dropped
const BATCH_POINTS = 2500;   // devices asked for in one request
const BATCH_CHUNKS = 48;     // (the server takes 64)
const PARALLEL = 2;
const EVIDENCE = 'all:evidence';

let regions = null;          // the last api/regions answer
let chunkInfo = new Map();   // chunk key -> its entry in regions
const chunks = new Map();    // chunk key -> { version, points }, what is loaded
const inFlight = new Set();  // chunk keys being fetched
let queue = [];              // chunk keys still to fetch, most wanted first
let wantedKeys = new Set();
let loadAll = false;         // the user asked for everything in view
let loadFailures = 0;
let search = null;           // { key, points, more, pending, failed } of the last server search
const regionLayer = L.layerGroup().addTo(map);

function chunkKey(c) { return c.region + ':' + c.type; }

function searchTerms() {
  // One letter matches nearly everything: filter what is loaded instead.
  const q = state.search.length >= 2 ? state.search : '', vendor = state.vendor.length >= 2 ? state.vendor : '';
  return q || vendor ? { q, vendor } : null;
}

// typesWanted lists the region chunk types that could pass the filters.
// Devices with evidence, a brand or that travel with a receiver are never in
// them, so filters on those need no region at all.
function typesWanted() {
  if (searchTerms() || state.minScore > 0 || state.onlyFollowing || state.hiddenBrands.includes('(no brand)')) return [];
  const cat = name => !state.hiddenCats.includes(name);
  const wifi = cat('Unclassified Wi-Fi'), ble = cat('Unclassified BLE');
  const t = [];
  if (state.kinds.includes('ap') && wifi) t.push('ap');
  if (state.kinds.includes('ble') && (ble || wifi)) t.push('ble'); // some are heard on both radios
  if (state.kinds.includes('station') && wifi) t.push('station');
  if (state.kinds.includes('unknown') && (wifi || ble || cat('Unclassified (other)'))) t.push('other');
  return t;
}

function regionBounds(region) {
  const [row, col] = region.split('_').map(Number), n = regions.per_degree;
  return L.latLngBounds([row / n - 90, col / n - 180], [(row + 1) / n - 90, (col + 1) / n - 180]);
}

// updateView decides what the current view and filters need, queues what is
// missing or out of date, and marks the regions left out.
function updateView() {
  if (!regions) return;
  const types = typesWanted(), view = map.getBounds().pad(0.1), center = map.getCenter();
  const near = new Map(); // region -> { keys, count, bounds, dist }
  for (const c of regions.chunks) {
    if (!types.includes(c.type)) continue;
    let r = near.get(c.region);
    if (r === undefined) {
      const bounds = regionBounds(c.region);
      r = view.intersects(bounds) ? { region: c.region, keys: [], count: 0, bounds, dist: center.distanceTo(bounds.getCenter()) } : null;
      near.set(c.region, r);
    }
    if (r) { r.keys.push(chunkKey(c)); r.count += c.count; }
  }
  const inView = [...near.values()].filter(Boolean).sort((a, b) => a.dist - b.dist);
  const wanted = chunkInfo.has(EVIDENCE) ? [EVIDENCE] : [];
  const left = [];
  let n = 0;
  for (const r of inView) {
    if (n && n + r.count > MAX_IN_VIEW && !loadAll) { left.push(r); continue; }
    n += r.count;
    wanted.push(...r.keys);
  }
  wantedKeys = new Set(wanted);
  queue = wanted.filter(k => {
    const have = chunks.get(k);
    return !inFlight.has(k) && (!have || have.version !== chunkInfo.get(k).version);
  });

  let kept = 0, dropped = false;
  for (const c of chunks.values()) kept += c.points.length;
  if (kept > MAX_KEPT) {
    for (const k of [...chunks.keys()]) if (!wantedKeys.has(k)) { chunks.delete(k); dropped = true; }
  }
  if (dropped) scheduleRender();
  // A region left out may still be loaded from an earlier view.
  drawLeftOut(left.filter(r => r.keys.some(k => !chunks.has(k))));
  pump();
}

let leftOut = [];
function drawLeftOut(list) {
  leftOut = list;
  regionLayer.clearLayers();
  const most = Math.max(1, ...list.map(r => r.count));
  for (const r of list) {
    const m = L.rectangle(r.bounds, { color: '#495057', weight: 1, opacity: 0.5, fillColor: '#1971c2',
      fillOpacity: 0.08 + 0.3 * r.count / most, bubblingMouseEvents: false });
    m.bindTooltip(`${r.count.toLocaleString()} devices here<br><span class="muted">Click to zoom in and load them</span>`);
    m.on('click', () => map.fitBounds(r.bounds));
    regionLayer.addLayer(m);
  }
}

let pumping = 0; // requests under way
function pump() {
  while (pumping < PARALLEL && queue.length) {
    const batch = [];
    let n = 0;
    while (queue.length && batch.length < BATCH_CHUNKS) {
      const size = chunkInfo.get(queue[0]).count;
      if (batch.length && n + size > BATCH_POINTS) break;
      n += size;
      batch.push(queue.shift());
      // Evidence is shown on its own as soon as it is there.
      if (batch[0] === EVIDENCE) break;
    }
    fetchBatch(batch);
  }
  renderLoadStatus();
}

async function fetchBatch(keys) {
  pumping++;
  // The versions listed before asking: if a chunk changes meanwhile, the
  // next listing differs and it is fetched again.
  const versions = new Map(keys.map(k => [k, chunkInfo.get(k).version]));
  for (const k of keys) inFlight.add(k);
  let ok = false;
  try {
    const got = await getJSON('api/points?chunks=' + encodeURIComponent(keys.join(',')));
    for (const k of keys) chunks.set(k, { version: versions.get(k), points: got[k] || [] });
    ok = true;
    loadFailures = 0;
  } catch (e) {
    console.error('load points', e);
    loadFailures++;
  }
  for (const k of keys) inFlight.delete(k);
  pumping--;
  if (ok) scheduleRender();
  else if (loadFailures <= 5) setTimeout(updateView, 2000 * loadFailures);
  // A newer listing may have arrived while this was on its way.
  if (ok && keys.some(k => !chunkInfo.has(k) || chunkInfo.get(k).version !== versions.get(k))) viewChanged();
  pump();
}

function renderLoadStatus() {
  const box = $('loadStatus');
  if (!regions) return;
  const loading = queue.length + inFlight.size > 0;
  let text, link = false;
  if (loadFailures > 0 && !loading) text = 'Some devices could not be loaded.';
  else if (loading) text = 'Loading…';
  else if (searchTerms()) {
    text = !search || search.key !== searchKey() || search.pending ? 'Searching the whole map…' : search.failed ? 'The search failed.' :
      search.more ? `Showing the first ${search.points.length.toLocaleString()} matches.` : 'Searched the whole map.';
  } else if (leftOut.length) {
    const n = leftOut.reduce((sum, r) => sum + r.count, 0);
    text = `${n.toLocaleString()} more devices in the shaded areas: zoom in, or `;
    link = true;
  } else text = '';
  box.textContent = text;
  if (link) {
    const a = document.createElement('a');
    a.href = '#'; a.className = 'peer'; a.textContent = 'load them all';
    a.addEventListener('click', (e) => { e.preventDefault(); loadAll = true; updateView(); });
    box.appendChild(a);
  }
  box.hidden = !text;
  $('count').title = `${allPoints.length.toLocaleString()} of ${regions.total.toLocaleString()} devices loaded`;
}

// Drawing takes time that grows with the number of points, so a burst of
// chunks is drawn at most about a third of the time.
let renderTimer = null, lastRenderMs = 0;
function scheduleRender() {
  if (renderTimer) return;
  renderTimer = setTimeout(() => {
    renderTimer = null;
    renderPoints();
  }, Math.max(50, Math.min(3000, lastRenderMs * 2)));
}
function renderPoints() {
  const t = performance.now();
  // A search result can also be in a loaded chunk.
  const byMac = new Map();
  if (search && search.key === searchKey()) for (const p of search.points) byMac.set(p.bssid, p);
  for (const c of chunks.values()) for (const p of c.points) byMac.set(p.bssid, p);
  allPoints = [...byMac.values()];
  render();
  renderLoadStatus();
  lastRenderMs = performance.now() - t;
}

async function loadRegions() {
  regions = await getJSON('api/regions');
  chunkInfo = new Map(regions.chunks.map(c => [chunkKey(c), c]));
  for (const k of [...chunks.keys()]) if (!chunkInfo.has(k)) { chunks.delete(k); scheduleRender(); }
  queue = queue.filter(k => chunkInfo.has(k));
  const dl = $('vendorList');
  dl.textContent = '';
  for (const v of regions.vendors) { const o = document.createElement('option'); o.value = v; dl.appendChild(o); }
}

function searchKey() { const t = searchTerms(); return t ? JSON.stringify([t.q.toLowerCase(), t.vendor.toLowerCase()]) : ''; }

// runSearch resolves once the results for the current terms are drawn.
async function runSearch(force) {
  const terms = searchTerms(), key = searchKey();
  if (!terms) {
    if (search) { search = null; renderPoints(); }
    return;
  }
  if (search && search.key === key && !force) return search.done;
  const mine = { key, points: search && search.key === key ? search.points : [], more: false, pending: true };
  search = mine;
  renderLoadStatus();
  mine.done = (async () => {
    try {
      const got = await getJSON('api/search?' + new URLSearchParams(terms));
      mine.points = got.points;
      mine.more = got.more;
    } catch (e) {
      console.error('search', e);
      mine.failed = true;
    }
    mine.pending = false;
    if (search === mine) renderPoints();
  })();
  return mine.done;
}

// applyFilters follows any change to the filters.
function applyFilters() {
  saveState();
  render();
  runSearch();
  updateView();
}

// ---------- filter UI ----------
function checkboxRow(text, swatch, checked, n, onChange) {
  const lab = document.createElement('label');
  const cb = document.createElement('input');
  cb.type = 'checkbox'; cb.checked = checked;
  cb.addEventListener('change', () => onChange(cb.checked));
  lab.appendChild(cb);
  if (swatch) { const s = document.createElement('span'); s.className = 'swatch'; s.style.background = swatch; lab.appendChild(s); }
  const t = document.createElement('span'); t.textContent = text; lab.appendChild(t);
  const c = document.createElement('span'); c.className = 'n'; c.textContent = n; lab.appendChild(c);
  return lab;
}

function toggleIn(list, value, on) {
  const i = list.indexOf(value);
  if (on && i < 0) list.push(value);
  if (!on && i >= 0) list.splice(i, 1);
}

function buildFilterUI() {
  $('search').value = state.search;
  // Enter jumps to the matches: one match opens it, several are framed.
  $('search').addEventListener('keydown', async (e) => {
    if (e.key !== 'Enter') return;
    state.search = $('search').value.trim(); applyFilters();
    const asked = state.search;
    await runSearch(); // matches anywhere on the map, loaded or not
    if (state.search !== asked) return; // typed on meanwhile
    if (shown.length === 1) openDevice(shown[0].bssid);
    else if (shown.length && state.search) map.fitBounds(shown.map(p => [p.center_lat, p.center_lon]), { padding: [40, 40], maxZoom: 18 });
    else if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(state.search)) openDevice(state.search.toLowerCase()); // unmapped address
  });
  $('search').addEventListener('input', debounce(() => { state.search = $('search').value.trim(); applyFilters(); }, 200));
  $('minScore').value = String(state.minScore);
  $('minScore').addEventListener('change', () => { state.minScore = Number($('minScore').value); applyFilters(); });
  $('vendor').value = state.vendor;
  $('vendor').addEventListener('input', debounce(() => { state.vendor = $('vendor').value.trim(); applyFilters(); }, 250));
  $('rangeOpacity').value = String(Math.round(state.rangeOpacity * 100));
  $('rangeOpacity').addEventListener('input', () => { state.rangeOpacity = Number($('rangeOpacity').value) / 100; applyRangeOpacity(); saveState(); });
  for (const [id, key] of [['hideRandom', 'hideRandom'], ['onlyFollowing', 'onlyFollowing'], ['rangeCircles', 'range']]) {
    $(id).checked = state[key];
    $(id).addEventListener('change', () => { state[key] = $(id).checked; applyFilters(); });
  }
  for (const [id, key, layer, loader] of [['layerTracks', 'tracks', trackLayer, loadTracks],
    ['layerDrones', 'drones', droneLayer, loadDrones], ['layerEvents', 'events', eventLayer, loadEventLayer],
    ['layerHotspots', 'hotspots', hotspotLayer, drawHotspotLayer], ['layerLora', 'lora', loraLayer, drawLoraLayer]]) {
    $(id).checked = state[key];
    const apply = () => {
      if (state[key]) { map.addLayer(layer); loader(); } else { map.removeLayer(layer); if (layer === loraLayer) loraObsLayer.clearLayers(); }
    };
    $(id).addEventListener('change', () => { state[key] = $(id).checked; saveState(); apply(); });
    apply();
  }
  chipGroup('sourceChips', SOURCES, 'sources');
  chipGroup('kindChips', KINDS, 'kinds');
  for (const a of document.querySelectorAll('[data-all],[data-none]')) {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      state.hiddenBrands = a.dataset.none ? brandNames() : [];
      applyFilters();
    });
  }
  $('reset').addEventListener('click', () => {
    const keepLayers = { tracks: state.tracks, drones: state.drones, events: state.events, hotspots: state.hotspots, lora: state.lora, range: state.range };
    Object.assign(state, JSON.parse(JSON.stringify(DEFAULTS)), keepLayers);
    saveState(); location.reload();
  });
}

function chipGroup(id, items, key) {
  const box = $(id);
  box.innerHTML = '';
  for (const [value, text] of items) {
    const b = document.createElement('button');
    b.className = 'chip' + (state[key].includes(value) ? ' on' : '');
    b.textContent = text;
    b.addEventListener('click', () => {
      toggleIn(state[key], value, !state[key].includes(value));
      b.classList.toggle('on', state[key].includes(value));
      applyFilters();
    });
    box.appendChild(b);
  }
}

function brandNames() {
  const s = new Set(allPoints.map(p => p.brand || '(no brand)'));
  return [...s].sort();
}

function renderFacetCounts() {
  // Category counts ignore the category filter itself, so hidden
  // categories still show how many points they would add back.
  const cats = {}, brands = {};
  for (const p of allPoints) {
    if (passes(p, true)) cats[category(p)] = (cats[category(p)] || 0) + 1;
    const b = p.brand || '(no brand)';
    brands[b] = (brands[b] || 0) + 1;
  }
  const cl = $('classList');
  cl.innerHTML = '';
  for (const name of Object.keys(CATEGORY_COLORS)) {
    cl.appendChild(checkboxRow(name, CATEGORY_COLORS[name], !state.hiddenCats.includes(name), cats[name] || 0,
      on => { toggleIn(state.hiddenCats, name, !on); applyFilters(); }));
  }
  const bl = $('brandList');
  const scroll = bl.scrollTop;
  bl.innerHTML = '';
  const names = Object.keys(brands).sort((a, b) => (a === '(no brand)') - (b === '(no brand)') || a.localeCompare(b));
  for (const name of names) {
    bl.appendChild(checkboxRow(name, null, !state.hiddenBrands.includes(name), brands[name],
      on => { toggleIn(state.hiddenBrands, name, !on); applyFilters(); }));
  }
  bl.scrollTop = scroll;
}

function debounce(fn, ms) { let t; return () => { clearTimeout(t); t = setTimeout(fn, ms); }; }

// ---------- click hit-testing ----------
// Markers are non-interactive so this handler decides what was clicked,
// which keeps occluded circles reachable through a picker.
function metersToPixels(center, meters) {
  const metersPerDegLon = 111320 * Math.cos(center[0] * Math.PI / 180);
  const p1 = map.latLngToContainerPoint(center);
  const p2 = map.latLngToContainerPoint([center[0], center[1] + meters / metersPerDegLon]);
  return Math.hypot(p2.x - p1.x, p2.y - p1.y);
}
map.on('click', (e) => {
  const c = e.containerPoint, hits = [];
  for (const p of shown) {
    const center = [p.center_lat, p.center_lon];
    const px = map.latLngToContainerPoint(center);
    const r = state.range ? Math.max(metersToPixels(center, p.radius_meters || 0), 8) : 9;
    const d = Math.hypot(c.x - px.x, c.y - px.y);
    if (d <= r) hits.push([d, p]);
  }
  if (!hits.length) return;
  hits.sort((a, b) => a[0] - b[0]);
  const pts = hits.map(h => h[1]);
  if (pts.length === 1) { openDevice(pts[0].bssid); return; }
  const box = el(`<strong>${pts.length} devices here</strong>`);
  for (const p of pts.slice(0, 60)) {
    const a = document.createElement('a');
    a.className = 'picker-row'; a.href = '#';
    a.innerHTML = `<span class="picker-swatch" style="background:${color(p)}"></span>${esc(label(p))}` +
      (p.classification ? ` &mdash; ${esc(p.classification)}` : '') + ` <span class="mac">${esc(p.bssid)}</span>`;
    a.addEventListener('click', (ev) => { L.DomEvent.stop(ev); map.closePopup(); openDevice(p.bssid); });
    box.appendChild(a);
  }
  popup.setLatLng(e.latlng).setContent(box).openOn(map);
});

// ---------- device detail ----------
const navStack = [];
function peerLink(mac, text) {
  return `<a class="peer mac" data-mac="${esc(mac)}">${esc(text || mac)}</a>`;
}
function wirePeers(root) {
  for (const a of root.querySelectorAll('[data-mac]')) {
    a.addEventListener('click', (e) => { e.preventDefault(); openDevice(a.dataset.mac, true); });
  }
}
function kv(pairs) {
  const rows = pairs.filter(([, v]) => v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('');
  return rows ? `<dl class="kv">${rows}</dl>` : '';
}
function tags(list) { return (list || []).map(t => `<span class="tag">${esc(t)}</span>`).join(''); }
function countList(obj, limit) {
  return Object.entries(obj || {}).sort((a, b) => b[1] - a[1]).slice(0, limit || 50)
    .map(([k, n]) => `<span class="tag">${esc(k)} &times;${n}</span>`).join('');
}
function peerList(peers, empty) {
  if (!peers || !peers.length) return `<div class="list"><div class="empty">${esc(empty)}</div></div>`;
  return '<div class="list">' + peers.map(p =>
    `<div class="item" data-mac="${esc(p.mac)}"><span class="mac">${esc(p.mac)}</span>` +
    (p.ssid ? ` <b>${esc(p.ssid)}</b>` : '') +
    (p.class ? ` <span class="sev-alert">${esc(p.class)}</span>` : '') +
    `<br><span class="muted">${esc(p.vendor || p.kind || '')} &middot; ${p.count} sighting${p.count === 1 ? '' : 's'}` +
    (p.last_seen ? ` &middot; ${esc(fmtTime(p.last_seen))}` : '') + (p.located ? '' : ' &middot; not mapped') + '</span></div>'
  ).join('') + '</div>';
}

async function openDevice(mac, push) {
  const cur = $('detail').dataset.mac;
  if (push && cur && cur !== mac) navStack.push(cur);
  if (!push) navStack.length = 0;
  $('detail').hidden = false;
  delete $('detail').dataset.hotspot;
  $('detail').dataset.mac = mac;
  $('detailTitle').textContent = mac;
  $('detailBody').innerHTML = '<p class="muted">Loading&hellip;</p>';
  let d;
  try { d = await getJSON('api/device?mac=' + encodeURIComponent(mac)); } catch (e) {
    $('detailBody').innerHTML = `<p class="sev-alert">${esc(e.message)}</p>`; return;
  }
  if ($('detail').dataset.mac !== mac) return; // superseded
  renderDetail(d);
}

function renderDetail(d, fit) {
  const s = (d.summaries && d.summaries[0]) || {};
  const det = s.details || {};
  const point = allPoints.find(p => p.bssid === d.mac);
  const est = d.estimate;
  const title = s.ssid || det.revealed_ssid || (det.names && Object.keys(det.names)[0]) || (est && est.SSID) || d.mac;
  $('detailTitle').textContent = title;
  const cls = s.class || (point && point.classification) || '';
  let html = '';
  if (navStack.length) html += `<a class="peer" id="detailBack">&larr; back</a>`;
  html += kv([
    ['MAC', `<span class="mac">${esc(d.mac)}</span>`],
    ['Address', esc(s.address_type ? `${s.address_type}${det.random_kind ? ' (' + det.random_kind + ')' : ''}` : '')],
    ['Radio', esc(s.source || (point && point.source) || '')],
    ['Role', esc({ ap: 'Access point', station: 'Wi-Fi client', ble: 'BLE device' }[s.kind] || '')],
    ['Vendor', esc(s.vendor || (s.randomized ? 'randomized (no IEEE owner)' : ''))],
    ['SSID', esc(s.ssid || '')],
    ['Hidden SSID', det.hidden_ssid ? esc(det.revealed_ssid ? `yes, revealed: ${det.revealed_ssid}` : 'yes') : ''],
    ['Security', esc(s.auth || '')],
    ['Channels', esc((det.channels || []).join(', '))],
    ['Country', esc(det.country || '')],
    ['WPS', esc(Object.entries(det.wps || {}).map(([k, v]) => `${k}: ${v}`).join('; '))],
    ['Capabilities', esc((det.capabilities || []).join(', '))],
    ['First seen', s.first_seen ? esc(fmtTime(s.first_seen)) : ''],
    ['Last seen', s.last_seen ? esc(fmtTime(s.last_seen)) : (est ? esc(new Date(est.LastSeen).toLocaleString()) : '')],
    ['Packets', s.packets ? esc(s.packets.toLocaleString()) : ''],
    ['Best RSSI', s.best_rssi !== undefined ? esc(s.best_rssi + ' dBm') : (est && est.BestRSSI !== null ? esc(est.BestRSSI + ' dBm') : '')],
    ['Captures', s.captures ? esc(s.captures) : ''],
    ['Position', est ? esc(`${est.Method || 'centroid'} from ${est.Observations} sightings, ±${Math.round(est.UncertaintyMeters || est.RadiusMeters)} m`) : 'not mapped (randomized, moving, or too few fixes)'],
    ['Heard within', est ? esc(`${Math.round(est.RadiusMeters)} m of the estimate`) : ''],
  ]);

  html += '<h4>Surveillance evidence</h4>';
  if (cls || s.score) {
    html += `<p><b class="sev-alert">${esc(cls || 'Below threshold')}</b>` +
      (s.brand ? ` &middot; ${esc(s.brand)}` : '') +
      (s.score ? ` &middot; score ${s.score} (${esc(levelName(s.score))})` : '') + '</p>';
  } else html += '<p class="muted">No surveillance facts matched.</p>';
  if (d.facts && d.facts.length) {
    html += '<table class="facts"><tr><th>Signal</th><th>Value</th><th>Wt</th><th>Hypothesis</th></tr>' +
      d.facts.map(f => `<tr><td>${esc(f.signal)}</td><td class="mac">${esc(f.value)}</td><td>${f.weight}</td>` +
        `<td>${esc(f.class)} / ${esc(f.brand)}<br><span class="muted">${esc(f.provenance)}${f.notes ? ' &middot; ' + esc(f.notes) : ''}</span></td></tr>`).join('') +
      '</table>';
  }

  if (det.follow) {
    const f = det.follow;
    html += '<h4>Movement</h4>' + (f.following
      ? `<p class="sev-warn">Travelling with a receiver: ${esc(f.reason)}</p>`
      : '<p class="muted">Not travelling with a receiver.</p>') +
      kv([['Sessions', esc(f.sessions)], ['Distinct places', esc(f.places)], ['Longest session', esc(`${f.max_session_min} min, ${f.max_session_km} km`)],
        ['Span', esc(`${f.total_span_hours} h`)]]);
  }

  if (s.source === 'ble' || s.source === 'both' || det.names) {
    html += '<h4>BLE advertising</h4>' + kv([
      ['Names', countList(det.names)],
      ['Company IDs', esc((det.company_ids || []).map(c => '0x' + c).join(', '))],
      ['Services', esc((det.service_uuids || []).map(c => '0x' + c).join(', '))],
      ['128-bit services', `<span class="mac">${esc((det.uuid128s || []).join(' '))}</span>`],
      ['Formats', tags(det.tags)],
      ['TX power', det.tx_power !== undefined ? esc(det.tx_power + ' dBm') : ''],
    ]);
  }

  if (s.kind === 'station' || (d.access_points && d.access_points.length)) {
    html += `<h4>Networks used (${(d.access_points || []).length})</h4>` + peerList(d.access_points, 'No association seen.');
  }
  if (det.probe_ssids) html += '<h4>Networks probed for</h4><div>' + countList(det.probe_ssids, 100) + '</div>';
  if (s.kind === 'ap' || (d.stations && d.stations.length)) {
    html += `<h4>Clients (${(d.stations || []).length})</h4>` + peerList(d.stations, 'No clients seen.');
  }
  if (d.same_ssid && d.same_ssid.length) html += `<h4>Same network name (${d.same_ssid.length})</h4>` + peerList(d.same_ssid, '');
  if (det.probe_response_ssids && det.probe_response_ssids.length > 1) {
    html += '<h4>Answered probes for</h4><div>' + tags(det.probe_response_ssids) + '</div>';
  }

  if (d.events && d.events.length) {
    html += `<h4>Events (${d.events.length})</h4><div class="list">` + d.events.map(eventHtml).join('') + '</div>';
  }
  if (d.remote_id && d.remote_id.length) {
    const last = d.remote_id[d.remote_id.length - 1];
    html += '<h4>Remote ID</h4>' + kv([
      ['UAS ID', esc(last.uas_id)], ['Type', esc(`${last.ua_type} / ${last.id_type}`)], ['Operator ID', esc(last.operator_id)],
      ['Self ID', esc(last.self_id)], ['Reports', esc(d.remote_id.length)], ['Last status', esc(last.status)],
      ['Last altitude', last.alt_m !== undefined ? esc(last.alt_m + ' m') : ''],
    ]);
  }

  html += `<h4>Observations (${d.observations.length.toLocaleString()}${d.observations_total > d.observations.length ? ' newest of ' + d.observations_total.toLocaleString() : ''})</h4>` +
    rssiScale(d.observations.map(o => o.rssi)) +
    '<p class="note">Each dot is a receiver position where this device was heard. Hover a dot for details.</p>';
  if (hotspotIndex[d.mac]) {
    html = html.replace('<h4>Surveillance evidence</h4>', `<p><a class="peer" data-hotspot="${esc(d.mac)}">Hotspot: ${esc(hotspotIndex[d.mac].ssid || d.mac)} &rarr;</a></p><h4>Surveillance evidence</h4>`);
  }
  if (d.observations.length) {
    html += '<table class="facts"><tr><th>Time</th><th>RSSI</th><th>Via</th></tr>' + d.observations.slice(0, 40).map(o =>
      `<tr><td>${esc(fmtTime(o.utc))}</td><td>${o.rssi ?? '--'}</td><td>${esc(o.device)}${o.associated_bssid ? '<br>&rarr; ' + peerLink(o.associated_bssid) : ''}</td></tr>`).join('') + '</table>';
  }
  if (d.captures && d.captures.length) {
    html += '<h4>Captures</h4><div class="list">' + d.captures.map(c =>
      `<div class="item">${esc(c.filename || c.capture.slice(0, 12))} <span class="muted">${esc(c.device)} &middot; ${c.packets} packets &middot; ${esc(fmtTime(c.first_seen))}</span></div>`).join('') + '</div>';
  }
  const body = $('detailBody');
  body.innerHTML = html;
  body.scrollTop = 0;
  wirePeers(body);
  wireHotspotLinks(body);
  const back = $('detailBack');
  if (back) back.addEventListener('click', () => { const m = navStack.pop(); if (m) openDevice(m, false).then(() => {}); });
  drawObservations(d, cls, fit !== false);
}

function drawObservations(d, cls, fit) {
  obsLayer.clearLayers();
  const bounds = [];
  for (const o of d.observations) {
    const m = L.circleMarker([o.lat, o.lon], { radius: 4, weight: 0, fillColor: rssiColor(o.rssi), fillOpacity: 0.9 });
    m.bindTooltip(`${esc(fmtTime(o.utc))}<br>RSSI ${o.rssi ?? '--'} dBm<br>${esc(o.device)}` +
      (o.associated_bssid ? `<br>&rarr; ${esc(o.associated_bssid)}` : '') + (o.packets > 1 ? `<br>${o.packets} packets` : ''));
    obsLayer.addLayer(m);
    bounds.push([o.lat, o.lon]);
  }
  if (d.estimate) {
    const c = [d.estimate.CenterLat, d.estimate.CenterLon];
    // A white halo under the outline keeps the selection readable over
    // any fill or tile color.
    const selR = Math.max(d.estimate.RadiusMeters, 3);
    obsLayer.addLayer(L.circle(c, { radius: selR, color: '#fff', weight: 6, opacity: 0.9, fill: false, interactive: false }));
    obsLayer.addLayer(L.circle(c, { radius: selR, color: CATEGORY_COLORS[cls] || '#000', weight: 3, fill: false, interactive: false }));
    obsLayer.addLayer(L.circleMarker(c, { radius: 5, color: '#000', weight: 2, fillColor: '#fff', fillOpacity: 1, interactive: false }));
    bounds.push(c);
  }
  for (const r of d.remote_id || []) bounds.push([r.lat, r.lon]);
  if (fit && bounds.length) map.fitBounds(bounds, { padding: [60, 60], maxZoom: 18 });
}

$('closeDetail').addEventListener('click', () => {
  $('detail').hidden = true; delete $('detail').dataset.mac; delete $('detail').dataset.hotspot; obsLayer.clearLayers();
});

// ---------- alerts, events, drones, captures ----------
function eventHtml(e) {
  const det = e.details || {};
  let what = e.type.replace(/_/g, ' ');
  const extra = [];
  if (det.class) extra.push(`${det.class} / ${det.brand} (score ${det.score})`);
  if (det.ssid) extra.push(`SSID ${det.ssid}`);
  if (det.messages) extra.push(`EAPOL messages ${det.messages.join(',')}${det.pmkid ? ' + PMKID' : ''}`);
  if (det.frames_10s) extra.push(`${det.frames_10s} frames in 10 s, ${det.broadcast} broadcast`);
  if (det.ssids) extra.push(`${det.count} SSIDs: ${det.ssids.slice(0, 6).join(', ')}`);
  if (det.open_bssids) extra.push(`open ${det.open_bssids.length} vs secured ${det.secured_bssids.length}`);
  if (det.uas_id) extra.push(`UAS ${det.uas_id}`);
  return `<div class="item" ${e.mac ? `data-mac="${esc(e.mac)}"` : ''} data-lat="${e.lat ?? ''}" data-lon="${e.lon ?? ''}">` +
    `<span class="sev-${esc(e.severity)}">${esc(what)}</span> <span class="mac">${esc(e.mac || '')}</span>` +
    (e.peer ? ` &harr; <span class="mac">${esc(e.peer)}</span>` : '') +
    `<br><span class="muted">${esc(extra.join(' · '))}${extra.length ? ' · ' : ''}${esc(fmtTime(e.utc))}</span></div>`;
}

let eventsCache = null, followersCache = null;
async function loadAlerts() {
  if (!followersCache) {
    followersCache = await getJSON('api/followers').catch(() => []);
    $('followers').innerHTML = followersCache.length ? followersCache.map(f =>
      `<div class="item" data-mac="${esc(f.mac)}"><span class="mac">${esc(f.mac)}</span> ` +
      (f.class ? `<span class="sev-alert">${esc(f.class)}</span> ` : '') + `${esc(f.name || f.vendor || f.kind)}` +
      `<br><span class="muted">${esc((f.follow && f.follow.reason) || '')}</span></div>`).join('') : '<div class="empty">None.</div>';
    wirePeers($('followers'));
  }
  if (!eventsCache) {
    eventsCache = await getJSON('api/events').catch(() => []);
    const types = [...new Set(eventsCache.map(e => e.type))].sort();
    const sel = $('eventType'), keep = sel.value;
    while (sel.options.length > 1) sel.remove(1);
    for (const t of types) { const o = document.createElement('option'); o.value = t; o.textContent = t.replace(/_/g, ' '); $('eventType').appendChild(o); }
    sel.value = types.includes(keep) ? keep : '';
    if (!sel.dataset.wired) { sel.addEventListener('change', renderEventList); sel.dataset.wired = '1'; }
    renderEventList();
    const n = eventsCache.filter(e => e.severity !== 'info' && e.type !== 'surveillance').length + followersCache.length;
    if (n) { $('alertBadge').textContent = n; $('alertBadge').hidden = false; }
  }
  const drones = await getJSON('api/remote-id').catch(() => []);
  const byMac = groupBy(drones, r => r.mac);
  $('drones').innerHTML = Object.keys(byMac).length ? Object.entries(byMac).map(([mac, rs]) => {
    const l = rs[rs.length - 1];
    return `<div class="item" data-mac="${esc(mac)}">${esc(l.uas_id || mac)} <span class="muted">${esc(l.ua_type || '')}</span>` +
      `<br><span class="muted">${rs.length} reports &middot; ${esc(fmtTime(l.utc))}</span></div>`;
  }).join('') : '<div class="empty">None.</div>';
  wirePeers($('drones'));
  const fps = await getJSON('api/fingerprints').catch(() => []);
  $('fingerprints').innerHTML = fps.length ? fps.slice(0, 100).map(g =>
    `<div class="item">${g.macs.map(m => peerLink(m)).join(' ')}<br><span class="muted">${esc(g.confidence)} confidence` +
    (g.shared_probe_ssids ? ' &middot; probes ' + esc(g.shared_probe_ssids.slice(0, 5).join(', ')) : '') + '</span></div>').join('') :
    '<div class="empty">None.</div>';
  wirePeers($('fingerprints'));
}
function renderEventList() {
  const t = $('eventType').value;
  const list = eventsCache.filter(e => !t || e.type === t).slice(0, 500);
  $('events').innerHTML = list.length ? list.map(eventHtml).join('') : '<div class="empty">None.</div>';
  for (const it of $('events').querySelectorAll('.item')) {
    it.addEventListener('click', () => {
      if (it.dataset.mac) openDevice(it.dataset.mac);
      else if (it.dataset.lat) map.setView([Number(it.dataset.lat), Number(it.dataset.lon)], 17);
    });
  }
}
function groupBy(list, fn) { const o = {}; for (const x of list) (o[fn(x)] = o[fn(x)] || []).push(x); return o; }

let tracksLoaded = false;
async function loadTracks() {
  if (tracksLoaded) return;
  tracksLoaded = true;
  const caps = await getJSON('api/captures?tracks=1').catch(() => []);
  const palette = ['#5f3dc4', '#1098ad', '#d9480f', '#2b8a3e', '#c2255c', '#364fc7', '#e67700'];
  caps.forEach((c, i) => {
    if (!c.track || !c.track.length) return;
    const line = L.polyline(c.track.map(p => [p[0], p[1]]), { color: palette[i % palette.length], weight: 3, opacity: 0.7, interactive: true });
    line.bindTooltip(`${esc(c.filename || c.hash.slice(0, 12))} (${esc(c.device)})` +
      (c.track_filled ? `<br>${c.track_filled} gap point${c.track_filled === 1 ? '' : 's'} from GPS breadcrumbs` : ''));
    trackLayer.addLayer(line);
  });
  // The devices' own GPS breadcrumbs: one dashed line per device and day.
  const crumbs = await getJSON('api/breadcrumbs').catch(() => []);
  for (const t of crumbs) {
    if (t.points.length < 2) continue;
    const line = L.polyline(t.points.map(p => [p[0], p[1]]), { color: '#495057', weight: 2.5, opacity: 0.75, dashArray: '6,5', interactive: true });
    line.bindTooltip(`GPS breadcrumbs ${esc(t.day)} (${esc(t.device)}), ${t.points.length} points`);
    trackLayer.addLayer(line);
  }
}

let dronesLoaded = false;
async function loadDrones() {
  if (dronesLoaded) return;
  dronesLoaded = true;
  const reps = await getJSON('api/remote-id').catch(() => []);
  for (const [mac, rs] of Object.entries(groupBy(reps, r => r.mac))) {
    droneLayer.addLayer(L.polyline(rs.map(r => [r.lat, r.lon]), { color: CATEGORY_COLORS.Drone, weight: 2, dashArray: '4,4' }));
    const l = rs[rs.length - 1];
    const m = L.circleMarker([l.lat, l.lon], { radius: 8, color: '#000', weight: 2, fillColor: CATEGORY_COLORS.Drone, fillOpacity: 0.9 });
    m.bindTooltip(`Drone ${esc(l.uas_id || mac)}<br>${l.alt_m !== undefined ? 'alt ' + l.alt_m + ' m, ' : ''}${esc(fmtTime(l.utc))}`);
    m.on('click', () => openDevice(mac));
    droneLayer.addLayer(m);
    if (l.operator_lat !== undefined) {
      const op = [l.operator_lat, l.operator_lon];
      droneLayer.addLayer(L.polyline([op, [l.lat, l.lon]], { color: '#000', weight: 1, dashArray: '2,6', interactive: false }));
      const om = L.circleMarker(op, { radius: 6, color: '#000', weight: 2, fillColor: '#fff', fillOpacity: 1 });
      om.bindTooltip(`Operator of ${esc(l.uas_id || mac)}${l.operator_id ? '<br>' + esc(l.operator_id) : ''}`);
      droneLayer.addLayer(om);
    }
  }
}

let eventLayerLoaded = false;
async function loadEventLayer() {
  if (eventLayerLoaded) return;
  eventLayerLoaded = true;
  const evs = eventsCache || await getJSON('api/events').catch(() => []);
  const sevColor = { alert: '#e03131', warn: '#f08c00', info: '#1971c2' };
  for (const e of evs) {
    if (e.lat === undefined || e.type === 'surveillance') continue;
    const m = L.circleMarker([e.lat, e.lon], { radius: 7, color: '#000', weight: 1.5, fillColor: sevColor[e.severity] || '#888', fillOpacity: 0.9 });
    const box = el(eventHtml(e));
    wirePeers(box);
    m.bindPopup(box);
    eventLayer.addLayer(m);
  }
}

async function loadCaptures() {
  const caps = await getJSON('api/captures').catch(() => []);
  $('captures').innerHTML = caps.length ? caps.map(c => {
    const s = c.stats || {};
    return `<div class="item" data-hash="${esc(c.hash)}"><b>${esc(c.filename || c.hash.slice(0, 12))}</b> <span class="muted">${esc(c.device)}</span><br>` +
      `<span class="muted">${(c.size_bytes / 1048576).toFixed(1)} MiB &middot; uploaded ${esc(fmtTime(c.uploaded_at))}</span><br>` +
      (c.error ? `<span class="sev-alert">${esc(c.error)}</span>` : c.analyzed_at ?
        `<span class="muted">${(s.packets || 0).toLocaleString()} packets &middot; ${s.devices || 0} devices (${s.aps || 0} APs, ${s.stations || 0} clients, ${s.ble_devices || 0} BLE) &middot; ${s.classified || 0} classified &middot; ${s.distance_km || 0} km` +
        (s.start ? ` &middot; ${esc(new Date(s.start).toLocaleString())}` : '') + '</span>' : '<span class="muted">analysis pending</span>') +
      '</div>';
  }).join('') : '<div class="empty">No captures uploaded yet.</div>';
  for (const it of $('captures').querySelectorAll('[data-hash]')) {
    it.addEventListener('click', async () => {
      if (!state.tracks) { $('layerTracks').checked = true; $('layerTracks').dispatchEvent(new Event('change')); }
      const all = await getJSON('api/captures?tracks=1').catch(() => []);
      const c = all.find(x => x.hash === it.dataset.hash);
      if (c && c.track && c.track.length) map.fitBounds(c.track.map(p => [p[0], p[1]]), { padding: [40, 40] });
    });
  }
}

// ---------- hotspots ----------
// Networks that passed a Hotspots connectivity check, grouped as on the
// device, with each BSSID's characterization, gateway probes and sightings.
const HS_COLORS = { green: '#2f9e44', yellow: '#e67700', cam: '#9c36b5' };
let hotspotData = null, hotspotIndex = {}, hotspotsLoaded = false;
const hsFilter = { q: '', status: ['green', 'yellow'] };

function hsKind(x) { return x.camera ? 'cam' : (x.status === 'green' ? 'green' : 'yellow'); }
function hsBadge(x) {
  const k = hsKind(x);
  return `<span class="hs-status hs-${k}" title="${k === 'green' ? 'Internet access' : k === 'cam' ? 'Limited; gateway camera hint' : 'Limited connectivity'}">${{ green: 'OK', yellow: 'LTD', cam: 'CAM' }[k]}</span>`;
}
function hsTitle(n) { return (n.ssid || '(no SSID)') + (n.networks > 1 ? ` #${n.number}` : ''); }
function ago(sec) {
  if (!sec) return '';
  const d = Date.now() / 1000 - sec;
  if (d < 3600) return Math.max(1, Math.round(d / 60)) + ' min ago';
  if (d < 86400 * 2) return Math.round(d / 3600) + ' h ago';
  return Math.round(d / 86400) + ' d ago';
}

async function loadHotspots(force) {
  if (hotspotData && !force) return hotspotData;
  hotspotData = await getJSON('api/hotspots').catch(() => ({ networks: [] }));
  hotspotIndex = {};
  for (const n of hotspotData.networks) for (const m of n.members) hotspotIndex[m.bssid] = { ssid: n.ssid, network: n.id };
  return hotspotData;
}

function hsMatches(n) {
  if (!hsFilter.status.includes(hsKind(n) === 'cam' ? 'yellow' : hsKind(n))) return false;
  if (!hsFilter.q) return true;
  const q = hsFilter.q.toLowerCase();
  return [n.ssid, n.gateway, n.gateway_mac, ...(n.public_ips || []), ...(n.colos || []), ...n.members.map(m => m.bssid)]
    .join(' ').toLowerCase().includes(q);
}

async function renderHotspotList() {
  const data = await loadHotspots();
  const box = $('hsStatus');
  if (!box.childElementCount) {
    for (const [v, t] of [['green', 'OK'], ['yellow', 'Limited']]) {
      const b = document.createElement('button');
      b.className = 'chip' + (hsFilter.status.includes(v) ? ' on' : '');
      b.textContent = t;
      b.addEventListener('click', () => { toggleIn(hsFilter.status, v, !hsFilter.status.includes(v)); b.classList.toggle('on'); renderHotspotList(); drawHotspotLayer(); });
      box.appendChild(b);
    }
  }
  const list = data.networks.filter(hsMatches);
  $('hotspots').innerHTML = list.length ? list.map(n =>
    `<div class="item" data-network="${esc(n.id)}"><div class="hs-row">${hsBadge(n)}<b>${esc(hsTitle(n))}</b>` +
    `<span class="muted">${n.members.length} BSSID${n.members.length === 1 ? '' : 's'}</span></div>` +
    `<span class="muted">${esc(n.auth)}${n.gateway ? ' &middot; gw ' + esc(n.gateway) : ''}${(n.public_ips || []).length ? ' &middot; ' + esc(n.public_ips.join(', ')) : ''}` +
    ` &middot; ${n.successes} check${n.successes === 1 ? '' : 's'}${n.last_seen ? ' &middot; ' + esc(ago(n.last_seen)) : ''}${n.lat === undefined ? ' &middot; not located' : ''}</span></div>`).join('') :
    `<div class="empty">${data.networks.length ? 'No network matches.' : 'No Hotspots data uploaded yet.'}</div>`;
  for (const it of $('hotspots').querySelectorAll('[data-network]')) it.addEventListener('click', () => openNetwork(it.dataset.network));
  $('hsUnchecked').textContent = data.unchecked_bssids ?
    `${data.unchecked_bssids.toLocaleString()} more access points were sighted by Hotspots but never checked (${data.unchecked_sightings.toLocaleString()} sightings).` : '';
}

const hotspotLayer = L.layerGroup();
async function drawHotspotLayer() {
  const data = await loadHotspots();
  hotspotLayer.clearLayers();
  for (const n of data.networks) {
    if (n.lat === undefined || !hsMatches(n)) continue;
    const m = L.circleMarker([n.lat, n.lon], { radius: 7, color: HS_COLORS[hsKind(n)], weight: 3, fillColor: '#fff', fillOpacity: 0.95, bubblingMouseEvents: false });
    m.bindTooltip(`${hsBadge(n)} <b>${esc(hsTitle(n))}</b><br>${n.members.length} BSSID${n.members.length === 1 ? '' : 's'} &middot; ${esc(n.auth)}`);
    m.on('click', () => openNetwork(n.id));
    hotspotLayer.addLayer(m);
  }
}

function hsDetailStart(kind, key, title) {
  $('detail').hidden = false;
  delete $('detail').dataset.mac;
  $('detail').dataset.hotspot = kind + ':' + key;
  $('detailTitle').textContent = title;
}

async function openNetwork(id, fit) {
  const data = await loadHotspots();
  const n = data.networks.find(x => x.id === id);
  if (!n) return;
  hsDetailStart('network', id, hsTitle(n));
  let html = `<p>${hsBadge(n)} ${esc({ green: 'Internet access confirmed', yellow: 'Limited connectivity', cam: 'Limited; gateway camera hint' }[hsKind(n)])}</p>`;
  html += kv([
    ['Security', esc(n.auth)],
    ['Network', n.networks > 1 ? esc(`${n.number} of ${n.networks} with this name and security, told apart by conflicting gateway evidence`) : ''],
    ['Gateway', esc([n.gateway, n.netmask && '/ ' + n.netmask].filter(Boolean).join(' '))],
    ['Gateway MAC', n.gateway_mac ? `<span class="mac">${esc(n.gateway_mac)}</span>` : ''],
    ['Public IP', esc((n.public_ips || []).join(', '))],
    ['Colo', esc((n.colos || []).join(', '))],
    ['Checks passed', esc(n.successes)],
    ['Internet OK', (() => { const g = Math.max(0, ...n.members.map(m => m.last_green || 0)); return g ? esc(`${fmtTime(g)} (${ago(g)})`) : 'never confirmed'; })()],
    ['Last seen', n.last_seen ? esc(`${fmtTime(n.last_seen)} (${ago(n.last_seen)})`) : ''],
  ]);
  html += `<h4>Access points (${n.members.length})</h4><table class="members"><tr><th>BSSID</th><th></th><th>Best</th><th>Ch</th><th>Seen</th><th>Last</th></tr>` +
    n.members.map(m => `<tr data-bssid="${esc(m.bssid)}"><td class="mac">${esc(m.bssid)}</td><td>${hsBadge(m)}</td>` +
      `<td>${m.best_rssi ?? '--'}</td><td>${m.channel ?? ''}</td><td>${m.samples}${m.probes ? ' &middot; ' + m.probes + ' probe' + (m.probes === 1 ? '' : 's') : ''}</td>` +
      `<td>${esc(ago(m.last_seen))}</td></tr>`).join('') + '</table>' +
    '<p class="note">Seen = located sightings; probes = saved gateway HTTP probes. Select an access point for its details.</p>';
  $('detailBody').innerHTML = html;
  $('detailBody').scrollTop = 0;
  for (const tr of $('detailBody').querySelectorAll('tr[data-bssid]')) tr.addEventListener('click', () => openHotspot(tr.dataset.bssid));
  obsLayer.clearLayers();
  const bounds = [];
  for (const m of n.members) {
    if (m.lat === undefined) continue;
    if (n.lat !== undefined) obsLayer.addLayer(L.polyline([[n.lat, n.lon], [m.lat, m.lon]], { color: HS_COLORS[hsKind(n)], weight: 1.5, opacity: 0.7, interactive: false }));
    const dot = L.circleMarker([m.lat, m.lon], { radius: 5, weight: 1.5, color: '#000', fillColor: HS_COLORS[hsKind(m)], fillOpacity: 0.9, bubblingMouseEvents: false });
    dot.bindTooltip(`<span class="mac">${esc(m.bssid)}</span><br>best ${m.best_rssi ?? '--'} dBm`);
    dot.on('click', () => openHotspot(m.bssid));
    obsLayer.addLayer(dot);
    bounds.push([m.lat, m.lon]);
  }
  if (fit !== false && bounds.length) map.fitBounds(bounds, { padding: [80, 80], maxZoom: 18 });
}

async function openHotspot(bssid) {
  hsDetailStart('bssid', bssid, bssid);
  $('detailBody').innerHTML = '<p class="muted">Loading&hellip;</p>';
  let d;
  try { d = await getJSON('api/hotspot?bssid=' + encodeURIComponent(bssid)); } catch (e) {
    $('detailBody').innerHTML = `<p class="sev-alert">${esc(e.message)}</p>`; return;
  }
  if ($('detail').dataset.hotspot !== 'bssid:' + bssid) return; // superseded
  const b = d.bssid, n = d.network, id = b.latest || {};
  $('detailTitle').textContent = b.ssid || bssid;
  let html = n ? `<a class="peer" id="hsBack">&larr; ${esc(hsTitle(n))} (${n.members.length} access point${n.members.length === 1 ? '' : 's'})</a>` : '';
  html += kv([
    ['BSSID', `<span class="mac">${esc(b.bssid)}</span>`],
    ['Status', b.latest ? hsBadge(b) + ' ' + esc(`${b.successes} check${b.successes === 1 ? '' : 's'} passed`) : 'Sighted only, never checked'],
    ['Internet OK', b.latest ? (b.last_green ? esc(`${fmtTime(b.last_green)} (${ago(b.last_green)})`) : 'never confirmed') : ''],
    ['Security', esc(b.auth || '')],
    ['Channel', esc(b.channel ?? '')],
    ['Gateway', esc([id.gateway, id.netmask && '/ ' + id.netmask].filter(Boolean).join(' '))],
    ['Gateway MAC', id.gateway_mac ? peerLink(id.gateway_mac) : ''],
    ['DNS', esc((id.dns || []).join(', '))],
    ['Public IP', esc(id.public_ip || '')],
    ['Colo', esc(id.colo || '')],
    ['Camera hint', id.camera_evidence ? esc(`evidence ${id.camera_evidence} (a hint about the gateway, not proof)`) : ''],
    ['NTP', id.ntp_epoch ? esc(`${fmtTime(id.ntp_epoch)}${id.ntp_delta_s !== undefined ? `, ${id.ntp_delta_s > 0 ? '+' : ''}${id.ntp_delta_s} s from device` : ''}`) : ''],
    ['First seen', b.first_seen ? esc(fmtTime(b.first_seen)) : ''],
    ['Last seen', b.last_seen ? esc(`${fmtTime(b.last_seen)} (${ago(b.last_seen)})`) : ''],
    ['Devices', esc((b.devices || []).join(', '))],
    ['Surveillance view', peerLink(b.bssid, 'open device')],
  ]);
  if ((b.identities || []).length > 1) {
    html += `<h4>Network identities (${b.identities.length})</h4><p class="note">This access point answered with different network settings over time; each is kept, as on the device.</p>` +
      '<table class="members"><tr><th>When</th><th>Gateway</th><th>Gateway MAC</th><th>Public IP</th><th>Checks</th></tr>' +
      b.identities.map(x => `<tr><td>${esc(fmtTime(x.utc))}</td><td>${esc(x.gateway || '')}</td><td class="mac">${esc(x.gateway_mac || '')}</td>` +
        `<td>${esc(x.public_ip || '')}</td><td>${x.successes}</td></tr>`).join('') + '</table>';
  }
  if ((b.gateway_probes || []).length) {
    html += `<h4>Gateway probes (${b.gateway_probes.length})</h4><p class="note">The device's HTTP HEAD request to the DHCP gateway, as parsed headers. Headers are stored unredacted.</p>` +
      b.gateway_probes.map(p => `<details class="probe"><summary>${esc(p.status || 'no response')}${p.server ? ' &middot; ' + esc(p.server) : ''} <span class="muted">${esc(fmtTime(p.utc))}</span></summary>` +
        `<pre>${esc(p.text)}</pre></details>`).join('');
  }
  const locs = b.locations || [];
  html += `<h4>Observations (${locs.length})</h4>` + rssiScale(locs.map(o => o.rssi)) +
    '<p class="note">Each dot is where the device heard this access point: history samples taken on movement, and Hotspots sightings.</p>';
  if (locs.length) {
    html += '<table class="facts"><tr><th>Time</th><th>RSSI</th><th>Ch</th><th>Source</th></tr>' + locs.slice(0, 60).map(o =>
      `<tr><td>${esc(fmtTime(o.utc))}</td><td>${o.rssi ?? '--'}</td><td>${o.channel ?? ''}</td><td>${esc(o.source)}</td></tr>`).join('') +
      (locs.length > 60 ? `<tr><td colspan="4" class="muted">${locs.length - 60} older not listed (all are on the map)</td></tr>` : '') + '</table>';
  }
  $('detailBody').innerHTML = html;
  $('detailBody').scrollTop = 0;
  wirePeers($('detailBody'));
  if (n) $('hsBack').addEventListener('click', () => openNetwork(n.id, false));
  obsLayer.clearLayers();
  const bounds = [];
  for (const o of locs) {
    const m = L.circleMarker([o.lat, o.lon], { radius: 4, weight: 0, fillColor: rssiColor(o.rssi), fillOpacity: 0.9 });
    m.bindTooltip(`${esc(fmtTime(o.utc))}<br>RSSI ${o.rssi ?? '--'} dBm${o.channel ? ' &middot; ch ' + o.channel : ''}<br>${esc(o.source)} &middot; ${esc(o.device)}`);
    obsLayer.addLayer(m);
    bounds.push([o.lat, o.lon]);
  }
  if (b.lat !== undefined) {
    obsLayer.addLayer(L.circleMarker([b.lat, b.lon], { radius: 6, color: HS_COLORS[hsKind(b)], weight: 3, fillColor: '#fff', fillOpacity: 1, interactive: false }));
    bounds.push([b.lat, b.lon]);
  }
  if (bounds.length) map.fitBounds(bounds, { padding: [60, 60], maxZoom: 18 });
}

function wireHotspotLinks(root) {
  for (const a of root.querySelectorAll('[data-hotspot]')) {
    a.addEventListener('click', (e) => { e.preventDefault(); openHotspot(a.dataset.hotspot); });
  }
}

$('hsSearch').addEventListener('input', debounce(() => { hsFilter.q = $('hsSearch').value.trim(); renderHotspotList(); drawHotspotLayer(); }, 200));

// ---------- LoRa ----------
// Meshtastic nodes and LoRaWAN devices heard by the devices' 915 MHz
// scanner. A Meshtastic node that reported its own position is drawn
// there (solid); anything else sits at the signal-weighted centroid of
// where receivers heard it (dashed, with its footprint circle). Every
// string here came over the air from a stranger's radio: always esc().
const LORA_COLORS = { meshtastic: '#0c8599', lorawan: '#d9480f' };
const loraLayer = L.layerGroup();
const loraObsLayer = L.layerGroup().addTo(map);
let loraSeq = 0;

function loraName(n) {
  if (n.protocol === 'lorawan') return (n.key.includes(':eui:') ? 'DevEUI ' : 'DevAddr ') + n.id;
  if (n.long_name) return n.long_name + (n.short_name ? ` (${n.short_name})` : '');
  return n.short_name || n.id;
}
function loraHops(n) {
  if (n.min_hops === undefined) return '--';
  const f = h => h === 0 ? 'direct' : h + ' hop' + (h === 1 ? '' : 's');
  return n.last_hops !== undefined && n.last_hops !== n.min_hops ? `${f(n.last_hops)} (best ${f(n.min_hops)})` : f(n.min_hops);
}
function loraPopup(n) {
  const rows = [
    ['Protocol', n.protocol === 'lorawan' ? 'LoRaWAN' + (n.mtype ? ' ' + n.mtype : '') : 'Meshtastic'],
    ['ID', n.id],
    ['Hardware', n.hw_model || '--'],
  ];
  if (n.role) rows.push(['Role', n.role]);
  if (n.protocol === 'meshtastic') rows.push(['Hops', loraHops(n)]);
  rows.push(['Last heard', fmtTime(n.last_heard) + (n.last_heard ? ` (${ago(n.last_heard)})` : '')],
    ['Packets', Number(n.packets).toLocaleString()],
    ['Best RSSI', n.best_rssi !== undefined ? n.best_rssi + ' dBm' : '--']);
  if (n.battery !== undefined) rows.push(['Battery', Math.round(n.battery) + '%' + (n.voltage !== undefined ? ` (${n.voltage.toFixed(2)} V)` : '')]);
  if (n.last_port) rows.push(['Last packet', n.last_port]);
  const where = n.placement === 'reported'
    ? `Its own position report, ${esc(fmtTime(n.pos_utc))}${n.precision_bits ? ` (precision ${esc(n.precision_bits)} bits)` : ''}.`
    : `Estimated from ${n.observers.length} receiver position${n.observers.length === 1 ? '' : 's'}; not a verified location.`;
  return `<b>${esc(loraName(n))}</b><table class="lora-pop">` +
    rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('') +
    `</table><span class="muted">${where}</span>`;
}
function showLoraObservers(n) {
  loraObsLayer.clearLayers();
  for (const o of n.observers) {
    loraObsLayer.addLayer(L.polyline([[n.lat, n.lon], [o.lat, o.lon]], { color: LORA_COLORS[n.protocol], weight: 1, opacity: 0.6, dashArray: '3,5', interactive: false }));
    loraObsLayer.addLayer(L.circleMarker([o.lat, o.lon], { radius: 4, color: '#000', weight: 1, fillColor: rssiColor(o.best_rssi), fillOpacity: 0.9 })
      .bindTooltip(`Heard here: ${o.packets} packet${o.packets === 1 ? '' : 's'}${o.best_rssi !== undefined ? ', best ' + esc(o.best_rssi) + ' dBm' : ''}<br>${esc(fmtTime(o.last_heard))}`));
  }
}
function rssiColor(r) {
  if (r === undefined) return '#adb5bd';
  const t = Math.max(0, Math.min(1, (r + 130) / 70)); // LoRa: -130 dBm faint .. -60 strong
  return `hsl(${Math.round(t * 120)}, 75%, 45%)`;
}

async function drawLoraLayer() {
  const seq = ++loraSeq;
  const data = await getJSON('api/lora').catch(() => ({ nodes: [] }));
  if (seq !== loraSeq) return; // superseded
  loraLayer.clearLayers();
  loraObsLayer.clearLayers();
  for (const n of data.nodes) {
    if (n.lat === undefined) continue;
    const color = LORA_COLORS[n.protocol] || '#495057';
    const estimated = n.placement !== 'reported';
    if (estimated && n.radius_meters) {
      loraLayer.addLayer(L.circle([n.lat, n.lon], { radius: n.radius_meters, color, weight: 1, dashArray: '4,4', fillOpacity: 0.04, interactive: false }));
    }
    const m = L.circleMarker([n.lat, n.lon], { radius: 7, color, weight: 3, dashArray: estimated ? '3,3' : null,
      fillColor: estimated ? '#fff' : color, fillOpacity: 0.9, bubblingMouseEvents: false });
    m.bindTooltip(`<b>${esc(loraName(n))}</b><br>${esc(n.protocol)} &middot; ${esc(n.packets)} packet${n.packets === 1 ? '' : 's'}`);
    m.bindPopup(() => loraPopup(n), { maxWidth: 320 });
    m.on('popupopen', () => showLoraObservers(n));
    m.on('popupclose', () => loraObsLayer.clearLayers());
    loraLayer.addLayer(m);
  }
}

// ---------- tabs and panel ----------
for (const t of document.querySelectorAll('.tab')) {
  t.addEventListener('click', () => {
    for (const x of document.querySelectorAll('.tab')) x.classList.toggle('active', x === t);
    for (const b of document.querySelectorAll('.tab-body')) b.hidden = b.id !== 'tab-' + t.dataset.tab;
    if (t.dataset.tab === 'alerts') loadAlerts();
    if (t.dataset.tab === 'captures') loadCaptures();
    if (t.dataset.tab === 'hotspots') renderHotspotList();
  });
}
$('collapse').addEventListener('click', () => { $('sidebar').hidden = true; $('expand').hidden = false; });
$('expand').addEventListener('click', () => { $('sidebar').hidden = false; $('expand').hidden = true; });

// ---------- boot ----------
// "#lat,lon" (as the admin log viewer links) centers the map there.
const hashView = /^#(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)$/.exec(location.hash);
if (hashView) {
  const at = [Number(hashView[1]), Number(hashView[2])];
  map.setView(at, 18);
  L.circleMarker(at, { radius: 9, color: '#000', weight: 2, fill: false, interactive: false }).addTo(map);
}
loadHotspots().catch(() => {});
buildFilterUI();
const viewChanged = debounce(updateView, 150);
map.on('moveend', viewChanged);
async function start() {
  await loadRegions();
  if (regions.bounds && !savedView && !hashView) {
    const [south, west, north, east] = regions.bounds;
    map.fitBounds([[south, west], [north, east]], { padding: [30, 30] });
  }
  updateView();
  runSearch();
  // Prime the alert badge without opening the tab.
  getJSON('api/followers').then(f => {
    const n = f.length;
    if (n) { $('alertBadge').textContent = n; $('alertBadge').hidden = false; }
  }).catch(() => {});
}
start().catch(err => {
  console.error('failed to load the map', err);
  $('loadStatus').textContent = 'The map could not be loaded. Reload the page to try again.';
  $('loadStatus').hidden = false;
});

// ---------- live updates (Server-Sent Events from api/live) ----------
const activity = $('activity');
const jobs = {};          // capture hash -> toast element
let lastEventId = 0;
let wasOffline = false;
let refreshTimer = null, lastRefresh = 0;

function setLive(on) {
  const s = $('liveStatus');
  s.className = 'live ' + (on ? 'on' : 'off');
  s.textContent = on ? '● live' : '○ offline';
  s.title = on ? 'Receiving server events' : 'Reconnecting to the server…';
}

function toast(kind, html, opts) {
  opts = opts || {};
  const t = document.createElement('div');
  t.className = 'toast ' + kind;
  t.innerHTML = `<button class="x" aria-label="Dismiss">&times;</button><div class="msg">${html}</div>` +
    (opts.progress ? '<div class="bar"><i></i></div>' : '');
  t.querySelector('.x').addEventListener('click', (e) => { e.stopPropagation(); t.remove(); });
  if (opts.onClick) { t.classList.add('click'); t.addEventListener('click', opts.onClick); }
  activity.prepend(t);
  // Keep the feed short: drop the oldest finished notices first.
  const all = [...activity.children];
  for (const old of all.slice(7).reverse()) if (!old.classList.contains('busy')) old.remove();
  if (opts.ttl) expire(t, opts.ttl);
  return t;
}

// How long each kind of notice stays up. Alerts also remain in the Alerts
// tab after their notice goes.
const TTL = { info: 10000, done: 20000, alert: 30000, failed: 60000 };

// expire removes a notice after ms, showing the time left as a bar that
// shrinks along its bottom edge. Hovering pauses it (see map.css), and the
// CSS animation, not a timer, does the counting, so a paused or hidden
// page never loses a notice it has not shown yet.
function expire(t, ms) {
  let bar = t.querySelector('.ttl');
  if (bar) bar.remove();
  bar = document.createElement('div');
  bar.className = 'ttl';
  bar.title = 'Closes on its own; hover to keep it open';
  const i = document.createElement('i');
  i.style.animationDuration = ms + 'ms';
  i.addEventListener('animationend', () => t.remove());
  bar.appendChild(i);
  t.appendChild(bar);
}

function jobToast(hash, name) {
  let t = jobs[hash];
  if (!t || !t.isConnected) {
    t = toast('job busy', '', { progress: true, onClick: () => showTab('captures') });
    jobs[hash] = t;
  }
  t.dataset.name = name || t.dataset.name || hash.slice(0, 12);
  return t;
}

function setJob(t, text, frac) {
  t.querySelector('.msg').innerHTML = `<b>${esc(t.dataset.name)}</b><br><span class="muted">${esc(text)}</span>`;
  const bar = t.querySelector('.bar i');
  if (bar && frac !== undefined) bar.style.width = Math.round(Math.max(0, Math.min(1, frac)) * 100) + '%';
}

function bumpBadge() {
  const b = $('alertBadge');
  b.textContent = String((Number(b.textContent) || 0) + 1);
  b.hidden = false;
}

// Coalesce bursts of changes into one refresh, at most every few seconds.
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  const wait = Math.max(1500, 5000 - (Date.now() - lastRefresh));
  refreshTimer = setTimeout(refreshAll, wait);
}

async function refreshAll() {
  lastRefresh = Date.now();
  try {
    // Only the chunks whose version changed are fetched again.
    await loadRegions();
    updateView();
    runSearch(true);
  } catch (e) { console.error('refresh points', e); }
  const mac = $('detail').dataset.mac;
  if (mac && !$('detail').hidden) {
    getJSON('api/device?mac=' + encodeURIComponent(mac))
      .then(d => { if ($('detail').dataset.mac === mac) renderDetail(d, false); }).catch(() => {});
  }
  followersCache = eventsCache = null;
  await loadHotspots(true);
  const tab = document.querySelector('.tab.active').dataset.tab;
  if (tab === 'alerts') loadAlerts();
  if (tab === 'captures') loadCaptures();
  if (tab === 'hotspots') renderHotspotList();
  if (state.hotspots) drawHotspotLayer();
  if (state.lora) drawLoraLayer();
  for (const [layer, key, reset, loader] of [[trackLayer, 'tracks', () => { tracksLoaded = false; }, loadTracks],
    [droneLayer, 'drones', () => { dronesLoaded = false; }, loadDrones],
    [eventLayer, 'events', () => { eventLayerLoaded = false; }, loadEventLayer]]) {
    layer.clearLayers(); reset();
    if (state[key]) loader();
  }
}

function showTab(name) {
  const t = document.querySelector(`.tab[data-tab="${name}"]`);
  if (t) t.click();
}

function fmtBytes(n) { return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MiB' : Math.round(n / 1024) + ' KiB'; }

const STAGE_TEXT = { parsing: 'Reading packets', storing: 'Storing results', 'estimating positions': 'Estimating positions', 'summarizing devices': 'Merging device history' };

function connectLive() {
  if (!window.EventSource) return;
  const es = new EventSource('api/live');
  es.onopen = () => {
    setLive(true);
    if (wasOffline) scheduleRefresh(); // events missed while the server was unreachable
    wasOffline = false;
  };
  es.onerror = () => { setLive(false); wasOffline = true; };
  const on = (type, fn) => es.addEventListener(type, (e) => {
    const id = Number(e.lastEventId) || 0;
    // A gap means the server dropped events for us; a smaller ID means it restarted.
    if (lastEventId && (id > lastEventId + 1 || id <= lastEventId)) scheduleRefresh();
    lastEventId = id;
    let d;
    try { d = JSON.parse(e.data); } catch (err) { return; }
    fn(d);
  });

  on('upload', d => {
    setJob(jobToast(d.hash, d.filename), `Uploaded by ${d.device} (${fmtBytes(d.size_bytes)}), queued for analysis`, 0);
  });
  on('analysis_started', d => {
    setJob(jobToast(d.hash, d.filename), 'Analysis started', 0);
  });
  on('analysis_progress', d => {
    const t = jobToast(d.hash);
    const pct = d.stage === 'parsing' && d.total ? ` ${Math.round(100 * d.done / d.total)}%` :
      (d.total > 1 ? ` ${d.done.toLocaleString()} / ${d.total.toLocaleString()}` : '');
    setJob(t, `${STAGE_TEXT[d.stage] || d.stage}${pct}`, d.fraction);
  });
  on('analysis_done', d => {
    const t = jobToast(d.hash, d.filename);
    t.classList.remove('busy');
    const extra = [];
    if (d.newly_classified) extra.push(`${d.newly_classified} newly classified`);
    if (d.newly_following) extra.push(`${d.newly_following} newly travelling with you`);
    setJob(t, `${d.reanalysis ? 'Reanalyzed' : 'Analyzed'} in ${d.seconds} s: ${d.packets.toLocaleString()} packets, ${d.devices.toLocaleString()} devices ` +
      `(${d.aps} APs, ${d.stations} clients, ${d.ble_devices} BLE), ${d.classified} classified` +
      (extra.length ? ' · ' + extra.join(', ') : ''), 1);
    expire(t, TTL.done);
    delete jobs[d.hash];
  });
  on('analysis_failed', d => {
    const t = jobToast(d.hash);
    t.classList.remove('busy');
    t.classList.add('alert');
    setJob(t, 'Analysis failed: ' + d.error);
    expire(t, TTL.failed);
    delete jobs[d.hash];
  });
  on('records', d => {
    toast('info', `<b>${d.accepted} record${d.accepted === 1 ? '' : 's'}</b> from ${esc(d.device)}` +
      (d.classified ? ` <span class="sev-alert">${d.classified} classified</span>` : ''), { ttl: TTL.info });
  });
  on('alert', d => {
    bumpBadge();
    if (d.device) {
      const c = d.device;
      const what = d.type === 'following'
        ? `<span class="sev-warn">Travelling with you</span> ${esc(c.class || c.name || c.vendor || c.kind)}<br><span class="muted">${esc(c.follow_reason || '')}</span>`
        : `<span class="sev-alert">${esc(c.class)}</span> ${esc(c.brand || '')} &middot; score ${c.score}`;
      toast(d.type === 'following' ? 'warn' : 'alert', `${what}<br><span class="mac">${esc(c.mac)}</span>`,
        { onClick: () => openDevice(c.mac), ttl: TTL.alert });
    } else if (d.event) {
      const e = d.event;
      const box = eventHtml({ type: e.type, severity: e.severity, mac: e.mac, peer: e.peer, details: e.details,
        utc: e.time ? Math.floor(Date.parse(e.time) / 1000) : null });
      toast(e.severity === 'alert' ? 'alert' : 'warn', box, {
        onClick: () => { if (e.mac) openDevice(e.mac); else if (e.lat !== undefined) map.setView([e.lat, e.lon], 17); },
        ttl: TTL.alert,
      });
    }
  });
  on('data_changed', () => scheduleRefresh());
}
connectLive();
