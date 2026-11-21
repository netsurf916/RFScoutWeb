// Hue encodes the surveillance category (from RFScout's
// data/surveillance_signatures.csv categories, as of RFScout main);
// an unclassified BSSID uses the baseline blue. Fill opacity separately
// encodes signal strength (best RSSI observed), so the two dimensions
// don't compete for the same color channel.
const CATEGORY_COLORS = {
  'Camera / doorbell': '#e03131',
  'ALPR':              '#f08c00',
  'Body camera':       '#f59f00',
  'Drone':             '#0c8599',
  'Smart glasses':     '#9c36b5',
  'Acoustic sensor':   '#795548',
  'Tracker':           '#e64980',
};
const UNCLASSIFIED_COLOR = '#1971c2';
const RSSI_MIN = -95, RSSI_MAX = -30;

function categoryColor(classification) {
  return CATEGORY_COLORS[classification] || UNCLASSIFIED_COLOR;
}
function strengthOpacity(rssi) {
  if (rssi === null || rssi === undefined) return 0.2;
  const t = Math.max(0, Math.min(1, (rssi - RSSI_MIN) / (RSSI_MAX - RSSI_MIN)));
  return 0.2 + t * 0.65;
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

const map = L.map('map').setView([0, 0], 2);
L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
  maxZoom: 19,
  attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
}).addTo(map);

let showRangeCircles = true;
try {
  const saved = localStorage.getItem('rfscout_showRangeCircles');
  if (saved !== null) showRangeCircles = saved === 'true';
} catch (e) { /* ignore: private browsing, blocked storage, etc. */ }

const ToggleControl = L.Control.extend({
  options: { position: 'topright' },
  onAdd: function () {
    const div = L.DomUtil.create('div', 'rfscout-panel rfscout-toggle');
    div.innerHTML = '<label><input type="checkbox" id="toggleRangeCircles"' +
      (showRangeCircles ? ' checked' : '') + '> Show range circles</label>';
    L.DomEvent.disableClickPropagation(div);
    return div;
  }
});
map.addControl(new ToggleControl());
document.getElementById('toggleRangeCircles').addEventListener('change', function (e) {
  showRangeCircles = e.target.checked;
  try { localStorage.setItem('rfscout_showRangeCircles', String(showRangeCircles)); } catch (err) {}
  render();
});

let currentPoints = [];
const layerGroup = L.layerGroup().addTo(map);
const popup = L.popup({ maxWidth: 280 });

function pointLabel(p) {
  return p.ssid ? `${esc(p.ssid)} (${esc(p.bssid)})` : esc(p.bssid);
}

function pointDetailHtml(p) {
  const flagged = !!p.classification;
  return `<strong>${pointLabel(p)}</strong><br>` +
    (flagged ? `<b>${esc(p.classification)}</b><br>` : 'Unclassified<br>') +
    `Observations: ${p.observations}<br>` +
    `Best RSSI: ${p.best_rssi ?? '--'} dBm<br>` +
    `Last seen: ${esc(new Date(p.last_seen).toLocaleString())}<br>` +
    `Estimate: ${esc(p.method || 'centroid')}, &plusmn;${Math.round(p.radius_meters)} m<br>` +
    `<span style="font-size:11px;color:#555">Receiver-position estimate, not a verified transmitter location.</span>`;
}

function pickerHtml(points) {
  const rows = points.map((p, i) => {
    const color = categoryColor(p.classification);
    return `<a class="picker-row" href="#" data-pick="${i}">` +
      `<span class="picker-swatch" style="background:${color}"></span>${pointLabel(p)}` +
      (p.classification ? ` &mdash; ${esc(p.classification)}` : '') +
      `</a>`;
  }).join('');
  return `<strong>${points.length} overlapping BSSIDs here</strong><br>${rows}`;
}

function openPicker(latlng, points) {
  if (points.length === 1) {
    popup.setLatLng(latlng).setContent(pointDetailHtml(points[0])).openOn(map);
    return;
  }
  popup.setLatLng(latlng).setContent(pickerElement(points)).openOn(map);
}

// Popup content is built as DOM elements with real event listeners, not
// inline onclick attributes, so the page's Content-Security-Policy can
// forbid inline script entirely. Each listener stops propagation: it
// replaces the popup content, which detaches the clicked element, and
// Leaflet would then no longer recognize the click as inside the popup
// and would close it as an ordinary map click.
function htmlElement(html) {
  const div = document.createElement('div');
  div.innerHTML = html;
  return div;
}

function pickerElement(points) {
  const el = htmlElement(pickerHtml(points));
  for (const a of el.querySelectorAll('[data-pick]')) {
    a.addEventListener('click', (e) => {
      L.DomEvent.stop(e);
      popup.setContent(detailWithBackElement(points, Number(a.dataset.pick)));
    });
  }
  return el;
}

function detailWithBackElement(points, i) {
  const el = htmlElement(
    pointDetailHtml(points[i]) +
    `<a class="back-link" href="#">&larr; back to ${points.length} overlapping</a>`
  );
  el.querySelector('.back-link').addEventListener('click', (e) => {
    L.DomEvent.stop(e);
    popup.setContent(pickerElement(points));
  });
  return el;
}

// Approximate meters -> screen pixels at the current zoom, for hit-testing
// a circle's real-world radius (same flat-earth approximation the server
// uses for its own small-area projection).
function metersToPixels(center, meters) {
  const metersPerDegLon = 111320 * Math.cos(center[0] * Math.PI / 180);
  const p1 = map.latLngToContainerPoint(center);
  const p2 = map.latLngToContainerPoint([center[0], center[1] + meters / metersPerDegLon]);
  return Math.hypot(p2.x - p1.x, p2.y - p1.y);
}

// Markers are drawn non-interactive (see render()) specifically so this
// handler - not Leaflet's per-shape z-order dispatch - decides what was
// clicked. That's what lets an occluded circle still be reachable: we
// test every point against the click, not just whichever shape happened
// to be on top.
map.on('click', function (e) {
  const clickPx = e.containerPoint;
  const matches = [];
  for (const p of currentPoints) {
    const center = [p.center_lat, p.center_lon];
    const centerPx = map.latLngToContainerPoint(center);
    const hitRadiusPx = showRangeCircles
      ? Math.max(metersToPixels(center, p.radius_meters || 0), 8)
      : 9;
    if (Math.hypot(clickPx.x - centerPx.x, clickPx.y - centerPx.y) <= hitRadiusPx) {
      matches.push(p);
    }
  }
  if (!matches.length) return;
  matches.sort((a, b) =>
    Math.hypot(map.latLngToContainerPoint([a.center_lat, a.center_lon]).x - clickPx.x,
               map.latLngToContainerPoint([a.center_lat, a.center_lon]).y - clickPx.y) -
    Math.hypot(map.latLngToContainerPoint([b.center_lat, b.center_lon]).x - clickPx.x,
               map.latLngToContainerPoint([b.center_lat, b.center_lon]).y - clickPx.y)
  );
  openPicker(e.latlng, matches);
});

function render() {
  layerGroup.clearLayers();
  for (const p of currentPoints) {
    const color = categoryColor(p.classification);
    const opacity = strengthOpacity(p.best_rssi);
    const noData = p.best_rssi === null || p.best_rssi === undefined;
    const style = {
      interactive: false, // see the map click handler above
      color: '#222', weight: 1.2,
      fillColor: color, fillOpacity: opacity,
      dashArray: noData ? '3,3' : null,
    };
    const layer = showRangeCircles
      ? L.circle([p.center_lat, p.center_lon], Object.assign({}, style, { radius: Math.max(p.radius_meters || 0, 3) }))
      : L.circleMarker([p.center_lat, p.center_lon], Object.assign({}, style, { radius: 7 }));
    layerGroup.addLayer(layer);
  }
}

function renderLegend() {
  const rows = Object.entries(CATEGORY_COLORS).map(([label, color]) =>
    `<div class="row"><span class="swatch" style="background:${color}"></span>${esc(label)}</div>`
  ).join('');
  document.getElementById('legend').innerHTML =
    `<div class="row"><span class="swatch" style="background:${UNCLASSIFIED_COLOR}"></span>Unclassified</div>` +
    rows +
    `<div class="note">Opacity = signal strength (dashed border = no RSSI data).<br>` +
    `Click overlapping circles for a picker.</div>`;
}

renderLegend();
fetch('api/bssids')
  .then(r => r.json())
  .then(points => {
    currentPoints = points;
    render();
    if (points.length) {
      map.fitBounds(points.map(p => [p.center_lat, p.center_lon]), { padding: [30, 30] });
    }
  })
  .catch(err => console.error('failed to load points', err));
