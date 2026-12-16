// Package mapviz serves the Leaflet map viewer and its read-only data API.
package mapviz

import (
	"compress/gzip"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strings"

	"github.com/netsurf916/RFScoutWeb/internal/analysis"
	"github.com/netsurf916/RFScoutWeb/internal/live"
	"github.com/netsurf916/RFScoutWeb/internal/store"
)

//go:embed static
var staticFS embed.FS

// Handler serves the map viewer.
type Handler struct {
	Store *store.Store
	Live  *live.Broker // optional live event stream
}

func New(s *store.Store) *Handler {
	return &Handler{Store: s}
}

// Register mounts the map viewer under prefix (which may be "" to serve
// from the root). The same prefix must be passed to ingest.Register and
// admin.Register. The embedded page itself fetches "api/bssids" as a
// relative URL, so it works under any prefix without changes.
func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		// Only fails if the embed above is malformed, which would also
		// fail at build time; this is defensive, not reachable in
		// practice.
		panic(err)
	}
	mapRoot := prefix + "/map/"
	mux.Handle("GET "+mapRoot, withPageHeaders(http.StripPrefix(mapRoot, http.FileServerFS(sub))))
	mux.HandleFunc("GET "+mapRoot+"api/bssids", h.handleBSSIDs)
	mux.HandleFunc("GET "+mapRoot+"api/regions", h.handleRegions)
	mux.HandleFunc("GET "+mapRoot+"api/points", h.handlePoints)
	mux.HandleFunc("GET "+mapRoot+"api/search", h.handleSearch)
	mux.HandleFunc("GET "+mapRoot+"api/associations", h.handleAssociations)
	mux.HandleFunc("GET "+mapRoot+"api/device", h.handleDevice)
	mux.HandleFunc("GET "+mapRoot+"api/events", h.handleEvents)
	mux.HandleFunc("GET "+mapRoot+"api/remote-id", h.handleRemoteID)
	mux.HandleFunc("GET "+mapRoot+"api/captures", h.handleCaptures)
	mux.HandleFunc("GET "+mapRoot+"api/followers", h.handleFollowers)
	mux.HandleFunc("GET "+mapRoot+"api/fingerprints", h.handleFingerprints)
	mux.HandleFunc("GET "+mapRoot+"api/facts", h.handleFacts)
	mux.HandleFunc("GET "+mapRoot+"api/hotspots", h.handleHotspots)
	mux.HandleFunc("GET "+mapRoot+"api/hotspot", h.handleHotspot)
	mux.HandleFunc("GET "+mapRoot+"api/breadcrumbs", h.handleBreadcrumbs)
	mux.HandleFunc("GET "+mapRoot+"api/lora", h.handleLora)
	if h.Live != nil {
		// Server-Sent Events: uploads, analysis progress, alerts, and
		// data-changed notices (see internal/live).
		mux.Handle("GET "+mapRoot+"api/live", h.Live)
	}
}

type associatedStation struct {
	BSSID          string `json:"bssid"`
	Classification string `json:"classification,omitempty"`
	Records        int    `json:"records"`
	LastSeen       string `json:"last_seen"`
}

type association struct {
	BSSID    string              `json:"bssid"`
	SSID     string              `json:"ssid,omitempty"`
	Stations []associatedStation `json:"stations"`
}

// handleAssociations lists each AP BSSID with the stations recorded
// talking to it (records carrying associated_bssid).
func (h *Handler) handleAssociations(w http.ResponseWriter, r *http.Request) {
	groups, err := h.Store.WithContext(r.Context()).Associations()
	if err != nil {
		log.Printf("associations: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	out := make([]association, 0, len(groups))
	for _, g := range groups {
		a := association{BSSID: g.BSSID, SSID: g.SSID, Stations: make([]associatedStation, 0, len(g.Stations))}
		for _, st := range g.Stations {
			a.Stations = append(a.Stations, associatedStation{
				BSSID:          st.BSSID,
				Classification: st.Classification,
				Records:        st.Records,
				LastSeen:       st.LastSeen.Format("2006-01-02T15:04:05Z07:00"),
			})
		}
		out = append(out, a)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		log.Printf("encode associations: %v", err)
	}
}

// mapCSP allows exactly what the viewer needs: its own script and data
// API, Leaflet from unpkg (pinned by Subresource Integrity in
// index.html), and OpenStreetMap tiles. Inline script is not allowed;
// inline styles are, because Leaflet and the legend use style attributes.
const mapCSP = "default-src 'none'; " +
	"script-src 'self' https://unpkg.com; " +
	"style-src 'self' 'unsafe-inline' https://unpkg.com; " +
	"img-src 'self' data: https://unpkg.com https://*.tile.openstreetmap.org; " +
	"connect-src 'self'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// withPageHeaders applies the map page's CSP and caching rules. The map
// shows where the uploading devices have been, so neither the page nor
// its data may be kept by a shared cache. OpenStreetMap's tile usage
// policy requires a Referer, so the origin (never the full URL) is sent
// cross-site instead of the server-wide no-referrer.
func withPageHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", mapCSP)
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type bssidPoint struct {
	BSSID          string   `json:"bssid"`
	SSID           string   `json:"ssid,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Observations   int      `json:"observations"`
	BestRSSI       *int     `json:"best_rssi,omitempty"`
	LastSeen       string   `json:"last_seen"`
	CenterLat      float64  `json:"center_lat"`
	CenterLon      float64  `json:"center_lon"`
	RadiusMeters   float64  `json:"radius_meters"`
	Uncertainty    float64  `json:"uncertainty_meters,omitempty"`
	Method         string   `json:"method,omitempty"`
	Kind           string   `json:"kind,omitempty"`   // ap | station | ble
	Source         string   `json:"source,omitempty"` // wifi | ble | both | unknown
	Vendor         string   `json:"vendor,omitempty"`
	Brand          string   `json:"brand,omitempty"`
	Score          int      `json:"score,omitempty"`
	Auth           string   `json:"auth,omitempty"`
	Name           string   `json:"name,omitempty"`
	Randomized     bool     `json:"randomized,omitempty"`
	Following      bool     `json:"following,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	Captures       int      `json:"captures,omitempty"`
}

// handleBSSIDs serves the whole map at once. The viewer loads it in chunks
// instead (see regions.go); this stays for scripts that want everything.
func (h *Handler) handleBSSIDs(w http.ResponseWriter, r *http.Request) {
	points, err := h.Store.WithContext(r.Context()).MapPoints()
	if err != nil {
		serverError(w, "bssid summary", err)
		return
	}
	writeJSON(w, r, jsonPoints(points))
}

func jsonPoints(points []store.MapPoint) []bssidPoint {
	out := make([]bssidPoint, 0, len(points))
	for _, p := range points {
		out = append(out, bssidPoint{
			BSSID:          p.BSSID,
			SSID:           p.SSID,
			Classification: p.Classification,
			Observations:   p.Observations,
			BestRSSI:       p.BestRSSI,
			LastSeen:       p.LastSeen.Format("2006-01-02T15:04:05Z07:00"),
			CenterLat:      p.CenterLat,
			CenterLon:      p.CenterLon,
			RadiusMeters:   p.RadiusMeters,
			Uncertainty:    p.UncertaintyMeters,
			Method:         p.Method,
			Kind:           p.Kind,
			Source:         p.Source,
			Vendor:         p.Vendor,
			Brand:          p.Brand,
			Score:          p.Score,
			Auth:           p.Auth,
			Name:           p.Name,
			Randomized:     p.Randomized,
			Following:      p.Following,
			Tags:           p.Tags,
			Captures:       p.Captures,
		})
	}
	return out
}

// writeJSON encodes v, gzipped when the client accepts it: the point list
// alone runs to megabytes.
func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept-Encoding")
	var out io.Writer = w
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
		defer gz.Close()
		out = gz
	}
	if err := json.NewEncoder(out).Encode(v); err != nil {
		log.Printf("encode response: %v", err)
	}
}

func serverError(w http.ResponseWriter, what string, err error) {
	log.Printf("%s: %v", what, err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// handleDevice returns everything known about one address: summaries,
// evidence facts, every stored observation point, associations, events
// and Remote ID reports.
func (h *Handler) handleDevice(w http.ResponseWriter, r *http.Request) {
	mac := strings.ToLower(r.URL.Query().Get("mac"))
	if !validMAC(mac) {
		http.Error(w, "mac must look like aa:bb:cc:dd:ee:ff", http.StatusBadRequest)
		return
	}
	d, err := h.Store.WithContext(r.Context()).DeviceDetail(mac)
	if err != nil {
		serverError(w, "device detail", err)
		return
	}
	writeJSON(w, r, d)
}

func validMAC(m string) bool {
	if len(m) != 17 {
		return false
	}
	for i := 0; i < 17; i++ {
		c := m[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (h *Handler) handleEvents(w http.ResponseWriter, r *http.Request) {
	var (
		ev  []store.EventRow
		err error
	)
	if typ := r.URL.Query().Get("type"); typ != "" {
		ev, err = h.Store.WithContext(r.Context()).Events(`WHERE e.type = ?`, typ)
	} else {
		ev, err = h.Store.WithContext(r.Context()).Events(``)
	}
	if err != nil {
		serverError(w, "events", err)
		return
	}
	if ev == nil {
		ev = []store.EventRow{}
	}
	writeJSON(w, r, ev)
}

func (h *Handler) handleRemoteID(w http.ResponseWriter, r *http.Request) {
	rep, err := h.Store.WithContext(r.Context()).RemoteIDReports(``)
	if err != nil {
		serverError(w, "remote id", err)
		return
	}
	if rep == nil {
		rep = []store.RemoteIDRow{}
	}
	writeJSON(w, r, rep)
}

func (h *Handler) handleCaptures(w http.ResponseWriter, r *http.Request) {
	caps, err := h.Store.WithContext(r.Context()).Captures(r.URL.Query().Get("tracks") == "1")
	if err != nil {
		serverError(w, "captures", err)
		return
	}
	if caps == nil {
		caps = []store.CaptureInfo{}
	}
	writeJSON(w, r, caps)
}

func (h *Handler) handleFollowers(w http.ResponseWriter, r *http.Request) {
	f, err := h.Store.WithContext(r.Context()).Followers()
	if err != nil {
		serverError(w, "followers", err)
		return
	}
	if f == nil {
		f = []store.Follower{}
	}
	writeJSON(w, r, f)
}

func (h *Handler) handleFingerprints(w http.ResponseWriter, r *http.Request) {
	g, err := h.Store.WithContext(r.Context()).FingerprintGroups()
	if err != nil {
		serverError(w, "fingerprints", err)
		return
	}
	if g == nil {
		g = []store.FingerprintGroup{}
	}
	writeJSON(w, r, g)
}

// handleFacts serves the surveillance fact database, so the viewer can
// label evidence and offer every class and brand as a filter.
func (h *Handler) handleFacts(w http.ResponseWriter, r *http.Request) {
	db, err := analysis.Facts()
	if err != nil {
		serverError(w, "facts", err)
		return
	}
	writeJSON(w, r, map[string]any{"facts": db.Facts, "signatures": db.Signatures[1:], "analyzer_version": analysis.Version})
}
