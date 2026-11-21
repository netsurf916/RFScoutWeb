// Package mapviz serves the Leaflet map viewer and its read-only data API.
package mapviz

import (
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

//go:embed static
var staticFS embed.FS

// Handler serves the map viewer.
type Handler struct {
	Store *store.Store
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
	mux.HandleFunc("GET "+mapRoot+"api/associations", h.handleAssociations)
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
	groups, err := h.Store.Associations()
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
	BSSID          string  `json:"bssid"`
	SSID           string  `json:"ssid,omitempty"`
	Classification string  `json:"classification,omitempty"`
	Observations   int     `json:"observations"`
	BestRSSI       *int    `json:"best_rssi,omitempty"`
	LastSeen       string  `json:"last_seen"`
	CenterLat      float64 `json:"center_lat"`
	CenterLon      float64 `json:"center_lon"`
	RadiusMeters   float64 `json:"radius_meters"`
	Method         string  `json:"method,omitempty"`
}

func (h *Handler) handleBSSIDs(w http.ResponseWriter, r *http.Request) {
	summary, err := h.Store.BSSIDSummary()
	if err != nil {
		log.Printf("bssid summary: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	out := make([]bssidPoint, 0, len(summary))
	for _, p := range summary {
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
			Method:         p.Method,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}
