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

func (h *Handler) Register(mux *http.ServeMux) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		// Only fails if the embed above is malformed, which would also
		// fail at build time; this is defensive, not reachable in
		// practice.
		panic(err)
	}
	mux.Handle("GET /map/", http.StripPrefix("/map/", http.FileServerFS(sub)))
	mux.HandleFunc("GET /map/api/bssids", h.handleBSSIDs)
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
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
