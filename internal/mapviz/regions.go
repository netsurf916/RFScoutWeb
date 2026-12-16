package mapviz

import (
	"net/http"
	"strings"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

const (
	// maxChunks bounds one api/points request, and with it the URL length.
	maxChunks = 64
	// maxSearchResults bounds one api/search answer.
	maxSearchResults = 5000
	// maxVendors is how many vendor names the filter suggests.
	maxVendors = 300
)

type regionChunk struct {
	Region  string          `json:"region"`
	Type    store.PointType `json:"type"`
	Count   int             `json:"count"`
	Version string          `json:"version"`
}

type regionIndex struct {
	PerDegree int           `json:"per_degree"` // grid cells to a degree
	Total     int           `json:"total"`
	Bounds    *[4]float64   `json:"bounds,omitempty"` // south, west, north, east
	Chunks    []regionChunk `json:"chunks"`
	Vendors   []string      `json:"vendors"` // most devices first
}

// handleRegions lists what the map consists of: for every region and device
// type, how many devices there are and a version that changes when they do.
// The viewer fetches the chunks it needs from api/points.
func (h *Handler) handleRegions(w http.ResponseWriter, r *http.Request) {
	idx, err := h.Store.WithContext(r.Context()).Regions()
	if err != nil {
		serverError(w, "regions", err)
		return
	}
	out := regionIndex{PerDegree: store.RegionsPerDegree, Total: idx.Total,
		Chunks: make([]regionChunk, 0, len(idx.Chunks)), Vendors: []string{}}
	if idx.Total > 0 {
		out.Bounds = &[4]float64{idx.MinLat, idx.MinLon, idx.MaxLat, idx.MaxLon}
	}
	for _, c := range idx.Chunks {
		out.Chunks = append(out.Chunks, regionChunk{c.Region, c.Type, c.Count, c.Version})
	}
	for _, v := range idx.Vendors[:min(len(idx.Vendors), maxVendors)] {
		out.Vendors = append(out.Vendors, v.Vendor)
	}
	writeJSON(w, r, out)
}

// handlePoints serves ?chunks=REGION:TYPE,... as an object from each
// requested chunk to its points.
func (h *Handler) handlePoints(w http.ResponseWriter, r *http.Request) {
	names := strings.Split(r.URL.Query().Get("chunks"), ",")
	if len(names) > maxChunks {
		http.Error(w, "too many chunks in one request", http.StatusBadRequest)
		return
	}
	chunks := make([]store.Chunk, 0, len(names))
	for _, n := range names {
		c, err := store.ParseChunk(n)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		chunks = append(chunks, c)
	}
	byChunk, err := h.Store.WithContext(r.Context()).ChunkPoints(chunks)
	if err != nil {
		serverError(w, "points", err)
		return
	}
	out := make(map[string][]bssidPoint, len(byChunk))
	for c, pts := range byChunk {
		out[c.String()] = jsonPoints(pts)
	}
	writeJSON(w, r, out)
}

type searchResult struct {
	Points []bssidPoint `json:"points"`
	More   bool         `json:"more"` // there were more than are listed
}

// handleSearch finds devices anywhere on the map by ?q= (address, SSID,
// name, vendor, brand, class or tag) and ?vendor=.
func (h *Handler) handleSearch(w http.ResponseWriter, r *http.Request) {
	q, vendor := strings.TrimSpace(r.URL.Query().Get("q")), strings.TrimSpace(r.URL.Query().Get("vendor"))
	if q == "" && vendor == "" {
		http.Error(w, "q or vendor is required", http.StatusBadRequest)
		return
	}
	pts, more, err := h.Store.WithContext(r.Context()).SearchPoints(q, vendor, maxSearchResults)
	if err != nil {
		serverError(w, "search", err)
		return
	}
	writeJSON(w, r, searchResult{Points: jsonPoints(pts), More: more})
}
