package mapviz

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
)

// handleHotspots lists every validated Hotspots network with its BSSIDs.
func (h *Handler) handleHotspots(w http.ResponseWriter, r *http.Request) {
	ov, err := h.Store.WithContext(r.Context()).HotspotNetworks()
	if err != nil {
		serverError(w, "hotspots", err)
		return
	}
	writeJSON(w, r, ov)
}

// handleHotspot returns one BSSID in full and the network it belongs to.
func (h *Handler) handleHotspot(w http.ResponseWriter, r *http.Request) {
	bssid := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("bssid")))
	b, n, err := h.Store.WithContext(r.Context()).HotspotDetail(bssid)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		serverError(w, "hotspot", err)
		return
	}
	writeJSON(w, r, map[string]any{"bssid": b, "network": n})
}

// handleBreadcrumbs returns the devices' GPS breadcrumbs as daily tracks.
func (h *Handler) handleBreadcrumbs(w http.ResponseWriter, r *http.Request) {
	tracks, err := h.Store.WithContext(r.Context()).BreadcrumbTracks()
	if err != nil {
		serverError(w, "breadcrumbs", err)
		return
	}
	writeJSON(w, r, tracks)
}
