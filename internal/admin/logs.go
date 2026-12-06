package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

// The device log viewer: one page, and a small JSON API it searches with.

func (h *Handler) handleLogsPage(w http.ResponseWriter, r *http.Request) {
	nonce, ok := pageHeaders(w)
	if !ok {
		return
	}
	if err := logsTemplate.ExecuteTemplate(w, "logs.html", struct{ Nonce string }{nonce}); err != nil {
		log.Printf("render logs template: %v", err)
	}
}

func logQuery(r *http.Request) store.LogQuery {
	v := r.URL.Query()
	n := func(k string) int64 { i, _ := strconv.ParseInt(v.Get(k), 10, 64); return i }
	limit, _ := strconv.Atoi(v.Get("limit"))
	return store.LogQuery{
		DeviceID: v.Get("device"), Text: v.Get("q"), Type: v.Get("type"), App: v.Get("app"),
		From: n("from"), To: n("to"), Before: n("before"), After: n("after"), Limit: limit,
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write json: %v", err)
	}
}

func (h *Handler) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines, err := h.Store.WithContext(r.Context()).SearchLogs(logQuery(r))
	if err != nil {
		log.Printf("search logs: %v", err)
		http.Error(w, "search failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"lines": lines})
}

func (h *Handler) handleLogFacets(w http.ResponseWriter, r *http.Request) {
	f, err := h.Store.WithContext(r.Context()).LogFacets()
	if err != nil {
		log.Printf("log facets: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, f)
}

func (h *Handler) handleLogHistogram(w http.ResponseWriter, r *http.Request) {
	start, width, counts, err := h.Store.WithContext(r.Context()).LogHistogram(logQuery(r), 120)
	if err != nil {
		log.Printf("log histogram: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"start": start, "width": width, "counts": counts})
}

func (h *Handler) handleLogContext(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	lines, err := h.Store.WithContext(r.Context()).LogContext(id, 12, 12)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("log context: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"lines": lines})
}
