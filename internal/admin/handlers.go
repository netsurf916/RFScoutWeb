// Package admin serves the HTTP Basic Auth-protected device-approval
// pages.
package admin

import (
	"embed"
	"html/template"
	"log"
	"net/http"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

//go:embed templates/devices.html
var templatesFS embed.FS

var devicesTemplate = template.Must(template.ParseFS(templatesFS, "templates/devices.html"))

// Handler serves the admin device-approval UI. Admin credentials are
// stored in the database (see `rfscoutweb create-user`), not in the
// config file.
type Handler struct {
	Store *store.Store
}

func New(s *store.Store) *Handler {
	return &Handler{Store: s}
}

// Register mounts the admin routes under prefix (which may be "" to serve
// from the root). The same prefix must be passed to ingest.Register and
// mapviz.Register so the whole application moves together if it is ever
// proxied from a different root path.
func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("GET "+prefix+"/admin/", h.withBasicAuth(h.handleList))
	mux.HandleFunc("POST "+prefix+"/admin/approve", h.withBasicAuth(h.handleApprove))
	mux.HandleFunc("POST "+prefix+"/admin/revoke", h.withBasicAuth(h.handleRevoke))
}

func (h *Handler) withBasicAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || !h.Store.AuthenticateAdmin(user, pass) {
			w.Header().Set("WWW-Authenticate", `Basic realm="RFScoutWeb admin"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	devices, err := h.Store.ListDevices()
	if err != nil {
		log.Printf("list devices: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := devicesTemplate.Execute(w, struct{ Devices []store.Device }{devices}); err != nil {
		log.Printf("render devices template: %v", err)
	}
}

func (h *Handler) handleApprove(w http.ResponseWriter, r *http.Request) {
	deviceID := r.FormValue("device_id")
	if deviceID == "" {
		http.Error(w, "device_id is required", http.StatusBadRequest)
		return
	}
	if err := h.Store.ApproveDevice(deviceID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	redirectToAdminRoot(w, r)
}

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request) {
	deviceID := r.FormValue("device_id")
	if deviceID == "" {
		http.Error(w, "device_id is required", http.StatusBadRequest)
		return
	}
	if err := h.Store.RevokeDevice(deviceID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	redirectToAdminRoot(w, r)
}

// redirectToAdminRoot sends the browser back to the admin device list,
// relative to whatever path this request actually arrived on (so it
// works unprefixed or under any configured route prefix without the
// handler needing to know the prefix).
func redirectToAdminRoot(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "./", http.StatusSeeOther)
}
