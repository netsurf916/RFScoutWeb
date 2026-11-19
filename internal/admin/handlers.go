// Package admin serves the HTTP Basic Auth-protected device-approval
// pages.
package admin

import (
	"crypto/subtle"
	"embed"
	"html/template"
	"log"
	"net/http"

	"golang.org/x/crypto/bcrypt"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

//go:embed templates/devices.html
var templatesFS embed.FS

var devicesTemplate = template.Must(template.ParseFS(templatesFS, "templates/devices.html"))

// Handler serves the admin device-approval UI.
type Handler struct {
	Store        *store.Store
	Username     string
	PasswordHash string
}

func New(s *store.Store, username, passwordHash string) *Handler {
	return &Handler{Store: s, Username: username, PasswordHash: passwordHash}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/", h.withBasicAuth(h.handleList))
	mux.HandleFunc("POST /admin/approve", h.withBasicAuth(h.handleApprove))
	mux.HandleFunc("POST /admin/revoke", h.withBasicAuth(h.handleRevoke))
}

func (h *Handler) withBasicAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		validUser := ok && subtle.ConstantTimeCompare([]byte(user), []byte(h.Username)) == 1
		validPass := ok && bcrypt.CompareHashAndPassword([]byte(h.PasswordHash), []byte(pass)) == nil
		if !validUser || !validPass {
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
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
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
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}
