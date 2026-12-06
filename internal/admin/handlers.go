// Package admin serves the HTTP Basic Auth-protected device-approval
// pages.
package admin

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"path/filepath"
	"regexp"

	"github.com/netsurf916/RFScoutWeb/internal/store"
	"github.com/netsurf916/RFScoutWeb/internal/web"
)

//go:embed templates/*.html
var templatesFS embed.FS

var (
	devicesTemplate = template.Must(template.ParseFS(templatesFS, "templates/devices.html", "templates/partials.html"))
	logsTemplate    = template.Must(template.ParseFS(templatesFS, "templates/logs.html", "templates/partials.html"))
	audioTemplate   = template.Must(template.ParseFS(templatesFS, "templates/audio.html", "templates/partials.html"))
)

// pcapHashPattern matches exactly a sha256 hex digest - the only form a
// legitimate archived filename ever takes (see ingest.archivePCAP) - so
// a request path can never be used to read anything outside ArchiveDir.
var pcapHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// maxFormBytes bounds an admin form POST body; the forms carry only a
// device_id.
const maxFormBytes = 4096

// Handler serves the admin device-approval UI. Admin credentials are
// stored in the database (see `rfscoutweb create-user`), not in the
// config file.
type Handler struct {
	Store      *store.Store
	ArchiveDir string // where ingest.Handler archives raw PCAPNG uploads

	// Auth guards every admin route. New installs one that rate limits
	// failures by TCP peer address; main replaces it with one that
	// resolves the real client behind the configured reverse proxy.
	Auth *web.BasicAuth

	// CrossOrigin rejects state-changing requests a browser sends on
	// behalf of another site. Browsers attach cached Basic Auth
	// credentials to such requests automatically, so without this any web
	// page an administrator visited could approve or revoke devices.
	CrossOrigin *http.CrossOriginProtection
}

func New(s *store.Store, archiveDir string) *Handler {
	return &Handler{
		Store:      s,
		ArchiveDir: archiveDir,
		Auth: &web.BasicAuth{
			Checker:  s,
			Failures: web.DefaultAuthFailureLimiter(),
			Realm:    "RFScoutWeb admin",
		},
		CrossOrigin: http.NewCrossOriginProtection(),
	}
}

// Register mounts the admin routes under prefix (which may be "" to serve
// from the root). The same prefix must be passed to ingest.Register and
// mapviz.Register so the whole application moves together if it is ever
// proxied from a different root path.
func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	mux.Handle("GET "+prefix+"/admin/", h.Auth.WrapFunc(h.handleList))
	mux.Handle("POST "+prefix+"/admin/approve", h.post(h.handleApprove))
	mux.Handle("POST "+prefix+"/admin/revoke", h.post(h.handleRevoke))
	mux.Handle("POST "+prefix+"/admin/remove", h.post(h.handleRemove))
	mux.Handle("GET "+prefix+"/admin/pcap-imports/{hash}", h.Auth.WrapFunc(h.handleDownloadPCAP))
	mux.Handle("GET "+prefix+"/admin/logs", h.Auth.WrapFunc(h.handleLogsPage))
	mux.Handle("GET "+prefix+"/admin/audio", h.Auth.WrapFunc(h.handleAudioPage))
	mux.Handle("GET "+prefix+"/admin/audio/{hash}", h.Auth.WrapFunc(h.handleAudioFile))
	mux.Handle("GET "+prefix+"/admin/api/logs", h.Auth.WrapFunc(h.handleLogs))
	mux.Handle("GET "+prefix+"/admin/api/logs/facets", h.Auth.WrapFunc(h.handleLogFacets))
	mux.Handle("GET "+prefix+"/admin/api/logs/histogram", h.Auth.WrapFunc(h.handleLogHistogram))
	mux.Handle("GET "+prefix+"/admin/api/logs/context", h.Auth.WrapFunc(h.handleLogContext))
}

// post wraps a state-changing admin form handler: cross-origin check
// first (so a forged request never even costs a bcrypt check), then
// authentication, then a small body limit.
func (h *Handler) post(next http.HandlerFunc) http.Handler {
	limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		next(w, r)
	})
	return h.CrossOrigin.Handler(h.Auth.Wrap(limited))
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	devices, err := h.Store.WithContext(r.Context()).ListDevices()
	if err != nil {
		log.Printf("list devices: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	pcapImports, err := h.Store.WithContext(r.Context()).ListPCAPImports()
	if err != nil {
		log.Printf("list pcap imports: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	views := make([]pcapImportView, len(pcapImports))
	for i, p := range pcapImports {
		views[i] = pcapImportView{PCAPImport: p, SizeDisplay: formatBytes(p.SizeBytes)}
	}
	counts, err := h.Store.WithContext(r.Context()).DeviceDataCounts()
	if err != nil {
		log.Printf("device data counts: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, ok := pageHeaders(w)
	if !ok {
		return
	}
	data := struct {
		Devices     []store.Device
		PCAPImports []pcapImportView
		Data        map[string]store.DeviceDataCounts
		Nonce       string
	}{devices, views, counts, nonce}
	if err := devicesTemplate.ExecuteTemplate(w, "devices.html", data); err != nil {
		log.Printf("render devices template: %v", err)
	}
}

// pageHeaders sets the headers of an admin HTML page and returns the nonce
// its one inline script must carry.
func pageHeaders(w http.ResponseWriter) (string, bool) {
	nonce, err := newNonce()
	if err != nil {
		log.Printf("generate CSP nonce: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "", false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; connect-src 'self'; "+
			"form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	return nonce, true
}

// pcapImportView adds a display-ready size string, since html/template
// has no built-in way to format one.
type pcapImportView struct {
	store.PCAPImport
	SizeDisplay string
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// handleDownloadPCAP serves one archived raw PCAPNG upload by its
// content hash. pcapHashPattern guarantees {hash} is exactly a sha256
// hex digest before it ever touches the filesystem.
func (h *Handler) handleDownloadPCAP(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	if !pcapHashPattern.MatchString(hash) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	path := filepath.Join(h.ArchiveDir, hash+".pcapng")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+hash+".pcapng\"")
	http.ServeFile(w, r, path)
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

// handleRemove deletes a still-pending enrollment, so a device that lost
// its token can enroll again, or an unrecognized enrollment can be
// discarded without permanently revoking that device_id.
func (h *Handler) handleRemove(w http.ResponseWriter, r *http.Request) {
	deviceID := r.FormValue("device_id")
	if deviceID == "" {
		http.Error(w, "device_id is required", http.StatusBadRequest)
		return
	}
	if err := h.Store.DeletePendingDevice(deviceID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	redirectToAdminRoot(w, r)
}

// newNonce returns a fresh random value for the page's CSP script nonce.
// URL-safe base64 (valid in a CSP nonce-source) avoids '+', '/' and '=',
// which html/template would otherwise entity-escape in the attribute.
func newNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// redirectToAdminRoot sends the browser back to the admin device list,
// relative to whatever path this request actually arrived on (so it
// works unprefixed or under any configured route prefix without the
// handler needing to know the prefix).
func redirectToAdminRoot(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "./", http.StatusSeeOther)
}
