// Package admin serves the HTTP Basic Auth-protected device-approval
// pages.
package admin

import (
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"path/filepath"
	"regexp"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

//go:embed templates/devices.html
var templatesFS embed.FS

var devicesTemplate = template.Must(template.ParseFS(templatesFS, "templates/devices.html"))

// pcapHashPattern matches exactly a sha256 hex digest - the only form a
// legitimate archived filename ever takes (see ingest.archivePCAP) - so
// a request path can never be used to read anything outside ArchiveDir.
var pcapHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Handler serves the admin device-approval UI. Admin credentials are
// stored in the database (see `rfscoutweb create-user`), not in the
// config file.
type Handler struct {
	Store      *store.Store
	ArchiveDir string // where ingest.Handler archives raw PCAPNG uploads
}

func New(s *store.Store, archiveDir string) *Handler {
	return &Handler{Store: s, ArchiveDir: archiveDir}
}

// Register mounts the admin routes under prefix (which may be "" to serve
// from the root). The same prefix must be passed to ingest.Register and
// mapviz.Register so the whole application moves together if it is ever
// proxied from a different root path.
func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("GET "+prefix+"/admin/", h.withBasicAuth(h.handleList))
	mux.HandleFunc("POST "+prefix+"/admin/approve", h.withBasicAuth(h.handleApprove))
	mux.HandleFunc("POST "+prefix+"/admin/revoke", h.withBasicAuth(h.handleRevoke))
	mux.HandleFunc("GET "+prefix+"/admin/pcap-imports/{hash}", h.withBasicAuth(h.handleDownloadPCAP))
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
	pcapImports, err := h.Store.ListPCAPImports()
	if err != nil {
		log.Printf("list pcap imports: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	views := make([]pcapImportView, len(pcapImports))
	for i, p := range pcapImports {
		views[i] = pcapImportView{PCAPImport: p, SizeDisplay: formatBytes(p.SizeBytes)}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := struct {
		Devices     []store.Device
		PCAPImports []pcapImportView
	}{devices, views}
	if err := devicesTemplate.Execute(w, data); err != nil {
		log.Printf("render devices template: %v", err)
	}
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

// redirectToAdminRoot sends the browser back to the admin device list,
// relative to whatever path this request actually arrived on (so it
// works unprefixed or under any configured route prefix without the
// handler needing to know the prefix).
func redirectToAdminRoot(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "./", http.StatusSeeOther)
}
