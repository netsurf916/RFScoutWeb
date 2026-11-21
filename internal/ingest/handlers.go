// Package ingest implements the device-facing enrollment and record
// ingestion API.
package ingest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/netsurf916/RFScoutWeb/internal/pcapimport"
	"github.com/netsurf916/RFScoutWeb/internal/store"
	"github.com/netsurf916/RFScoutWeb/internal/web"
)

const (
	maxDeviceIDLen = 128
	maxTokenLen    = 256
	minTokenLen    = 16
	maxNicknameLen = 128
	maxBatchSize   = 256
	maxPCAPBytes   = 256 << 20 // 256 MiB

	// currentRecordSchema is the only /v1/records wire-format version this
	// server accepts. RFScout is pre-1.0.0 and makes no backward-compatibility
	// promise for this device-facing API: bump this and reject the rest
	// rather than carrying old field shapes forward.
	currentRecordSchema = 2 // 2: optional associated_bssid
)

// Handler serves the device-facing endpoints. These deliberately use no
// user credentials: devices prove themselves with the bearer token they
// enrolled with, which an administrator approves out of band.
type Handler struct {
	Store      *store.Store
	ArchiveDir string // where POST /v1/import-pcap archives the raw upload

	// IPs resolves the client address used for rate limiting and for the
	// enrollment address shown on the admin page. nil means the TCP peer.
	IPs *web.ClientIPResolver

	// EnrollLimiter bounds unauthenticated /enroll knocks per client
	// address. A device knocks once per manual Upload action.
	EnrollLimiter *web.Limiter

	// TokenFailures bounds requests with an unknown or unapproved bearer
	// token per client address.
	TokenFailures *web.Limiter

	// pcapSlots caps concurrent PCAPNG imports, each of which holds the
	// whole upload (up to maxPCAPBytes) in memory while it is parsed.
	pcapSlots chan struct{}
}

// maxConcurrentPCAPImports bounds peak import memory to roughly this many
// times maxPCAPBytes.
const maxConcurrentPCAPImports = 2

// pcapResponseAllowance is how long archiving, parsing, ingesting and
// answering one capture may take once its body has been read.
const pcapResponseAllowance = 5 * time.Minute

func New(s *store.Store, archiveDir string) *Handler {
	return &Handler{
		Store:         s,
		ArchiveDir:    archiveDir,
		EnrollLimiter: web.NewLimiter(30, 10*time.Minute),
		TokenFailures: web.NewLimiter(30, 15*time.Minute),
		pcapSlots:     make(chan struct{}, maxConcurrentPCAPImports),
	}
}

// Register mounts the device-facing routes under prefix (which may be ""
// to serve from the root). The same prefix must be passed to
// admin.Register and mapviz.Register.
func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("POST "+prefix+"/enroll", h.handleEnroll)
	mux.HandleFunc("POST "+prefix+"/v1/records", h.handleRecords)
	mux.HandleFunc("POST "+prefix+"/v1/import-pcap", h.handleImportPCAP)
}

type enrollRequest struct {
	DeviceID string `json:"device_id"`
	Token    string `json:"token"`
	Nickname string `json:"nickname"`
}

type enrollResponse struct {
	Status string `json:"status"`
	// EnrollmentID is set only when approved. The device keys its upload
	// cursor on it, so a new approval starts a full resend.
	EnrollmentID string `json:"enrollment_id,omitempty"`
	Message      string `json:"message,omitempty"`
}

func (h *Handler) handleEnroll(w http.ResponseWriter, r *http.Request) {
	ip := h.IPs.ClientIP(r)
	if ok, retry := h.EnrollLimiter.Allow(ip); !ok {
		web.TooManyRequests(w, retry)
		return
	}

	var req enrollRequest
	if err := decodeJSONBody(w, r, &req, 4096); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if len(req.DeviceID) == 0 || len(req.DeviceID) > maxDeviceIDLen {
		writeJSONError(w, http.StatusBadRequest, "device_id is required and must be at most 128 characters")
		return
	}
	if len(req.Token) < minTokenLen || len(req.Token) > maxTokenLen {
		writeJSONError(w, http.StatusBadRequest, "token must be between 16 and 256 characters")
		return
	}
	if len(req.Nickname) > maxNicknameLen {
		writeJSONError(w, http.StatusBadRequest, "nickname must be at most 128 characters")
		return
	}

	status, enrollmentID, err := h.Store.EnrollDevice(req.DeviceID, req.Token, req.Nickname, ip)
	switch {
	case errors.Is(err, store.ErrTokenMismatch):
		log.Printf("enroll %q from %s: token differs from the pending enrollment", req.DeviceID, ip)
		writeJSONError(w, http.StatusConflict,
			"this device_id is already pending with a different token; an administrator must remove the pending entry first")
		return
	case errors.Is(err, store.ErrTooManyPending):
		log.Printf("enroll %q from %s: pending enrollment limit reached", req.DeviceID, ip)
		writeJSONError(w, http.StatusServiceUnavailable, "too many enrollments are awaiting approval; try again later")
		return
	case err != nil:
		log.Printf("enroll %q: %v", req.DeviceID, err)
		writeJSONError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	resp := enrollResponse{Status: status, EnrollmentID: enrollmentID}
	switch status {
	case store.StatusPending:
		resp.Message = "awaiting admin approval"
	case store.StatusRevoked:
		resp.Message = "this device has been revoked"
	}
	writeJSON(w, http.StatusOK, resp)
}

type recordsRequest struct {
	Schema  int            `json:"schema"`
	Records []store.Record `json:"records"`
}

type recordsResponse struct {
	Accepted int `json:"accepted"`
}

// authenticateDevice resolves the request's bearer token to an approved
// device_id, writing the appropriate error response and returning
// ok=false if it can't.
func (h *Handler) authenticateDevice(w http.ResponseWriter, r *http.Request) (deviceID string, ok bool) {
	ip := h.IPs.ClientIP(r)
	if blocked, retry := h.TokenFailures.Blocked(ip); blocked {
		web.TooManyRequests(w, retry)
		return "", false
	}
	token := bearerToken(r)
	if token == "" {
		writeJSONError(w, http.StatusUnauthorized, "missing bearer token")
		return "", false
	}
	// Count the attempt before checking it, so concurrent guesses cannot
	// all pass the Blocked check above first; a valid token refunds it.
	allowed, retry, refund := h.TokenFailures.Reserve(ip)
	if !allowed {
		web.TooManyRequests(w, retry)
		return "", false
	}
	deviceID, err := h.Store.AuthenticateDevice(token)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "device not approved")
		return "", false
	}
	refund()
	return deviceID, true
}

func (h *Handler) handleRecords(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := h.authenticateDevice(w, r)
	if !ok {
		return
	}

	var req recordsRequest
	if err := decodeJSONBody(w, r, &req, 1<<20); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Schema != currentRecordSchema {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf(
			"unsupported record schema %d; this server requires schema %d (no backward compatibility before RFScout 1.0.0)",
			req.Schema, currentRecordSchema))
		return
	}
	if len(req.Records) == 0 {
		writeJSONError(w, http.StatusBadRequest, "records must not be empty")
		return
	}
	if len(req.Records) > maxBatchSize {
		writeJSONError(w, http.StatusBadRequest, "batch too large")
		return
	}
	// Both address fields are stored lowercased, so an AP's own records and
	// the stations that name it as associated_bssid always compare equal.
	for i := range req.Records {
		for _, field := range []struct {
			name  string
			value *string
		}{
			{"bssid", &req.Records[i].BSSID},
			{"associated_bssid", &req.Records[i].AssociatedBSSID},
		} {
			if *field.value == "" {
				continue
			}
			normalized, ok := normalizeMAC(*field.value)
			if !ok {
				writeJSONError(w, http.StatusBadRequest, fmt.Sprintf(
					"record seq %d: %s must be a MAC address like aa:bb:cc:dd:ee:ff", req.Records[i].Seq, field.name))
				return
			}
			*field.value = normalized
		}
	}

	inserted, err := h.Store.InsertRecords(deviceID, req.Records)
	if err != nil {
		log.Printf("insert records for %q: %v", deviceID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to store records")
		return
	}

	writeJSON(w, http.StatusOK, recordsResponse{Accepted: inserted})
}

type importPCAPResponse struct {
	SightingsExtracted int    `json:"sightings_extracted"`
	Accepted           int    `json:"accepted"`
	WiFiPackets        int    `json:"wifi_packets"`
	RelativeTimestamps bool   `json:"relative_timestamps,omitempty"`
	ArchivedAs         string `json:"archived_as"`
}

// handleImportPCAP lets an already-approved device upload a Wardriving
// PCAPNG capture (e.g. pulled off its own SD card). The complete,
// untouched upload is archived first (see archivePCAP) - extracted
// sightings only ever carry a small subset of what's in a capture, so
// the raw file is kept in case a better extractor is written later, or
// something needs to be re-examined that today's extractor doesn't look
// at at all. The AP sightings it finds - BSSID, SSID, RSSI, GPS when
// present - are then ingested the same way a live /v1/records push
// would be. It deliberately does not run RFScout's own surveillance
// fact-matching, so extracted sightings never carry a classification.
func (h *Handler) handleImportPCAP(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := h.authenticateDevice(w, r)
	if !ok {
		return
	}

	if r.ContentLength > maxPCAPBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "capture exceeds the 256 MiB upload limit")
		return
	}
	select {
	case h.pcapSlots <- struct{}{}:
		defer func() { <-h.pcapSlots }()
	case <-r.Context().Done():
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPCAPBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read request body (too large, or the connection dropped)")
		return
	}
	// The server-wide WriteTimeout has been running since the headers
	// arrived, so a slow upload could exhaust it before the receipt is
	// sent; the device would then resend a capture that was archived.
	// Give archiving, parsing and the response a fresh allowance.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(pcapResponseAllowance)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		log.Printf("import-pcap: extend write deadline: %v", err)
	}

	hash := sha256.Sum256(data)
	hashHex := hex.EncodeToString(hash[:])
	filename := sanitizeFilename(r.Header.Get("X-Filename"))

	if err := h.archivePCAP(hashHex, data); err != nil {
		log.Printf("archive pcap %s: %v", hashHex, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to archive upload")
		return
	}
	if err := h.Store.SavePCAPImportMeta(hashHex, deviceID, filename, int64(len(data))); err != nil {
		log.Printf("save pcap import metadata %s: %v", hashHex, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to record archived upload")
		return
	}

	sightings, stats, err := pcapimport.Extract(data)
	if err != nil {
		// The raw capture is already archived, which is what the device's
		// receipt is for; say so, so it doesn't resend an unparseable file
		// forever.
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"error":       err.Error(),
			"archived_as": hashHex,
		})
		return
	}

	inserted, err := h.Store.InsertRecords(deviceID, sightingsToRecords(hash, sightings))
	if err != nil {
		log.Printf("insert pcap-derived records for %q: %v", deviceID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to store records")
		return
	}

	writeJSON(w, http.StatusOK, importPCAPResponse{
		SightingsExtracted: stats.SightingsExtracted,
		Accepted:           inserted,
		WiFiPackets:        stats.WiFiPackets,
		RelativeTimestamps: stats.RelativeTimestamps,
		ArchivedAs:         hashHex,
	})
}

// archivePCAP writes data to <ArchiveDir>/<hash>.pcapng if it isn't
// already there (uploads are content-addressed, so a repeat upload of
// the same capture never writes a second copy), via a temp file plus
// rename so a crash mid-write can never leave a truncated archive file
// in place.
func (h *Handler) archivePCAP(hashHex string, data []byte) error {
	if err := os.MkdirAll(h.ArchiveDir, 0o755); err != nil {
		return err
	}
	dest := filepath.Join(h.ArchiveDir, hashHex+".pcapng")
	if _, err := os.Stat(dest); err == nil {
		return nil // already archived
	}

	tmp, err := os.CreateTemp(h.ArchiveDir, hashHex+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once renamed into place below

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, dest)
}

// sightingsToRecords assigns each sighting a seq derived from the
// capture's own content hash plus its index, so re-uploading the exact
// same file is idempotent (ON CONFLICT DO NOTHING on device_id+seq) and
// never collides with that device's own live /v1/records sequence space,
// which stays in a far smaller numeric range.
func sightingsToRecords(fileHash [sha256.Size]byte, sightings []pcapimport.Sighting) []store.Record {
	base := int64(binary.BigEndian.Uint64(fileHash[:8]) >> 1) // clear the sign bit

	out := make([]store.Record, len(sightings))
	for i, s := range sightings {
		out[i] = store.Record{
			Seq:   base + int64(i),
			Type:  "wardrive_sighting",
			BSSID: s.BSSID,
			SSID:  s.SSID,
			RSSI:  s.RSSI,
			UTC:   s.UTC,
			Lat:   s.Lat,
			Lon:   s.Lon,
			Raw:   json.RawMessage(`{"source":"pcap_import"}`),
		}
	}
	return out
}

// maxFilenameLen bounds the client-supplied X-Filename kept for display.
const maxFilenameLen = 255

// sanitizeFilename keeps the client-supplied name for display only (it is
// never used as a path): control characters are dropped and the length
// is capped, so it cannot clutter the admin page or logs.
func sanitizeFilename(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	if len(name) > maxFilenameLen {
		name = strings.ToValidUTF8(name[:maxFilenameLen], "")
	}
	return name
}

// normalizeMAC accepts a colon-separated 48-bit MAC address in either
// case and returns it lowercased, matching how bssid values are stored.
func normalizeMAC(mac string) (string, bool) {
	if len(mac) != 17 {
		return "", false
	}
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		if i%3 == 2 {
			if c != ':' {
				return "", false
			}
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(c)) {
			return "", false
		}
	}
	return strings.ToLower(mac), true
}

func bearerToken(r *http.Request) string {
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(auth, prefix))
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
