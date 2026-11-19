// Package ingest implements the device-facing enrollment and record
// ingestion API.
package ingest

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

const (
	maxDeviceIDLen = 128
	maxTokenLen    = 256
	minTokenLen    = 16
	maxNicknameLen = 128
	maxBatchSize   = 256
)

// Handler serves the device-facing endpoints.
type Handler struct {
	Store *store.Store
}

func New(s *store.Store) *Handler {
	return &Handler{Store: s}
}

// Register mounts the device-facing routes under prefix (which may be ""
// to serve from the root). The same prefix must be passed to
// admin.Register and mapviz.Register.
func (h *Handler) Register(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("POST "+prefix+"/enroll", h.handleEnroll)
	mux.HandleFunc("POST "+prefix+"/v1/records", h.handleRecords)
}

type enrollRequest struct {
	DeviceID string `json:"device_id"`
	Token    string `json:"token"`
	Nickname string `json:"nickname"`
}

type enrollResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

func (h *Handler) handleEnroll(w http.ResponseWriter, r *http.Request) {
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

	status, err := h.Store.EnrollDevice(req.DeviceID, req.Token, req.Nickname)
	if err != nil {
		log.Printf("enroll %q: %v", req.DeviceID, err)
		writeJSONError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	resp := enrollResponse{Status: status}
	switch status {
	case store.StatusPending:
		resp.Message = "awaiting admin approval"
	case store.StatusRevoked:
		resp.Message = "this device has been revoked"
	}
	writeJSON(w, http.StatusOK, resp)
}

type recordsRequest struct {
	Records []store.Record `json:"records"`
}

type recordsResponse struct {
	Accepted int `json:"accepted"`
}

func (h *Handler) handleRecords(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if token == "" {
		writeJSONError(w, http.StatusUnauthorized, "missing bearer token")
		return
	}

	deviceID, err := h.Store.AuthenticateDevice(token)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "device not approved")
		return
	}

	var req recordsRequest
	if err := decodeJSONBody(w, r, &req, 1<<20); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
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

	inserted, err := h.Store.InsertRecords(deviceID, req.Records)
	if err != nil {
		log.Printf("insert records for %q: %v", deviceID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to store records")
		return
	}

	writeJSON(w, http.StatusOK, recordsResponse{Accepted: inserted})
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
