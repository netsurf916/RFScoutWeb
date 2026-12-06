package admin

import (
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/ingest"
	"github.com/netsurf916/RFScoutWeb/internal/store"
)

type audioView struct {
	store.AudioImport
	Length      string
	Format      string
	SizeDisplay string
	Recorded    string // the start in the recording's own time zone, from its name
	Place       *store.RecordingPlace
}

func (h *Handler) handleAudioPage(w http.ResponseWriter, r *http.Request) {
	list, err := h.Store.WithContext(r.Context()).ListAudioImports()
	if err != nil {
		log.Printf("list audio: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	views := make([]audioView, len(list))
	for i, a := range list {
		s := a.WAV.DurationMs / 1000
		views[i] = audioView{AudioImport: a, SizeDisplay: formatBytes(a.SizeBytes),
			Length: fmt.Sprintf("%d:%02d", s/60, s%60),
			Format: fmt.Sprintf("%.1f kHz, %d-bit, %s", float64(a.WAV.SampleRate)/1000, a.WAV.Bits,
				map[bool]string{true: "mono", false: fmt.Sprintf("%d channels", a.WAV.Channels)}[a.WAV.Channels == 1])}
		place, start, err := h.Store.WithContext(r.Context()).PlaceRecording(a.DeviceID, a.Filename, a.WAV.DurationMs)
		if err != nil {
			log.Printf("place recording %s: %v", a.Hash, err)
		}
		views[i].Place = place
		if start != 0 {
			views[i].Recorded = recordedText(a.Filename, start)
		}
	}
	nonce, ok := pageHeaders(w)
	if !ok {
		return
	}
	// The players load the recordings from this server.
	w.Header().Set("Content-Security-Policy", w.Header().Get("Content-Security-Policy")+"; media-src 'self'")
	data := struct {
		Recordings []audioView
		Nonce      string
	}{views, nonce}
	if err := audioTemplate.ExecuteTemplate(w, "audio.html", data); err != nil {
		log.Printf("render audio template: %v", err)
	}
}

// handleAudioFile serves one archived recording; ServeFile answers range
// requests, so the player can seek.
func (h *Handler) handleAudioFile(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	if !pcapHashPattern.MatchString(hash) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if ok, err := h.Store.WithContext(r.Context()).AudioExists(hash); err != nil || !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "audio/wav")
	if r.URL.Query().Get("download") != "" {
		w.Header().Set("Content-Disposition", "attachment; filename=\"rfscout-"+hash[:12]+".wav\"")
	}
	http.ServeFile(w, r, filepath.Join(ingest.AudioDir(h.ArchiveDir), hash+".wav"))
}

// recordedText shows a recording's start as the device saw it, with its
// UTC offset: "2026-11-22 12:34:59 UTC-06:00".
func recordedText(filename string, startUTC int64) string {
	if len(filename) < 20 {
		return ""
	}
	sign, hh, mm := filename[15], filename[16:18], filename[18:20]
	offset := 0
	if h, err := strconv.Atoi(hh); err == nil {
		if m, err := strconv.Atoi(mm); err == nil {
			offset = h*3600 + m*60
		}
	}
	if sign == '-' {
		offset = -offset
	}
	return time.Unix(startUTC, 0).In(time.FixedZone("", offset)).Format("2006-01-02 15:04:05") +
		" UTC" + string(sign) + hh + ":" + mm
}
