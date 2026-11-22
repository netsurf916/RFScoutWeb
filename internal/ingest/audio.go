package ingest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

// AudioDir is where recordings are archived, beside the captures.
func AudioDir(archiveDir string) string { return filepath.Join(archiveDir, "audio") }

// handleImportAudio lets an approved device upload one Recorder WAV file.
// It follows import-pcap's contract: the untouched upload is archived
// first and the answer carries its SHA-256 as the receipt the firmware
// checks; a body that is not a WAV file is still archived and answered
// 422 with the same receipt, so the device does not resend it forever.
// Recordings are listed only in the admin area, never on the map.
func (h *Handler) handleImportAudio(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := h.authenticateDevice(w, r)
	if !ok {
		return
	}
	if r.ContentLength > maxPCAPBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "recording exceeds the 256 MiB upload limit")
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
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(pcapResponseAllowance)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		log.Printf("import-audio: extend write deadline: %v", err)
	}

	sum := sha256.Sum256(data)
	hashHex := hex.EncodeToString(sum[:])
	filename := sanitizeFilename(r.Header.Get("X-Filename"))
	if err := archiveFile(AudioDir(h.ArchiveDir), hashHex+".wav", data); err != nil {
		log.Printf("archive audio %s: %v", hashHex, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to archive upload")
		return
	}
	info, parseErr := ParseWAV(data)
	meta := store.AudioImport{Hash: hashHex, DeviceID: deviceID, Filename: filename, SizeBytes: int64(len(data)), WAV: info}
	if parseErr != nil {
		meta.Error = parseErr.Error()
	}
	if err := h.Store.SaveAudioImport(meta); err != nil {
		log.Printf("save audio import %s: %v", hashHex, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to record archived upload")
		return
	}
	if parseErr != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": parseErr.Error(), "archived_as": hashHex})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"archived_as": hashHex, "status": "archived"})
}

// archiveFile writes data to dir/name once, through a temporary file and
// a rename, so a crash never leaves a truncated archive in place.
func archiveFile(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	dest := filepath.Join(dir, name)
	if _, err := os.Stat(dest); err == nil {
		return nil
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dest)
}

// ParseWAV reads a RIFF/WAVE header: format, rate, channels, sample size
// and, from the data chunk, the duration.
func ParseWAV(data []byte) (store.WAVInfo, error) {
	var info store.WAVInfo
	if len(data) < 12 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WAVE" {
		return info, errors.New("not a RIFF/WAVE file")
	}
	var haveFmt bool
	for off := 12; off+8 <= len(data); {
		id := string(data[off : off+4])
		size := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		body := off + 8
		switch id {
		case "fmt ":
			if size < 16 || body+16 > len(data) {
				return info, errors.New("short fmt chunk")
			}
			info.Format = int(binary.LittleEndian.Uint16(data[body:]))
			info.Channels = int(binary.LittleEndian.Uint16(data[body+2:]))
			info.SampleRate = int(binary.LittleEndian.Uint32(data[body+4:]))
			info.Bits = int(binary.LittleEndian.Uint16(data[body+14:]))
			haveFmt = true
		case "data":
			if !haveFmt {
				return info, errors.New("data before fmt")
			}
			if body+size > len(data) || size < 0 {
				size = len(data) - body // a header the recorder never finalized
			}
			frame := info.Channels * info.Bits / 8
			if frame > 0 && info.SampleRate > 0 {
				info.DurationMs = int64(size/frame) * 1000 / int64(info.SampleRate)
			}
			return info, nil
		}
		off = body + size + size%2
	}
	return info, errors.New("no data chunk")
}
