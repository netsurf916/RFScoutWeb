package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testWAV builds a mono 16-bit PCM WAV of the given length.
func testWAV(rate, samples int) []byte {
	var b bytes.Buffer
	le := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	b.WriteString("RIFF")
	le(uint32(36 + samples*2))
	b.WriteString("WAVEfmt ")
	le(uint32(16))
	le(uint16(1))
	le(uint16(1))
	le(uint32(rate))
	le(uint32(rate * 2))
	le(uint16(2))
	le(uint16(16))
	b.WriteString("data")
	le(uint32(samples * 2))
	b.Write(make([]byte, samples*2))
	return b.Bytes()
}

func postAudio(mux *http.ServeMux, token string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/import-audio", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-Filename", "20261122-171006.wav")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestImportAudio(t *testing.T) {
	h, mux := newTestHandler(t)
	const token = "aaaaaaaaaaaaaaaaaaaa"
	enroll(mux, token)
	if w := postAudio(mux, token, testWAV(8000, 100)); w.Code != http.StatusForbidden {
		t.Fatalf("pending device: %d", w.Code)
	}
	if err := h.Store.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	wav := testWAV(44100, 44100*3/2) // 1.5 s
	sum := sha256.Sum256(wav)
	want := hex.EncodeToString(sum[:])
	for round := 0; round < 2; round++ { // a resend is idempotent
		w := postAudio(mux, token, wav)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"archived_as":"`+want+`"`) {
			t.Fatalf("round %d: %d %s", round, w.Code, w.Body)
		}
	}
	if got, err := os.ReadFile(filepath.Join(AudioDir(h.ArchiveDir), want+".wav")); err != nil || !bytes.Equal(got, wav) {
		t.Fatalf("archive: %v", err)
	}
	list, err := h.Store.ListAudioImports()
	if err != nil || len(list) != 1 || list[0].WAV.DurationMs != 1500 || list[0].WAV.SampleRate != 44100 ||
		list[0].Filename != "20261122-171006.wav" {
		t.Fatalf("list: %+v %v", list, err)
	}

	// Not a WAV: archived anyway and answered 422 with the receipt.
	junk := []byte("not audio at all")
	w := postAudio(mux, token, junk)
	sum = sha256.Sum256(junk)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), hex.EncodeToString(sum[:])) {
		t.Fatalf("junk: %d %s", w.Code, w.Body)
	}
}

func TestParseWAVUnfinishedHeader(t *testing.T) {
	wav := testWAV(16000, 1600)
	binary.LittleEndian.PutUint32(wav[40:], 0xFFFFFFFF) // data size never written back
	info, err := ParseWAV(wav)
	if err != nil || info.DurationMs != 100 {
		t.Fatalf("%+v %v", info, err)
	}
}
