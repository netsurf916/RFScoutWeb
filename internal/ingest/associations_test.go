package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func approvedMux(t *testing.T) (*Handler, *http.ServeMux, string) {
	t.Helper()
	h, mux := newTestHandler(t)
	const token = "aaaaaaaaaaaaaaaaaaaa"
	enroll(mux, token)
	if err := h.Store.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	return h, mux, token
}

func postRecords(mux *http.ServeMux, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/records", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestRecordsKeepNormalizedAssociatedBSSID(t *testing.T) {
	h, mux, token := approvedMux(t)
	body := `{"schema":2,"records":[{"seq":1,"type":"surveillance_location","bssid":"02:11:22:33:44:55",` +
		`"associated_bssid":"A0:B1:C2:D3:E4:F5","lat":1,"lon":2}]}`
	if w := postRecords(mux, token, body); w.Code != http.StatusOK {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	groups, err := h.Store.Associations()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].BSSID != "a0:b1:c2:d3:e4:f5" ||
		len(groups[0].Stations) != 1 || groups[0].Stations[0].BSSID != "02:11:22:33:44:55" {
		t.Fatalf("association not retained: %+v", groups)
	}
}

func TestRecordsRejectMalformedAssociatedBSSID(t *testing.T) {
	_, mux, token := approvedMux(t)
	for _, bad := range []string{"a0b1c2d3e4f5", "a0:b1:c2:d3:e4", "zz:b1:c2:d3:e4:f5", "a0-b1-c2-d3-e4-f5"} {
		body := `{"schema":2,"records":[{"seq":1,"bssid":"02:11:22:33:44:55","associated_bssid":"` + bad + `"}]}`
		if w := postRecords(mux, token, body); w.Code != http.StatusBadRequest {
			t.Fatalf("%q: got %d, want 400", bad, w.Code)
		}
	}
}

func TestUnparseableCaptureIsArchivedWithReceipt(t *testing.T) {
	_, mux, token := approvedMux(t)
	data := []byte("not a pcapng capture")
	r := httptest.NewRequest("POST", "/v1/import-pcap", strings.NewReader(string(data)))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-Filename", "drive-00000001.pcapng")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	sum := sha256.Sum256(data)
	if w.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(w.Body.String(), `"archived_as":"`+hex.EncodeToString(sum[:])+`"`) {
		t.Fatalf("got %d %s, want 422 with archived_as", w.Code, w.Body)
	}
}

func TestRecordsRejectSchemaOne(t *testing.T) {
	_, mux, token := approvedMux(t)
	body := `{"schema":1,"records":[{"seq":1,"bssid":"02:11:22:33:44:55"}]}`
	if w := postRecords(mux, token, body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "schema 2") {
		t.Fatalf("schema 1: got %d %s, want 400 naming schema 2", w.Code, w.Body)
	}
}

func TestRecordsLowercaseBSSIDSoAPSSIDJoins(t *testing.T) {
	h, mux, token := approvedMux(t)
	body := `{"schema":2,"records":[` +
		`{"seq":1,"type":"t","bssid":"A0:B1:C2:D3:E4:F5","ssid":"HomeNet"},` +
		`{"seq":2,"type":"t","bssid":"02:11:22:33:44:55","associated_bssid":"a0:b1:c2:d3:e4:f5"}]}`
	if w := postRecords(mux, token, body); w.Code != http.StatusOK {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	groups, err := h.Store.Associations()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].SSID != "HomeNet" {
		t.Fatalf("AP SSID lost across letter case: %+v", groups)
	}
	if w := postRecords(mux, token, `{"schema":2,"records":[{"seq":3,"bssid":"not-a-mac"}]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed bssid: got %d, want 400", w.Code)
	}
}
