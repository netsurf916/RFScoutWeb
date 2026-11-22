package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

func adminGet(mux *http.ServeMux, path string, auth bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://example.org/rfscout/admin/"+path, nil)
	if auth {
		r.SetBasicAuth("admin", "secret")
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestLogViewer(t *testing.T) {
	mux, s := newTestServer(t)
	if err := s.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	utc := int64(1795367406)
	recs := []store.Record{
		{Seq: 4<<48 | 72<<32 | 2, Type: "log", UTC: &utc, Raw: json.RawMessage(`{"type":"app","app":"DEVICE","event":"enter"}`)},
		{Seq: 4<<48 | 72<<32 | 3, Type: "log", UTC: &utc, Raw: json.RawMessage(`{"type":"upload","result":"failed","http":503}`)},
	}
	if n, err := s.InsertLogs("dev1", recs); err != nil || n != 2 {
		t.Fatalf("insert: %d %v", n, err)
	}

	for _, path := range []string{"logs", "api/logs", "api/logs/facets"} {
		if w := adminGet(mux, path, false); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without credentials: %d", path, w.Code)
		}
	}
	w := adminGet(mux, "logs", true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Device logs") ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatalf("page: %d %s", w.Code, w.Header())
	}
	if w := adminGet(mux, "", true); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "2 log lines") {
		t.Fatalf("device list: %d", w.Code)
	}

	var res struct{ Lines []store.LogLine }
	w = adminGet(mux, "api/logs?q=fail", true)
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || len(res.Lines) != 1 || res.Lines[0].Line != 3 || res.Lines[0].Segment != 72 {
		t.Fatalf("search: %s", w.Body)
	}
	w = adminGet(mux, "api/logs/context?id="+jsonInt(res.Lines[0].ID), true)
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || len(res.Lines) != 2 || res.Lines[0].Line != 2 {
		t.Fatalf("context: %s", w.Body)
	}
	w = adminGet(mux, "api/logs?q="+`%22%29+OR+*`, true) // FTS syntax is quoted away, never an error
	if w.Code != http.StatusOK {
		t.Fatalf("hostile query: %d %s", w.Code, w.Body)
	}
}

func jsonInt(v int64) string { b, _ := json.Marshal(v); return string(b) }
