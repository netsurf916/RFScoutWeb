package ingest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

// A mixed batch lands in four tables, and resending it inserts nothing.
func TestDeviceDataRoutedByType(t *testing.T) {
	h, mux := newTestHandler(t)
	const token = "aaaaaaaaaaaaaaaaaaaa"
	enroll(mux, token)
	if err := h.Store.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	body := `{"schema":3,"records":[
	  {"seq":1,"type":"surveillance_location","bssid":"02:11:22:33:44:55","lat":1,"lon":2},
	  {"seq":1125899906842624,"type":"log","utc":1795367406,"raw":{"type":"app","time":"2026-11-22T17:10:06Z","app":"DEVICE","event":"enter"}},
	  {"seq":844424930131968,"type":"breadcrumb","utc":1795305630,"lat":38.97,"lon":-94.83,"raw":{"type":"breadcrumb","speed_mph":0.24}},
	  {"seq":281474976710656,"type":"hotspot_characterization","utc":1794597198,"bssid":"1c:6a:1b:25:c7:06","ssid":"gateway-w","rssi":-38,
	   "raw":{"type":"characterization","bssid":"1C6A1B25C706","ssid":"gateway-w","auth_mode":7,"status":"green","gateway":16885952,"netmask":16777215,"gateway_mac":"68D79A312A5E","public_ip":"192.0.2.9","colo":"MCI"}},
	  {"seq":1407374883553280,"type":"hotspot_gateway_probe","bssid":"1c:6a:1b:25:c7:06","raw":{"name":"gw-x.http","text":"HTTP status: 301\r\nServer: nginx\r\n"}}
	]}`
	for round, want := range []int{5, 0} {
		w := postRecords(mux, token, body)
		if w.Code != http.StatusOK {
			t.Fatalf("round %d: %d %s", round, w.Code, w.Body)
		}
		var resp recordsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Accepted != want {
			t.Fatalf("round %d: accepted %s, want %d", round, w.Body, want)
		}
	}

	points, err := h.Store.MapPoints()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range points {
		if p.BSSID == "1c:6a:1b:25:c7:06" {
			t.Fatal("a hotspot record reached the surveillance map")
		}
	}

	logs, err := h.Store.SearchLogs(store.LogQuery{Text: "DEVI"})
	if err != nil || len(logs) != 1 || logs[0].App != "DEVICE" || logs[0].Segment != 0 || logs[0].Line != 0 {
		t.Fatalf("log search: %+v %v", logs, err)
	}
	if logs, _ := h.Store.SearchLogs(store.LogQuery{Text: "nothing-like-this"}); len(logs) != 0 {
		t.Fatalf("unexpected match: %+v", logs)
	}

	tracks, err := h.Store.BreadcrumbTracks()
	if err != nil || len(tracks) != 1 || len(tracks[0].Points) != 1 {
		t.Fatalf("tracks: %+v %v", tracks, err)
	}

	ov, err := h.Store.HotspotNetworks()
	if err != nil || len(ov.Networks) != 1 {
		t.Fatalf("hotspots: %+v %v", ov, err)
	}
	n := ov.Networks[0]
	if n.SSID != "gateway-w" || n.Gateway != "192.168.1.1" || n.GatewayMAC != "68:d7:9a:31:2a:5e" || n.Status != "green" ||
		len(n.Members) != 1 || n.Members[0].Probes != 1 || n.Auth != "WPA2/WPA3" {
		t.Fatalf("network: %+v", n)
	}
	b, _, err := h.Store.HotspotDetail("1c:6a:1b:25:c7:06")
	if err != nil || len(b.Gateway) != 1 || b.Gateway[0].Status != "301" || b.Gateway[0].Server != "nginx" {
		t.Fatalf("detail: %+v %v", b, err)
	}
}

func TestOldSchemaRejected(t *testing.T) {
	h, mux := newTestHandler(t)
	const token = "aaaaaaaaaaaaaaaaaaaa"
	enroll(mux, token)
	if err := h.Store.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	w := postRecords(mux, token, `{"schema":2,"records":[{"seq":1,"type":"t"}]}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "schema 3") {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

var _ = httptest.NewRecorder
