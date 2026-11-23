package ingest

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/netsurf916/RFScoutWeb/internal/live"
)

// lora_packet records go to the LoRa tables, never the surveillance map,
// and resending them inserts nothing.
func TestLoraPacketRouted(t *testing.T) {
	h, mux := newTestHandler(t)
	h.Live = live.NewBroker()
	const token = "aaaaaaaaaaaaaaaaaaaa"
	enroll(mux, token)
	if err := h.Store.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	// seq: epoch 0, tag 6 (LoRa), segment 0, line 0.
	body := `{"schema":3,"records":[{"seq":1688849860263936,"type":"lora_packet","utc":1795400000,"lat":38.98,"lon":-94.83,"rssi":-97,
	  "raw":{"schema":1,"type":"lora_packet","utc":1795400000,"lat":38.98,"lon":-94.83,"freq_hz":906875000,"sf":11,"bw_khz":250,"rssi":-97,"snr":6.25,"len":48,"listen":"LongFast",
	    "proto":"meshtastic","from":"!a1b2c3d4","to":"broadcast","id":1,"hop_limit":3,"hop_start":3,"decoded":true,"port":4,"port_name":"NODEINFO_APP","long_name":"Node","short_name":"N","hw_model":"TBEAM","role":"CLIENT"}}]}`
	for round, want := range []int{1, 0} {
		w := postRecords(mux, token, body)
		var resp recordsResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Accepted != want {
			t.Fatalf("round %d: %d %s, want %d accepted", round, w.Code, w.Body, want)
		}
	}
	if points, err := h.Store.MapPoints(); err != nil || len(points) != 0 {
		t.Fatalf("surveillance map: %+v %v", points, err)
	}
	ov, err := h.Store.LoraNodes()
	if err != nil || len(ov.Nodes) != 1 || ov.Nodes[0].LongName != "Node" || ov.Nodes[0].HWModel != "TBEAM" || ov.Nodes[0].Placement != "estimated" {
		t.Fatalf("lora nodes: %+v %v", ov, err)
	}
}
