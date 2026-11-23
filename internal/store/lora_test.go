package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// Journal lines as the Hotspotter LoRa scanner writes them.
var loraLines = []string{
	// Meshtastic node info, relayed once.
	`{"schema":1,"type":"lora_packet","utc":1795400000,"lat":38.98,"lon":-94.83,"freq_hz":906875000,"sf":11,"bw_khz":250,"rssi":-97,"snr":6.25,"len":48,"listen":"LongFast","proto":"meshtastic","from":"!A1B2C3D4","to":"broadcast","id":1,"hop_limit":2,"hop_start":3,"want_ack":false,"via_mqtt":false,"channel":8,"next_hop":0,"relay":0,"decoded":true,"port":4,"port_name":"NODEINFO_APP","user_id":"!a1b2c3d4","long_name":"Base\u0000 <b>Camp</b>","short_name":"BC","hw_model":"HELTEC_V3","role":"CLIENT"}`,
	// Its position, heard directly and stronger.
	`{"schema":1,"type":"lora_packet","utc":1795400100,"lat":38.99,"lon":-94.84,"freq_hz":906875000,"sf":11,"bw_khz":250,"rssi":-80,"snr":9,"len":40,"listen":"LongFast","proto":"meshtastic","from":"!a1b2c3d4","to":"broadcast","id":2,"hop_limit":3,"hop_start":3,"decoded":true,"port":3,"port_name":"POSITION_APP","node_lat":39.01,"node_lon":-94.8,"node_alt":300,"precision_bits":32}`,
	// An older position, uploaded late: must not replace the newer one.
	`{"schema":1,"type":"lora_packet","utc":1795300000,"rssi":-110,"proto":"meshtastic","from":"!a1b2c3d4","hop_limit":3,"hop_start":3,"decoded":true,"port_name":"POSITION_APP","node_lat":1,"node_lon":1}`,
	// A second node that never reported a position: placed from observers.
	`{"schema":1,"type":"lora_packet","utc":1795400200,"lat":38.98,"lon":-94.83,"rssi":-105,"proto":"meshtastic","from":"!0000beef","hop_limit":1,"hop_start":3,"decoded":false}`,
	// A LoRaWAN uplink and a join request.
	`{"schema":1,"type":"lora_packet","utc":1795400300,"lat":38.98,"lon":-94.83,"rssi":-115,"proto":"lorawan","mtype":"UnconfirmedDataUp","dev_addr":"260b1234","fctrl":0,"fcnt":7,"payload_len":11,"fport":2}`,
	`{"schema":1,"type":"lora_packet","utc":1795400400,"lat":38.981,"lon":-94.83,"rssi":-118,"proto":"lorawan","mtype":"JoinRequest","join_eui":"70B3D57ED0000000","dev_eui":"0004A30B001C0530","dev_nonce":4660}`,
	// Undecodable, and a forged sender: stored, attributed to no node.
	`{"schema":1,"type":"lora_packet","utc":1795400500,"rssi":-120,"proto":"unknown","payload_hex":"deadbeef"}`,
	`{"schema":1,"type":"lora_packet","utc":1795400600,"rssi":-90,"proto":"meshtastic","from":"<script>"}`,
}

func loraRecords(t *testing.T) []Record {
	t.Helper()
	recs := make([]Record, len(loraLines))
	for i, line := range loraLines {
		var m struct {
			UTC  *int64   `json:"utc"`
			Lat  *float64 `json:"lat"`
			Lon  *float64 `json:"lon"`
			RSSI *int     `json:"rssi"`
		}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		// epoch<<51 | 6<<48 | segment<<32 | line
		recs[i] = Record{Seq: 1<<51 | 6<<48 | int64(i), Type: "lora_packet", UTC: m.UTC, Lat: m.Lat, Lon: m.Lon, RSSI: m.RSSI, Raw: json.RawMessage(line)}
	}
	return recs
}

func openLoraStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, _, err := s.EnrollDevice("dev1", "aaaaaaaaaaaaaaaaaaaa", "", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	return s
}

func loraNodesByKey(t *testing.T, s *Store) (*LoraOverview, map[string]*LoraNode) {
	t.Helper()
	ov, err := s.LoraNodes()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*LoraNode{}
	for _, n := range ov.Nodes {
		by[n.Key] = n
	}
	return ov, by
}

func TestLoraRecordKind(t *testing.T) {
	for typ, want := range map[string]string{"lora_packet": "lora", "lora_anything": "lora", "lora": "record", "hotspot_observation": "hotspot"} {
		if got := RecordKind(typ); got != want {
			t.Errorf("RecordKind(%q) = %q, want %q", typ, got, want)
		}
	}
}

func TestInsertLoraIdempotent(t *testing.T) {
	s := openLoraStore(t)
	recs := loraRecords(t)
	for round, want := range []int{len(recs), 0} {
		if n, err := s.InsertLoraRecords("dev1", recs); err != nil || n != want {
			t.Fatalf("round %d: inserted %d, %v; want %d", round, n, err, want)
		}
	}
	ov, by := loraNodesByKey(t, s)
	if ov.Packets != len(recs) || ov.Unattributed != 2 || len(ov.Nodes) != 4 {
		t.Fatalf("overview: %d packets, %d unattributed, %d nodes", ov.Packets, ov.Unattributed, len(ov.Nodes))
	}
	if n := by["meshtastic:!a1b2c3d4"]; n == nil || n.Packets != 3 {
		t.Fatalf("a resend counted again: %+v", n)
	}
	var records int
	if err := s.db.QueryRow(`SELECT count(*) FROM records`).Scan(&records); err != nil || records != 0 {
		t.Fatalf("records table: %d %v", records, err)
	}
}

func TestLoraNodeDerivation(t *testing.T) {
	s := openLoraStore(t)
	recs := loraRecords(t)
	// Two batches, the newer lines first: the result must not depend on order.
	if _, err := s.InsertLoraRecords("dev1", recs[3:]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertLoraRecords("dev1", recs[:3]); err != nil {
		t.Fatal(err)
	}
	check := func(stage string) {
		_, by := loraNodesByKey(t, s)
		n := by["meshtastic:!a1b2c3d4"]
		if n == nil {
			t.Fatalf("%s: node missing: %v", stage, by)
		}
		if n.ID != "!a1b2c3d4" || n.LongName != "Base <b>Camp</b>" || n.ShortName != "BC" || n.HWModel != "HELTEC_V3" || n.Role != "CLIENT" {
			t.Fatalf("%s: identity %+v", stage, n)
		}
		if n.Packets != 3 || *n.BestRSSI != -80 || n.LastHeard != 1795400100 || n.FirstHeard != 1795300000 || *n.MinHops != 0 || *n.LastHops != 0 {
			t.Fatalf("%s: counters %+v", stage, n)
		}
		if n.Placement != "reported" || *n.Lat != 39.01 || *n.Lon != -94.8 || n.PosUTC != 1795400100 || *n.PrecisionBits != 32 {
			t.Fatalf("%s: position %+v", stage, n)
		}
		if len(n.Observers) != 2 {
			t.Fatalf("%s: observers %+v", stage, n.Observers)
		}

		quiet := by["meshtastic:!0000beef"]
		if quiet == nil || quiet.Placement != "estimated" || quiet.NodeLat != nil || *quiet.MinHops != 2 ||
			*quiet.Lat < 38.979 || *quiet.Lat > 38.981 || quiet.RadiusMeters < 10 {
			t.Fatalf("%s: estimated node %+v", stage, quiet)
		}
		wan := by["lorawan:addr:260B1234"]
		if wan == nil || wan.Protocol != "lorawan" || wan.ID != "260B1234" || wan.MType != "UnconfirmedDataUp" || wan.Placement != "estimated" {
			t.Fatalf("%s: lorawan %+v", stage, wan)
		}
		if join := by["lorawan:eui:0004A30B001C0530"]; join == nil || join.MType != "JoinRequest" || join.Placement != "estimated" {
			t.Fatalf("%s: join %+v", stage, join)
		}
	}
	check("insert")

	// Emptying the derived table rebuilds it from the packets on open.
	if _, err := s.db.Exec(`DELETE FROM lora_nodes`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateLora(); err != nil {
		t.Fatal(err)
	}
	check("rebuild")
}

// A Meshtastic message heard again within loraRepeatWindow, relayed or by
// another receiver, is stored but counted once; the same id much later,
// or from another sender, is a new message.
func TestLoraRepeats(t *testing.T) {
	s := openLoraStore(t)
	if _, _, err := s.EnrollDevice("dev2", "bbbbbbbbbbbbbbbbbbbb", "", "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	rec := func(seq int64, utc int64, from string, id int, rssi int) Record {
		line := fmt.Sprintf(`{"schema":1,"type":"lora_packet","utc":%d,"lat":38.98,"lon":-94.83,"rssi":%d,"proto":"meshtastic","from":"%s","to":"broadcast","id":%d,"hop_limit":1,"hop_start":3,"decoded":false}`,
			utc, rssi, from, id)
		return Record{Seq: 1<<51 | 6<<48 | seq, Type: "lora_packet", UTC: &utc, RSSI: &rssi, Raw: json.RawMessage(line)}
	}
	const t0 = 1795400000
	dev1 := []Record{
		rec(0, t0, "!a1b2c3d4", 7, -100),
		rec(1, t0+3, "!a1b2c3d4", 7, -80),     // relayed copy: a repeat
		rec(2, t0+3600, "!a1b2c3d4", 7, -101), // same id an hour later: new
		rec(3, t0+5, "!0000beef", 7, -90),     // same id, other sender: new
	}
	if n, err := s.InsertLoraRecords("dev1", dev1); err != nil || n != 4 {
		t.Fatalf("dev1: %d %v", n, err)
	}
	if n, err := s.InsertLoraRecords("dev2", []Record{rec(0, t0+1, "!a1b2c3d4", 7, -70)}); err != nil || n != 1 {
		t.Fatalf("dev2: %d %v", n, err)
	}
	check := func(stage string) {
		ov, by := loraNodesByKey(t, s)
		if ov.Packets != 3 || ov.Repeats != 2 {
			t.Fatalf("%s: packets %d repeats %d", stage, ov.Packets, ov.Repeats)
		}
		n := by["meshtastic:!a1b2c3d4"]
		if n == nil || n.Packets != 2 || *n.BestRSSI != -100 || len(n.Observers) != 1 || n.Observers[0].Packets != 2 {
			t.Fatalf("%s: node %+v", stage, n)
		}
		if o := by["meshtastic:!0000beef"]; o == nil || o.Packets != 1 {
			t.Fatalf("%s: other sender %+v", stage, o)
		}
	}
	check("insert")

	// A database from before msg_key: the migration keys and marks them.
	if _, err := s.db.Exec(`UPDATE lora_packets SET msg_key = NULL, is_repeat = 0`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateLora(); err != nil {
		t.Fatal(err)
	}
	check("migrate")
}

func TestCleanLoraText(t *testing.T) {
	long := strings.Repeat("é", 100)
	for in, want := range map[any]string{"a\u0007b\nc": "abc", long: strings.Repeat("é", maxLoraText), 43.0: "43", 1.5: "", true: ""} {
		if got := cleanLoraText(in); got != want {
			t.Errorf("cleanLoraText(%v) = %q, want %q", in, got, want)
		}
	}
}
