package analysis

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// ---- capture builder: the exact layout RFScout's capture.c writes ----

type capBuilder struct{ buf bytes.Buffer }

func le16(b []byte, v uint16) { binary.LittleEndian.PutUint16(b, v) }
func le32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }

func (c *capBuilder) block(typ uint32, body []byte) {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	n := uint32(12 + len(body))
	h := make([]byte, 8)
	le32(h, typ)
	le32(h[4:], n)
	c.buf.Write(h)
	c.buf.Write(body)
	t := make([]byte, 4)
	le32(t, n)
	c.buf.Write(t)
}

func newCapture() *capBuilder {
	c := &capBuilder{}
	shb := make([]byte, 16)
	le32(shb, 0x1A2B3C4D)
	le16(shb[4:], 1)
	binary.LittleEndian.PutUint64(shb[8:], ^uint64(0))
	c.block(blockSHB, shb)
	for _, lt := range []uint16{127, 201} {
		idb := make([]byte, 8)
		le16(idb, lt)
		le32(idb[4:], 0)
		c.block(blockIDB, idb)
	}
	return c
}

var t0 = time.Date(2026, 11, 14, 22, 0, 0, 0, time.UTC)

func (c *capBuilder) packet(iface uint32, at time.Duration, data []byte, lat, lon float64) {
	ts := uint64(t0.Add(at).UnixMicro())
	body := make([]byte, 20)
	le32(body, iface)
	le32(body[4:], uint32(ts>>32))
	le32(body[8:], uint32(ts))
	le32(body[12:], uint32(len(data)))
	le32(body[16:], uint32(len(data)))
	body = append(body, data...)
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	if lat != 0 || lon != 0 {
		opt := make([]byte, 24)
		le16(opt, 2989)
		le16(opt[2:], 20)
		le32(opt[4:], 55922)
		opt[8], opt[9] = 'G', 1
		le16(opt[10:], 16)
		le32(opt[12:], 0x06)
		le32(opt[16:], uint32(int64(lon*1e7)+1_800_000_000))
		le32(opt[20:], uint32(int64(lat*1e7)+1_800_000_000))
		body = append(body, opt...)
	}
	c.block(blockEPB, body)
}

// wifi wraps an 802.11 frame the way build_radio_packet does: a 16-byte
// Radiotap header (flags with FCS, channel, signal, noise) and a trailing FCS.
func (c *capBuilder) wifi(at time.Duration, frame []byte, rssi int8, ch int, lat, lon float64) {
	h := make([]byte, 16)
	le16(h[2:], 16)
	le32(h[4:], 1<<1|1<<3|1<<5|1<<6)
	h[8] = 0x10
	le16(h[10:], uint16(2407+5*ch))
	le16(h[12:], 0x0080)
	h[14] = byte(rssi)
	h[15] = 0xA1 // -95 dBm noise
	pkt := append(h, frame...)
	pkt = append(pkt, 0xde, 0xad, 0xbe, 0xef) // FCS
	c.packet(0, at, pkt, lat, lon)
}

// ble wraps advertising data as the HCI H4 LE Advertising Report event the
// firmware synthesizes; addr is in display order.
func (c *capBuilder) ble(at time.Duration, addr MAC, addrType byte, data []byte, rssi int8, lat, lon float64) {
	out := make([]byte, 19+len(data))
	out[3] = 1
	out[4] = 4
	out[5] = 0x3e
	out[6] = byte(len(data) + 12)
	out[7] = 2
	out[8] = 1
	out[9] = 0
	out[10] = addrType
	for i := 0; i < 6; i++ {
		out[11+i] = addr[5-i]
	}
	out[17] = byte(len(data))
	copy(out[18:], data)
	out[18+len(data)] = byte(rssi)
	c.packet(1, at, out, lat, lon)
}

func mac(s string) MAC {
	var m MAC
	for i := 0; i < 6; i++ {
		var b byte
		for _, ch := range s[i*3 : i*3+2] {
			b <<= 4
			switch {
			case ch >= '0' && ch <= '9':
				b |= byte(ch - '0')
			default:
				b |= byte(ch-'a') + 10
			}
		}
		m[i] = b
	}
	return m
}

func beacon(bssid MAC, ssid string, ies ...[]byte) []byte {
	f := make([]byte, 24+12)
	f[0] = 0x80
	copy(f[4:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[10:], bssid[:])
	copy(f[16:], bssid[:])
	le16(f[24+8:], 100)
	cap := uint16(0x0001)
	if len(ies) > 0 {
		cap |= 0x0010
	}
	le16(f[24+10:], cap)
	f = append(f, 0, byte(len(ssid)))
	f = append(f, ssid...)
	for _, ie := range ies {
		f = append(f, ie...)
	}
	return f
}

func rsnIE(akms ...byte) []byte {
	b := []byte{48, 0, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, byte(len(akms)), 0}
	for _, a := range akms {
		b = append(b, 0x00, 0x0f, 0xac, a)
	}
	b[1] = byte(len(b) - 2)
	return b
}

// dataToDS is a QoS data frame from station to AP.
func dataToDS(sta, ap MAC, payload []byte) []byte {
	f := make([]byte, 26)
	f[0] = 0x88
	f[1] = 0x01
	copy(f[4:], ap[:])
	copy(f[10:], sta[:])
	copy(f[16:], ap[:])
	return append(f, payload...)
}

func dataFromDS(ap, sta MAC, payload []byte) []byte {
	f := make([]byte, 26)
	f[0] = 0x88
	f[1] = 0x02
	copy(f[4:], sta[:])
	copy(f[10:], ap[:])
	copy(f[16:], ap[:])
	return append(f, payload...)
}

func eapolKey(info uint16) []byte {
	p := []byte{0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e, 2, 3, 0, 95}
	d := make([]byte, 95)
	d[0] = 2
	binary.BigEndian.PutUint16(d[1:], info)
	return append(p, d...)
}

// ---- tests ----

func TestEmbeddedDatabase(t *testing.T) {
	db, err := Facts()
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Facts) < 100 || len(db.Signatures) < 10 {
		t.Fatalf("unexpectedly small database: %d facts, %d signatures", len(db.Facts), len(db.Signatures)-1)
	}
	for i, f := range db.Facts {
		if f.ID != i+1 || f.Signature < 1 || f.Class == "" {
			t.Fatalf("fact %d malformed: %+v", i, f)
		}
	}
	if VendorCount() < 50000 {
		t.Fatalf("IEEE registry too small: %d", VendorCount())
	}
}

func TestVendorLongestPrefix(t *testing.T) {
	if v := Vendor(mac("00:40:8c:00:00:01"), false); v == "" {
		t.Error("expected a vendor for 00:40:8c (Axis)")
	}
	if v := Vendor(mac("02:40:8c:00:00:01"), false); v != "" {
		t.Errorf("locally administered address got vendor %q", v)
	}
	if v := Vendor(mac("00:40:8c:00:00:01"), true); v != "" {
		t.Errorf("BLE random address got vendor %q", v)
	}
}

const testCSV = `type,brand,signal,value,weight,provenance,decoder,notes
BODY,Cam,ssid_regex,^Cam-[0-9]{4}$,2,x,,
BODY,Cam,ssid_regex,^CAM_\d{2}$,4,x,,
BODY,Cam,oui,AABBCC,1,x,,
ALPR,Flock,name_contains,flock,2,x,,
ALPR,Flock,company_id,09C8,1,x,,
TRACKER,Apple Find My,decoded_protocol,apple_findmy,4,x,apple_findmy,
`

func TestRegexAndScoringParity(t *testing.T) {
	db, err := ParseDatabase([]byte(testCSV))
	if err != nil {
		t.Fatal(err)
	}
	match := func(o Observation) map[int]bool {
		m := map[int]bool{}
		for _, id := range db.Match(o) {
			m[id] = true
		}
		return m
	}
	// Full-match, case-sensitive, ASCII only, AP observations only.
	ap := Observation{Address: mac("aa:bb:cc:00:00:01"), WiFiAP: true, SSID: []byte("Cam-1234")}
	if got := match(ap); !got[1] || got[2] || !got[3] {
		t.Fatalf("Cam-1234 matched %v", got)
	}
	for _, bad := range []string{"Cam-12345", "cam-1234", "Cam-12a4", "xCam-1234", "Cam-123\xc3\xa9"} {
		if match(Observation{WiFiAP: true, SSID: []byte(bad)})[1] {
			t.Errorf("%q should not match", bad)
		}
	}
	if match(Observation{SSID: []byte("Cam-1234")})[1] {
		t.Error("SSID facts must only match AP observations")
	}
	// Alternative SSIDs of one signature count only the strongest.
	r := db.Evaluate(map[int]bool{1: true, 2: true, 3: true})
	if r.Score != 4+1 || r.Brand != "Cam" || r.Class != "Body camera" {
		t.Fatalf("score %+v", r)
	}
	// Name contains is case-insensitive; equal scores keep the earlier signature.
	if !match(Observation{HasName: true, Name: []byte("My FLOCK unit")})[4] {
		t.Error("name_contains should be case-insensitive")
	}
	tie := db.Evaluate(map[int]bool{2: true, 4: true, 5: true})
	if tie.Signature != 1 {
		t.Fatalf("tie should keep the earlier signature, got %+v", tie)
	}
	if got := r.Classification(ThresholdDistinctive); got != "" {
		t.Errorf("score 5 should not be Distinctive, got %q", got)
	}
}

func TestRegexRejectsUnsupportedSyntax(t *testing.T) {
	for _, p := range []string{"Cam$", "^Cam", "^(a|b)$", "^a*$", "^.$", "^[^a]$", "^a{40}$"} {
		if _, err := compileBoundedRegex(p, 1); err == nil {
			t.Errorf("%q should be rejected", p)
		}
	}
}

func TestEmissionsFollowFirmwareRoles(t *testing.T) {
	sta, ap := mac("10:22:33:44:55:66"), mac("aa:bb:cc:dd:ee:ff")
	fr, ok := ParseFrame(dataToDS(sta, ap, nil))
	if !ok {
		t.Fatal("parse")
	}
	em := Emissions(fr)
	if len(em) != 2 || em[0].MAC != sta || em[0].BSSID == nil || *em[0].BSSID != ap || em[1].MAC != ap || em[1].IsAP {
		t.Fatalf("to-DS emissions %+v", em)
	}
	fr, _ = ParseFrame(dataFromDS(ap, sta, nil))
	em = Emissions(fr)
	if len(em) != 2 || em[0].MAC != ap || em[1].MAC != sta || em[1].BSSID == nil {
		t.Fatalf("from-DS emissions %+v", em)
	}
	fr, _ = ParseFrame(beacon(ap, "x"))
	em = Emissions(fr)
	if len(em) != 1 || !em[0].IsAP {
		t.Fatalf("beacon emissions %+v", em)
	}
	// ACK frames carry one address and emit nothing.
	ack := []byte{0xd4, 0, 0, 0, 1, 2, 3, 4, 5, 6}
	fr, ok = ParseFrame(ack)
	if !ok || len(Emissions(fr)) != 0 {
		t.Fatal("ACK should parse and emit nothing")
	}
}

func TestAPAuthClassification(t *testing.T) {
	ap := mac("aa:bb:cc:dd:ee:01")
	cases := []struct {
		frame []byte
		want  string
	}{
		{beacon(ap, "open"), AuthOpen},
		{beacon(ap, "psk", rsnIE(2)), AuthWPA2PSK},
		{beacon(ap, "trans", rsnIE(2, 8)), AuthWPA2WPA3},
		{beacon(ap, "sae", rsnIE(8)), AuthWPA3SAE},
		{beacon(ap, "ent", rsnIE(1)), AuthEnterprise},
		{beacon(ap, "owe", rsnIE(18)), AuthOWE},
	}
	for _, c := range cases {
		got, ok := ParseAPObservation(c.frame)
		if !ok || got.Auth != c.want {
			t.Errorf("%s: got %q ok=%v, want %q", c.frame[38:38+c.frame[37]], got.Auth, ok, c.want)
		}
	}
	// Duplicate SSID elements are rejected, as in the firmware.
	bad := append(beacon(ap, "a"), 0, 1, 'b')
	if _, ok := ParseAPObservation(bad); ok {
		t.Error("duplicate SSID should be rejected")
	}
}

func findMyAdvert() []byte {
	payload := make([]byte, 27)
	payload[0], payload[1] = 0x12, 0x19
	d := []byte{2, 0x01, 0x06, byte(1 + 2 + len(payload)), 0xFF, 0x4C, 0x00}
	return append(d, payload...)
}

func TestBLEValidators(t *testing.T) {
	a := ParseAdvertisement(findMyAdvert())
	if a.Decoded&DecodedAppleFindMy == 0 || a.CompanyID != 0x004C || len(a.MfgData) != 24 {
		t.Fatalf("Find My not validated: %+v", a)
	}
	short := findMyAdvert()
	short[3]-- // 26-byte payload: not Find My
	short = short[:len(short)-1]
	if ParseAdvertisement(short).Decoded != 0 {
		t.Error("truncated Find My payload must not validate")
	}
	hub := append([]byte{byte(3 + 21), 0x16, 0xAA, 0xFE, 0x40}, make([]byte, 20)...)
	if ParseAdvertisement(hub).Decoded&DecodedGoogleFindHub == 0 {
		t.Error("Find Hub not validated")
	}
	name := []byte{6, 0x09, 'F', 'l', 'o', 'c', 'k'}
	if a := ParseAdvertisement(name); !a.HasName || a.Name != "Flock" {
		t.Errorf("name %+v", a)
	}
}

func odidLocation(lat, lon float64) []byte {
	m := make([]byte, 25)
	m[0] = 0x12 // type 1, version 2
	m[1] = 0x20 // airborne
	m[2] = 90   // direction
	m[3] = 40   // 10 m/s
	le32(m[5:], uint32(int32(lat*1e7)))
	le32(m[9:], uint32(int32(lon*1e7)))
	le16(m[15:], uint16((120+1000)*2)) // 120 m geodetic
	return m
}

func TestOpenDroneID(t *testing.T) {
	basic := make([]byte, 25)
	basic[0] = 0x02
	basic[1] = 0x12 // serial number, multirotor
	copy(basic[2:], "1581F5FKD229400")
	sd := append([]byte{0x0D, 7}, odidLocation(38.95, -94.7)...)
	msgs := decodeODIDServiceData(sd)
	if len(msgs) != 1 || msgs[0].Lat == nil || *msgs[0].Lat < 38.94 || *msgs[0].AltGeoM != 120 || msgs[0].Status != "airborne" {
		t.Fatalf("location: %+v", msgs)
	}
	pack := []byte{0x0D, 8, 0xF2, 25, 2}
	pack = append(pack, basic...)
	pack = append(pack, odidLocation(38.95, -94.7)...)
	msgs = decodeODIDServiceData(pack)
	if len(msgs) != 2 || msgs[0].UASID != "1581F5FKD229400" || msgs[0].UAType != "multirotor" {
		t.Fatalf("pack: %+v", msgs)
	}
}

func TestAnalyzeCapture(t *testing.T) {
	c := newCapture()
	ap, sta := mac("aa:bb:cc:dd:ee:ff"), mac("00:40:8c:12:34:56")
	tag := mac("dd:cd:41:cf:20:74")
	lat, lon := 38.95, -94.70
	for i := 0; i < 3; i++ {
		at := time.Duration(i) * time.Second
		c.wifi(at, beacon(ap, "HomeNet", rsnIE(2)), -60, 6, lat+float64(i)*1e-4, lon)
		c.ble(at, tag, 1, findMyAdvert(), -50, lat+float64(i)*1e-4, lon)
	}
	c.wifi(4*time.Second, dataToDS(sta, ap, nil), -70, 6, lat, lon)
	c.wifi(5*time.Second, dataFromDS(ap, sta, eapolKey(0x008a)), -60, 6, lat, lon) // M1
	c.wifi(6*time.Second, dataToDS(sta, ap, eapolKey(0x010a)), -70, 6, lat, lon)   // M2
	// The firmware drops group addresses; a broadcast-addressed data frame
	// must not create a device.
	c.wifi(7*time.Second, dataFromDS(ap, mac("ff:ff:ff:ff:ff:ff"), nil), -60, 6, 0, 0)

	res, err := Analyze(bytes.NewReader(c.buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Packets != 10 || res.Stats.WiFiPackets != 7 || res.Stats.BLEPackets != 3 {
		t.Fatalf("stats %+v", res.Stats)
	}
	apd := res.Devices[Key{MAC: ap}]
	if apd == nil || !apd.IsAP || apd.SSID != "HomeNet" || apd.Auth != AuthWPA2PSK || apd.APChannel != 6 {
		t.Fatalf("AP %+v", apd)
	}
	std := res.Devices[Key{MAC: sta}]
	if std == nil || DeviceKind(std) != "station" || TopAssociation(std) == nil || *TopAssociation(std) != ap || std.Vendor == "" {
		t.Fatalf("station %+v", std)
	}
	tg := res.Devices[Key{MAC: tag, AddrType: 1}]
	if tg == nil || tg.Case.Class != "Tracker" || tg.Case.Classification(ThresholdPossible) != "Tracker" || tg.RandomKind != "static" {
		t.Fatalf("tracker %+v", tg)
	}
	if len(res.Devices) != 3 {
		t.Errorf("devices: %d", len(res.Devices))
	}
	var handshake, surveillance bool
	for _, e := range res.Events {
		handshake = handshake || e.Type == "eapol_handshake" && e.MAC == sta.String() && e.Peer == ap.String()
		surveillance = surveillance || e.Type == "surveillance" && e.MAC == tag.String()
	}
	if !handshake || !surveillance {
		t.Fatalf("events %+v", res.Events)
	}
	// One sample per device per distinct fix.
	n := 0
	for _, s := range res.Samples {
		if s.MAC == tag {
			n++
		}
	}
	if n != 3 {
		t.Errorf("tracker samples: %d", n)
	}
	if len(res.Track) != 4 || res.Stats.Start == nil || !res.Stats.Start.Equal(t0) {
		t.Errorf("track %d start %v", len(res.Track), res.Stats.Start)
	}
}

func TestAnalyzeRejectsNonPCAPNG(t *testing.T) {
	if _, err := Analyze(bytes.NewReader([]byte("definitely not a capture file"))); err == nil {
		t.Fatal("expected an error")
	}
	if Sniff([]byte("short")) == nil {
		t.Fatal("Sniff should reject")
	}
}

func TestTruncatedCaptureKeepsPackets(t *testing.T) {
	c := newCapture()
	ap := mac("aa:bb:cc:dd:ee:ff")
	c.wifi(0, beacon(ap, "x"), -60, 1, 38.9, -94.7)
	c.wifi(time.Second, beacon(ap, "x"), -60, 1, 38.9, -94.7)
	b := c.buf.Bytes()
	res, err := Analyze(bytes.NewReader(b[:len(b)-10]))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Stats.Truncated || res.Stats.Packets != 1 {
		t.Fatalf("stats %+v", res.Stats)
	}
}
