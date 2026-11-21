package analysis

import (
	"io"
	"math"
	"sort"
	"strconv"
	"time"
)

// Version identifies the analyzer's output. Bump it whenever a change
// would alter what is extracted from a capture: the server then reanalyzes
// every archive and rebuilds its derived rows.
const Version = 1

// Source bits, as in the firmware's RF_SOURCE_BIT.
const (
	SourceWiFi = 1 << 0
	SourceBLE  = 1 << 1
)

// Key is the firmware's canonical identity: (address type, MAC). Wi-Fi
// observations use address type 0, so a BLE public address and a Wi-Fi
// address that are equal share one identity, as on the device.
type Key struct {
	MAC      MAC
	AddrType uint8
}

// Device is everything one capture says about one identity.
type Device struct {
	Key
	Sources    uint8
	IsAP       bool
	Vendor     string
	Randomized bool
	RandomKind string // BLE random address sub-type

	FirstSeen, LastSeen time.Time
	Packets             int
	BestRSSI            *int
	ChannelMask         uint16
	APChannel           int

	// Wi-Fi access point
	SSID         string
	HiddenSSID   bool
	RevealedSSID string
	Auth         string
	Country      string
	WPS          map[string]string
	Capabilities map[string]bool // ht, vht, he, pmf

	// Wi-Fi station
	Associations map[MAC]int // AP -> frames naming it as the station's BSSID
	LastAssoc    *MAC
	ProbeSSIDs   map[string]int
	Fingerprints map[string]int
	DataFrames   int
	EAPOL        int

	// BLE
	Names        map[string]int
	CompanyIDs   map[uint16]bool
	ServiceUUIDs map[uint16]bool
	UUID128s     map[string]bool
	Tags         map[string]bool
	Decoded      uint8
	TxPower      *int

	// Surveillance case
	Facts        map[int]bool
	Case         CaseResult
	ClassifiedAt time.Time // when the case first reached ThresholdPossible

	ProbeRespSSIDs map[string]bool // SSIDs this BSSID answered probes for (karma)
	lastHasGPS     bool
	lat, lon       float64
}

// Sample is one deduplicated position observation: a device heard at one
// GPS fix, with the strongest RSSI heard there.
type Sample struct {
	Key
	Time     time.Time
	Lat, Lon float64
	RSSI     *int
	Assoc    *MAC
	Packets  int
}

// Event is something notable found in the capture.
type Event struct {
	Type     string         `json:"type"`
	Severity string         `json:"severity"` // info | warn | alert
	Time     time.Time      `json:"time"`
	HasPos   bool           `json:"-"`
	Lat      float64        `json:"lat,omitempty"`
	Lon      float64        `json:"lon,omitempty"`
	MAC      string         `json:"mac,omitempty"`
	Peer     string         `json:"peer,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
}

// RemoteIDReport is one decoded Open Drone ID location report, combined
// with the latest static information heard from the same transmitter.
type RemoteIDReport struct {
	MAC        string
	Time       time.Time
	RxHasPos   bool
	RxLat      float64
	RxLon      float64
	RSSI       *int
	Transport  string // ble | wifi
	Location   *RemoteIDMessage
	BasicID    *RemoteIDMessage
	System     *RemoteIDMessage
	OperatorID string
	SelfID     string
}

// TrackPoint is one receiver position.
type TrackPoint struct {
	Time time.Time `json:"t"`
	Lat  float64   `json:"lat"`
	Lon  float64   `json:"lon"`
}

// Stats summarizes the capture.
type Stats struct {
	Sections        int            `json:"sections"`
	Packets         int            `json:"packets"`
	WiFiPackets     int            `json:"wifi_packets"`
	BLEPackets      int            `json:"ble_packets"`
	Undecodable     int            `json:"undecodable"`
	GPSPackets      int            `json:"gps_packets"`
	FrameTypes      map[string]int `json:"frame_types"`
	Channels        map[int]int    `json:"channels"`
	Start           *time.Time     `json:"start,omitempty"`
	End             *time.Time     `json:"end,omitempty"`
	Relative        bool           `json:"relative_timestamps,omitempty"`
	Truncated       bool           `json:"truncated,omitempty"`
	DistanceKm      float64        `json:"distance_km"`
	Devices         int            `json:"devices"`
	APs             int            `json:"aps"`
	Stations        int            `json:"stations"`
	BLEDevices      int            `json:"ble_devices"`
	Classified      int            `json:"classified"`
	Samples         int            `json:"samples"`
	Events          map[string]int `json:"events"`
	RemoteIDReports int            `json:"remote_id_reports"`
}

// Result is the complete analysis of one capture.
type Result struct {
	Stats    Stats
	Devices  map[Key]*Device
	Samples  []Sample
	Events   []Event
	RemoteID []RemoteIDReport
	Track    []TrackPoint
}

type sampleKey struct {
	Key
	lat, lon float64
}

type handshake struct {
	msgs  [5]bool
	pmkid bool
	first time.Time
	pos   [2]float64
	has   bool
}

type burst struct {
	times   []time.Time
	reasons map[int]int
	broad   int
	lastEvt time.Time
}

type analyzer struct {
	db      *Database
	res     *Result
	samples map[sampleKey]int // index into res.Samples
	// current packet context
	t      time.Time
	hasPos bool
	lat    float64
	lon    float64
	rssi   *int
	ch     int

	handshakes map[[2]MAC]*handshake
	deauth     map[MAC]*burst
	newAPs     []time.Time
	lastFlood  time.Time
	odid       map[MAC]*RemoteIDReport
	odidSeen   map[MAC]bool
	lastTrack  *TrackPoint
}

// Options tunes AnalyzeWith.
type Options struct {
	// Progress, when set, is called every ProgressEvery packets (default
	// 10000) with the number of packets read so far.
	Progress      func(packets int)
	ProgressEvery int
}

// Analyze reads a capture to the end.
func Analyze(r io.Reader) (*Result, error) {
	return AnalyzeWith(r, Options{})
}

// AnalyzeWith is Analyze with options.
func AnalyzeWith(r io.Reader, opt Options) (*Result, error) {
	if opt.ProgressEvery <= 0 {
		opt.ProgressEvery = 10000
	}
	db, err := Facts()
	if err != nil {
		return nil, err
	}
	a := &analyzer{
		db: db,
		res: &Result{Devices: map[Key]*Device{}, Stats: Stats{
			FrameTypes: map[string]int{}, Channels: map[int]int{}, Events: map[string]int{},
		}},
		samples:    map[sampleKey]int{},
		handshakes: map[[2]MAC]*handshake{},
		deauth:     map[MAC]*burst{},
		odid:       map[MAC]*RemoteIDReport{},
	}
	rd := NewReader(r)
	for {
		p, err := rd.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if rd.Blocks == 0 {
				return nil, err
			}
			a.res.Stats.Truncated = true // keep what was read before the damage
			break
		}
		a.packet(p)
		if opt.Progress != nil && a.res.Stats.Packets%opt.ProgressEvery == 0 {
			opt.Progress(a.res.Stats.Packets)
		}
	}
	a.res.Stats.Sections = rd.Sections
	a.res.Stats.Truncated = a.res.Stats.Truncated || rd.Truncated
	a.finish()
	return a.res, nil
}

func (a *analyzer) packet(p *Packet) {
	st := &a.res.Stats
	st.Packets++
	a.t = p.Time
	if p.Relative {
		st.Relative = true
	}
	if st.Start == nil || p.Time.Before(*st.Start) {
		t := p.Time
		st.Start = &t
	}
	if st.End == nil || p.Time.After(*st.End) {
		t := p.Time
		st.End = &t
	}
	a.hasPos, a.lat, a.lon = p.HasGPS, p.Lat, p.Lon
	if p.HasGPS {
		st.GPSPackets++
		a.track()
	}
	switch p.LinkType {
	case LinkTypeRadiotap:
		st.WiFiPackets++
		a.wifi(p.Data)
	case LinkTypeHCIH4:
		st.BLEPackets++
		a.ble(p.Data)
	default:
		st.Undecodable++
	}
}

func (a *analyzer) track() {
	tp := TrackPoint{Time: a.t, Lat: a.lat, Lon: a.lon}
	if l := a.lastTrack; l != nil {
		if l.Lat == tp.Lat && l.Lon == tp.Lon {
			return
		}
		d := Haversine(l.Lat, l.Lon, tp.Lat, tp.Lon)
		if d > 5000 && tp.Time.Sub(l.Time) < 10*time.Second {
			return // a GPS glitch, not travel
		}
		a.res.Stats.DistanceKm += d / 1000
		if tp.Time.Sub(l.Time) < time.Second && d < 5 {
			return
		}
	}
	a.res.Track = append(a.res.Track, tp)
	a.lastTrack = &a.res.Track[len(a.res.Track)-1]
}

func (a *analyzer) device(k Key, src uint8) *Device {
	d := a.res.Devices[k]
	if d == nil {
		d = &Device{Key: k, FirstSeen: a.t, Facts: map[int]bool{}}
		bleRandom := src == SourceBLE && k.AddrType == AddrRandom
		d.Vendor = Vendor(k.MAC, bleRandom)
		d.Randomized = k.MAC.Local() || bleRandom
		if bleRandom {
			d.RandomKind = BLERandomKind(k.MAC)
		}
		a.res.Devices[k] = d
	}
	d.Sources |= src
	if a.t.Before(d.FirstSeen) {
		d.FirstSeen = a.t
	}
	if a.t.After(d.LastSeen) {
		d.LastSeen = a.t
	}
	d.Packets++
	if a.rssi != nil && (d.BestRSSI == nil || *a.rssi > *d.BestRSSI) {
		v := *a.rssi
		d.BestRSSI = &v
	}
	if a.ch >= 1 && a.ch <= 14 {
		d.ChannelMask |= 1 << (a.ch - 1)
	}
	if a.hasPos {
		d.lastHasGPS, d.lat, d.lon = true, a.lat, a.lon
	}
	return d
}

func (a *analyzer) addFacts(d *Device, ids []int) {
	changed := false
	for _, id := range ids {
		if !d.Facts[id] {
			d.Facts[id] = true
			changed = true
		}
	}
	if !changed {
		return
	}
	d.Case = a.db.Evaluate(d.Facts)
	if d.ClassifiedAt.IsZero() && d.Case.Classification(ThresholdPossible) != "" {
		d.ClassifiedAt = a.t
		a.event(Event{Type: "surveillance", Severity: "alert", MAC: d.MAC.String(), Details: map[string]any{
			"class": d.Case.Class, "brand": d.Case.Brand, "score": d.Case.Score, "facts": d.Case.Facts,
		}})
	}
}

func (a *analyzer) sample(d *Device) {
	if !a.hasPos {
		return
	}
	sk := sampleKey{Key: d.Key, lat: a.lat, lon: a.lon}
	if i, ok := a.samples[sk]; ok {
		s := &a.res.Samples[i]
		s.Packets++
		if a.rssi != nil && (s.RSSI == nil || *a.rssi > *s.RSSI) {
			v := *a.rssi
			s.RSSI = &v
		}
		if d.LastAssoc != nil {
			s.Assoc = d.LastAssoc
		}
		return
	}
	s := Sample{Key: d.Key, Time: a.t, Lat: a.lat, Lon: a.lon, Packets: 1, Assoc: d.LastAssoc}
	if a.rssi != nil {
		v := *a.rssi
		s.RSSI = &v
	}
	a.samples[sk] = len(a.res.Samples)
	a.res.Samples = append(a.res.Samples, s)
}

func (a *analyzer) event(e Event) {
	if e.Time.IsZero() {
		e.Time = a.t
	}
	if a.hasPos && !e.HasPos {
		e.HasPos, e.Lat, e.Lon = true, a.lat, a.lon
	}
	a.res.Events = append(a.res.Events, e)
	a.res.Stats.Events[e.Type]++
}

func frameTypeName(fr Frame) string {
	switch fr.Type {
	case TypeMgmt:
		switch fr.Subtype {
		case SubBeacon:
			return "beacon"
		case SubProbeReq:
			return "probe_request"
		case SubProbeResp:
			return "probe_response"
		case SubAssocReq, SubReassocReq:
			return "association_request"
		case SubAssocResp, SubReassocResp:
			return "association_response"
		case SubAuth:
			return "authentication"
		case SubDeauth:
			return "deauthentication"
		case SubDisassoc:
			return "disassociation"
		case SubAction:
			return "action"
		}
		return "management_other"
	case TypeData:
		if fr.Subtype&0x4 != 0 {
			return "null_data"
		}
		return "data"
	case TypeCtrl:
		return "control"
	}
	return "other"
}

func (a *analyzer) wifi(pkt []byte) {
	rt, frame, ok := ParseRadiotap(pkt)
	if !ok || rt.BadFCS {
		a.res.Stats.Undecodable++
		return
	}
	a.rssi, a.ch = rt.Signal, rt.Channel
	a.res.Stats.Channels[rt.Channel]++
	fr, ok := ParseFrame(frame)
	if !ok {
		a.res.Stats.Undecodable++
		return
	}
	a.res.Stats.FrameTypes[frameTypeName(fr)]++

	// Firmware-parity observations.
	for _, e := range Emissions(fr) {
		if e.MAC.Zero() {
			continue // the firmware keeps it; it is never a real device
		}
		d := a.device(Key{MAC: e.MAC}, SourceWiFi)
		if e.IsAP {
			d.IsAP = true
			d.LastAssoc = nil // a station acting as an AP drops its association
			if a.ch > 0 {
				d.APChannel = a.ch
			}
		} else if e.BSSID != nil {
			b := *e.BSSID
			d.LastAssoc = &b
			if d.Associations == nil {
				d.Associations = map[MAC]int{}
			}
			d.Associations[b]++
		}
		if len(d.Facts) == 0 && d.Packets == 1 {
			a.addFacts(d, a.db.Match(Observation{Address: e.MAC}))
		}
		a.sample(d)
	}
	// The firmware's AP sink: strict beacon / probe response decoding.
	if fr.Type == TypeMgmt && (fr.Subtype == SubBeacon || fr.Subtype == SubProbeResp) {
		if ap, ok := ParseAPObservation(frame); ok {
			d := a.device(Key{MAC: ap.BSSID}, SourceWiFi)
			d.Packets-- // already counted by its emission
			d.IsAP = true
			d.Auth = ap.Auth
			if len(ap.SSID) > 0 {
				d.SSID = SSIDString(ap.SSID)
				a.addFacts(d, a.db.Match(Observation{Address: ap.BSSID, WiFiAP: true, SSID: ap.SSID}))
			} else if fr.Subtype == SubBeacon {
				d.HiddenSSID = true
			}
		}
	}
	switch fr.Type {
	case TypeMgmt:
		a.mgmt(fr)
	case TypeData:
		a.data(fr)
	}
}

func (a *analyzer) mgmt(fr Frame) {
	body := fr.Body
	var ies []IE
	switch fr.Subtype {
	case SubBeacon, SubProbeResp:
		if len(body) >= 12 {
			ies = ParseIEs(body[12:])
		}
	case SubProbeReq:
		ies = ParseIEs(body)
	case SubAssocReq:
		if len(body) >= 4 {
			ies = ParseIEs(body[4:])
		}
	case SubReassocReq:
		if len(body) >= 10 {
			ies = ParseIEs(body[10:])
		}
	}
	mi := ParseMgmtIEs(ies)
	tx := fr.Transmitter
	switch fr.Subtype {
	case SubBeacon, SubProbeResp:
		if fr.BSSID == nil || fr.BSSID.Group() {
			return
		}
		d := a.res.Devices[Key{MAC: *fr.BSSID}]
		if d == nil {
			return
		}
		if mi.Country != "" {
			d.Country = mi.Country
		}
		if mi.WPS != nil {
			if d.WPS == nil {
				d.WPS = map[string]string{}
			}
			for k, v := range mi.WPS {
				d.WPS[k] = v
			}
		}
		caps := map[string]bool{"ht": mi.HT, "vht": mi.VHT, "he": mi.HE, "pmf": mi.PMF}
		for k, v := range caps {
			if v {
				if d.Capabilities == nil {
					d.Capabilities = map[string]bool{}
				}
				d.Capabilities[k] = true
			}
		}
		if fr.Subtype == SubBeacon && d.FirstSeen.Equal(a.t) {
			a.newAP()
		}
		if fr.Subtype == SubProbeResp && mi.HasSSID && len(mi.SSID) > 0 {
			s := SSIDString(mi.SSID)
			if d.ProbeRespSSIDs == nil {
				d.ProbeRespSSIDs = map[string]bool{}
			}
			if len(d.ProbeRespSSIDs) < 256 {
				d.ProbeRespSSIDs[s] = true
			}
			if d.HiddenSSID && d.SSID == "" {
				d.RevealedSSID = s
			}
		}
		if len(mi.RemoteID) > 0 {
			a.remoteID(*fr.BSSID, "wifi", decodeODIDWiFi(mi.RemoteID))
		}
	case SubProbeReq:
		if tx == nil || tx.Group() {
			return
		}
		d := a.res.Devices[Key{MAC: *tx}]
		if d == nil {
			return
		}
		if mi.HasSSID && len(mi.SSID) > 0 {
			if d.ProbeSSIDs == nil {
				d.ProbeSSIDs = map[string]int{}
			}
			if len(d.ProbeSSIDs) < 256 {
				d.ProbeSSIDs[SSIDString(mi.SSID)]++
			}
		}
		if fp := ProbeFingerprint(ies); fp != "" {
			if d.Fingerprints == nil {
				d.Fingerprints = map[string]int{}
			}
			d.Fingerprints[fp]++
		}
	case SubAssocReq, SubReassocReq:
		if fr.BSSID == nil || !mi.HasSSID || len(mi.SSID) == 0 {
			return
		}
		if ap := a.res.Devices[Key{MAC: *fr.BSSID}]; ap != nil && ap.HiddenSSID && ap.SSID == "" {
			ap.RevealedSSID = SSIDString(mi.SSID)
		}
	case SubDeauth, SubDisassoc:
		if tx == nil || len(body) < 2 {
			return
		}
		reason := int(body[0]) | int(body[1])<<8
		b := a.deauth[*tx]
		if b == nil {
			b = &burst{reasons: map[int]int{}}
			a.deauth[*tx] = b
		}
		b.times = append(b.times, a.t)
		b.reasons[reason]++
		if fr.Receiver != nil && fr.Receiver.Group() {
			b.broad++
		}
		// Keep a 10 s window.
		cut := 0
		for cut < len(b.times) && a.t.Sub(b.times[cut]) > 10*time.Second {
			cut++
		}
		b.times = b.times[cut:]
		if len(b.times) >= 20 && (b.lastEvt.IsZero() || a.t.Sub(b.lastEvt) > time.Minute) {
			b.lastEvt = a.t
			peer := ""
			if fr.BSSID != nil {
				peer = fr.BSSID.String()
			}
			reasons := map[string]int{}
			for r, n := range b.reasons {
				reasons[itoa(r)] = n
			}
			a.event(Event{Type: "deauth_flood", Severity: "warn", MAC: tx.String(), Peer: peer, Details: map[string]any{
				"frames_10s": len(b.times), "broadcast": b.broad, "reasons": reasons, "channel": a.ch,
			}})
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func (a *analyzer) newAP() {
	a.newAPs = append(a.newAPs, a.t)
	cut := 0
	for cut < len(a.newAPs) && a.t.Sub(a.newAPs[cut]) > 10*time.Second {
		cut++
	}
	a.newAPs = a.newAPs[cut:]
	if len(a.newAPs) >= 80 && (a.lastFlood.IsZero() || a.t.Sub(a.lastFlood) > time.Minute) {
		a.lastFlood = a.t
		a.event(Event{Type: "beacon_flood_suspect", Severity: "warn", Details: map[string]any{
			"new_aps_10s": len(a.newAPs), "channel": a.ch,
		}})
	}
}

func (a *analyzer) data(fr Frame) {
	if fr.Protected || fr.Subtype&0x4 != 0 {
		if fr.Protected {
			a.countData(fr)
		}
		return
	}
	a.countData(fr)
	k, ok := ParseEAPOL(fr.Body)
	if !ok || k.Message == 0 {
		return
	}
	// The AP side sends messages 1 and 3.
	var ap, sta *MAC
	if fr.BSSID != nil {
		ap = fr.BSSID
		if fr.FromDS {
			sta = fr.Receiver
		} else {
			sta = fr.Transmitter
		}
	}
	if ap == nil || sta == nil {
		return
	}
	if d := a.res.Devices[Key{MAC: *sta}]; d != nil {
		d.EAPOL++
	}
	key := [2]MAC{*ap, *sta}
	h := a.handshakes[key]
	if h == nil {
		h = &handshake{first: a.t}
		if a.hasPos {
			h.has, h.pos = true, [2]float64{a.lat, a.lon}
		}
		a.handshakes[key] = h
	}
	h.msgs[k.Message] = true
	h.pmkid = h.pmkid || k.PMKID
}

func (a *analyzer) countData(fr Frame) {
	var sta *MAC
	switch {
	case fr.ToDS && !fr.FromDS:
		sta = fr.Transmitter
	case !fr.ToDS && fr.FromDS:
		sta = fr.Receiver
	}
	if sta != nil && !sta.Group() {
		if d := a.res.Devices[Key{MAC: *sta}]; d != nil {
			d.DataFrames++
		}
	}
}

func (a *analyzer) ble(pkt []byte) {
	r, ok := ParseHCIAdvert(pkt)
	if !ok {
		a.res.Stats.Undecodable++
		return
	}
	rssi := r.RSSI
	if rssi == 127 {
		a.rssi = nil
	} else {
		a.rssi = &rssi
	}
	a.ch = 0
	a.res.Stats.FrameTypes["ble_advertisement"]++
	adv := ParseAdvertisement(r.Data)
	d := a.device(Key{MAC: r.Address, AddrType: r.AddrType}, SourceBLE)
	if adv.HasName {
		if d.Names == nil {
			d.Names = map[string]int{}
		}
		if len(d.Names) < 32 {
			d.Names[adv.Name]++
		}
	}
	if adv.HasMfg {
		if d.CompanyIDs == nil {
			d.CompanyIDs = map[uint16]bool{}
		}
		d.CompanyIDs[adv.CompanyID] = true
	}
	for _, u := range adv.ServiceUUIDs {
		if d.ServiceUUIDs == nil {
			d.ServiceUUIDs = map[uint16]bool{}
		}
		d.ServiceUUIDs[u] = true
	}
	for _, u := range adv.UUID128s {
		if d.UUID128s == nil {
			d.UUID128s = map[string]bool{}
		}
		d.UUID128s[u] = true
	}
	for _, t := range adv.Tags {
		if d.Tags == nil {
			d.Tags = map[string]bool{}
		}
		d.Tags[t] = true
	}
	d.Decoded |= adv.Decoded
	if adv.TxPower != nil {
		d.TxPower = adv.TxPower
	}
	a.addFacts(d, a.db.Match(Observation{
		Address: r.Address, HasName: adv.HasName, Name: adv.NameRaw,
		CompanyID: adv.CompanyID, ServiceUUIDs: adv.ServiceUUIDs, UUID128s: adv.UUID128s,
		Decoded: adv.Decoded, HasRemoteID: adv.HasRemoteID,
	}))
	if len(adv.RemoteID) > 0 {
		a.remoteID(r.Address, "ble", adv.RemoteID)
	}
	a.sample(d)
}

func (a *analyzer) remoteID(m MAC, transport string, msgs []RemoteIDMessage) {
	st := a.odid[m]
	if st == nil {
		st = &RemoteIDReport{MAC: m.String(), Transport: transport}
		a.odid[m] = st
	}
	var loc *RemoteIDMessage
	for i := range msgs {
		msg := msgs[i]
		switch msg.Type {
		case 0:
			st.BasicID = &msg
		case 1:
			loc = &msg
		case 3:
			st.SelfID = msg.SelfID
		case 4:
			st.System = &msg
		case 5:
			st.OperatorID = msg.OperatorID
		}
	}
	if loc == nil || loc.Lat == nil {
		return
	}
	n := len(a.res.RemoteID)
	if n > 0 {
		last := &a.res.RemoteID[n-1]
		if last.MAC == st.MAC && a.t.Sub(last.Time) < time.Second {
			return
		}
	}
	rep := *st
	rep.Location = loc
	rep.Time = a.t
	rep.RxHasPos, rep.RxLat, rep.RxLon = a.hasPos, a.lat, a.lon
	if a.rssi != nil {
		v := *a.rssi
		rep.RSSI = &v
	}
	a.res.RemoteID = append(a.res.RemoteID, rep)
	a.res.Stats.RemoteIDReports++
	if !a.odidSeen[m] {
		if a.odidSeen == nil {
			a.odidSeen = map[MAC]bool{}
		}
		a.odidSeen[m] = true
		e := Event{Type: "remote_id", Severity: "alert", MAC: st.MAC, Details: map[string]any{
			"drone_lat": *loc.Lat, "drone_lon": *loc.Lon, "transport": transport,
		}}
		if st.BasicID != nil {
			e.Details["uas_id"] = st.BasicID.UASID
		}
		a.event(e)
	}
}

func (a *analyzer) finish() {
	st := &a.res.Stats
	// Handshakes and PMKIDs.
	keys := make([][2]MAC, 0, len(a.handshakes))
	for k := range a.handshakes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return a.handshakes[keys[i]].first.Before(a.handshakes[keys[j]].first) })
	for _, k := range keys {
		h := a.handshakes[k]
		var msgs []int
		for i := 1; i <= 4; i++ {
			if h.msgs[i] {
				msgs = append(msgs, i)
			}
		}
		crackable := h.msgs[2] && (h.msgs[1] || h.msgs[3])
		if !crackable && !h.pmkid {
			continue
		}
		typ := "eapol_handshake"
		if h.pmkid && !crackable {
			typ = "pmkid"
		}
		e := Event{Type: typ, Severity: "info", Time: h.first, MAC: k[1].String(), Peer: k[0].String(),
			HasPos: h.has, Lat: h.pos[0], Lon: h.pos[1],
			Details: map[string]any{"messages": msgs, "pmkid": h.pmkid, "complete": h.msgs[1] && h.msgs[2] && h.msgs[3] && h.msgs[4]}}
		if ap := a.res.Devices[Key{MAC: k[0]}]; ap != nil && ap.SSID != "" {
			e.Details["ssid"] = ap.SSID
		}
		a.res.Events = append(a.res.Events, e)
		st.Events[typ]++
	}

	// Per-device rollups, karma and evil twins.
	bySSID := map[string][]*Device{}
	for _, d := range a.res.Devices {
		st.Devices++
		switch {
		case d.IsAP:
			st.APs++
		case d.Sources&SourceWiFi != 0:
			st.Stations++
		}
		if d.Sources&SourceBLE != 0 {
			st.BLEDevices++
		}
		if d.Case.Classification(ThresholdPossible) != "" {
			st.Classified++
		}
		if d.IsAP && len(d.ProbeRespSSIDs) >= 4 {
			ssids := make([]string, 0, len(d.ProbeRespSSIDs))
			for s := range d.ProbeRespSSIDs {
				ssids = append(ssids, s)
			}
			sort.Strings(ssids)
			e := Event{Type: "karma_ap_suspect", Severity: "warn", Time: d.FirstSeen, MAC: d.MAC.String(),
				HasPos: d.lastHasGPS, Lat: d.lat, Lon: d.lon,
				Details: map[string]any{"ssids": ssids, "count": len(ssids)}}
			a.res.Events = append(a.res.Events, e)
			st.Events[e.Type]++
		}
		if d.IsAP && d.SSID != "" && d.Auth != "" && d.Auth != AuthUnknown {
			bySSID[d.SSID] = append(bySSID[d.SSID], d)
		}
	}
	ssids := make([]string, 0, len(bySSID))
	for s := range bySSID {
		ssids = append(ssids, s)
	}
	sort.Strings(ssids)
	for _, s := range ssids {
		aps := bySSID[s]
		var open, secured []string
		for _, d := range aps {
			switch d.Auth {
			case AuthOpen, AuthOWE:
				open = append(open, d.MAC.String())
			case AuthWPA2PSK, AuthWPA3SAE, AuthWPA2WPA3, AuthEnterprise, AuthWPA:
				secured = append(secured, d.MAC.String())
			}
		}
		if len(open) > 0 && len(secured) > 0 && len(secured) >= len(open) {
			sort.Strings(open)
			sort.Strings(secured)
			e := Event{Type: "evil_twin_suspect", Severity: "warn", Time: aps[0].FirstSeen, MAC: open[0],
				HasPos: aps[0].lastHasGPS, Lat: aps[0].lat, Lon: aps[0].lon,
				Details: map[string]any{"ssid": s, "open_bssids": open, "secured_bssids": secured}}
			a.res.Events = append(a.res.Events, e)
			st.Events[e.Type]++
		}
	}
	sort.SliceStable(a.res.Events, func(i, j int) bool { return a.res.Events[i].Time.Before(a.res.Events[j].Time) })
	st.Samples = len(a.res.Samples)
	if st.Relative {
		st.Start, st.End = nil, nil
	}
	st.DistanceKm = math.Round(st.DistanceKm*100) / 100
}

// Haversine returns the great-circle distance in meters.
func Haversine(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371000.0
	p1, p2 := lat1*math.Pi/180, lat2*math.Pi/180
	dp, dl := p2-p1, (lon2-lon1)*math.Pi/180
	h := math.Sin(dp/2)*math.Sin(dp/2) + math.Cos(p1)*math.Cos(p2)*math.Sin(dl/2)*math.Sin(dl/2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(h)))
}

// DeviceKind is "ap", "station" or "ble".
func DeviceKind(d *Device) string {
	switch {
	case d.IsAP:
		return "ap"
	case d.Sources&SourceWiFi != 0:
		return "station"
	}
	return "ble"
}

// TopAssociation is the AP a station named most often.
func TopAssociation(d *Device) *MAC {
	var best *MAC
	n := 0
	for m, c := range d.Associations {
		if c > n || c == n && best != nil && m.String() < best.String() {
			mm := m
			best, n = &mm, c
		}
	}
	return best
}
