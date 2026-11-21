package analysis

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"
)

// MAC is a 48-bit address in transmission (display) order.
type MAC [6]byte

func (m MAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// Group reports the multicast/broadcast bit.
func (m MAC) Group() bool { return m[0]&0x01 != 0 }

// Local reports the locally administered bit.
func (m MAC) Local() bool { return m[0]&0x02 != 0 }

// Zero reports an all-zero address.
func (m MAC) Zero() bool { return m == MAC{} }

func macAt(b []byte, off int) *MAC {
	var m MAC
	copy(m[:], b[off:off+6])
	return &m
}

// 802.11 frame types and subtypes.
const (
	TypeMgmt = 0
	TypeCtrl = 1
	TypeData = 2

	SubAssocReq    = 0
	SubAssocResp   = 1
	SubReassocReq  = 2
	SubReassocResp = 3
	SubProbeReq    = 4
	SubProbeResp   = 5
	SubBeacon      = 8
	SubDisassoc    = 10
	SubAuth        = 11
	SubDeauth      = 12
	SubAction      = 13

	SubBAR    = 8
	SubBA     = 9
	SubPSPoll = 10
	SubRTS    = 11
	SubCTS    = 12
	SubACK    = 13
	SubCFEnd  = 14
	SubCFEndA = 15
)

// Frame is the address view of one 802.11 frame, following the firmware's
// parse_wifi_frame (radio_monitor.c): which address is the receiver,
// transmitter and BSSID for each type and DS direction.
type Frame struct {
	Type, Subtype         uint8
	ToDS, FromDS          bool
	Protected             bool
	Receiver, Transmitter *MAC
	BSSID                 *MAC
	Seq                   uint16
	Body                  []byte // after the MAC header (management IEs, data payload)
}

// ParseFrame mirrors the firmware's parse_wifi_frame exactly for the
// address fields, and additionally locates the frame body.
func ParseFrame(f []byte) (Frame, bool) {
	var fr Frame
	if len(f) < 2 {
		return fr, false
	}
	fc := uint16(f[0]) | uint16(f[1])<<8
	fr.Type = uint8(fc>>2) & 3
	fr.Subtype = uint8(fc>>4) & 0xF
	fr.ToDS = fc&(1<<8) != 0
	fr.FromDS = fc&(1<<9) != 0
	fr.Protected = fc&(1<<14) != 0
	order := fc&(1<<15) != 0
	switch fr.Type {
	case TypeMgmt, TypeData:
		if len(f) < 24 {
			return fr, false
		}
		fr.Receiver = macAt(f, 4)
		fr.Transmitter = macAt(f, 10)
		fr.Seq = binary.LittleEndian.Uint16(f[22:24]) >> 4
		hlen := 24
		if fr.Type == TypeMgmt {
			fr.BSSID = macAt(f, 16)
			if order {
				hlen += 4
			}
		} else {
			if fr.ToDS && !fr.FromDS {
				fr.BSSID = macAt(f, 4)
			} else if !fr.ToDS && fr.FromDS {
				fr.BSSID = macAt(f, 10)
			}
			if fr.ToDS && fr.FromDS {
				hlen += 6
			}
			if fr.Subtype&0x8 != 0 { // QoS
				hlen += 2
				if order {
					hlen += 4
				}
			}
		}
		if hlen <= len(f) {
			fr.Body = f[hlen:]
		}
		return fr, true
	case TypeCtrl:
		if fr.Subtype == SubCTS || fr.Subtype == SubACK {
			if len(f) < 10 {
				return fr, false
			}
			fr.Receiver = macAt(f, 4)
			return fr, true
		}
		if len(f) < 16 {
			return fr, false
		}
		fr.Receiver = macAt(f, 4)
		fr.Transmitter = macAt(f, 10)
		switch fr.Subtype {
		case SubPSPoll:
			fr.BSSID = macAt(f, 4)
		case SubCFEnd, SubCFEndA:
			fr.BSSID = macAt(f, 10)
		}
		return fr, true
	}
	return fr, false
}

// Emission is one device observation the firmware would emit for a frame.
type Emission struct {
	MAC   MAC
	IsAP  bool
	BSSID *MAC // association target for a station observation, or nil
}

func same(a, b *MAC) bool { return a != nil && b != nil && *a == *b }

// associationBSSID mirrors the firmware rule: a unicast, non-zero BSSID
// distinct from the station.
func associationBSSID(station, bssid *MAC) bool {
	return station != nil && bssid != nil && !bssid.Group() && !bssid.Zero() && *station != *bssid
}

// Emissions returns the observations the firmware's emit_*_observations
// functions produce for fr, in the same order. Group addresses are dropped
// (emit_mac ignores them).
func Emissions(fr Frame) []Emission {
	var out []Emission
	emit := func(m *MAC, isAP bool, bssid *MAC) {
		if m == nil || m.Group() {
			return
		}
		e := Emission{MAC: *m, IsAP: isAP}
		if !isAP && associationBSSID(m, bssid) {
			b := *bssid
			e.BSSID = &b
		}
		out = append(out, e)
	}
	switch fr.Type {
	case TypeMgmt:
		if fr.Subtype == SubBeacon && fr.BSSID != nil {
			emit(fr.BSSID, true, nil)
			if !same(fr.Transmitter, fr.BSSID) {
				emit(fr.Transmitter, false, nil)
			}
			return out
		}
		emit(fr.Transmitter, false, fr.BSSID)
		if !same(fr.BSSID, fr.Transmitter) {
			emit(fr.BSSID, false, nil)
		}
	case TypeData:
		switch {
		case fr.ToDS && !fr.FromDS:
			emit(fr.Transmitter, false, fr.BSSID)
			emit(fr.BSSID, false, nil)
		case !fr.ToDS && fr.FromDS:
			emit(fr.BSSID, false, nil)
			emit(fr.Receiver, false, fr.BSSID)
		default:
			emit(fr.Transmitter, false, nil)
			if !same(fr.Receiver, fr.Transmitter) {
				emit(fr.Receiver, false, nil)
			}
		}
	case TypeCtrl:
		switch fr.Subtype {
		case SubPSPoll:
			emit(fr.BSSID, false, nil)
			emit(fr.Transmitter, false, fr.BSSID)
		case SubCFEnd, SubCFEndA:
			emit(fr.BSSID, false, nil)
			emit(fr.Receiver, false, nil)
		case SubRTS, SubBAR, SubBA:
			emit(fr.Transmitter, false, nil)
			if !same(fr.Receiver, fr.Transmitter) {
				emit(fr.Receiver, false, nil)
			}
		}
	}
	return out
}

// Access point authentication evidence, matching rfscout_wifi_ap_auth_t.
const (
	AuthUnknown    = "unknown"
	AuthOpen       = "open"
	AuthWEP        = "wep"
	AuthWPA        = "wpa"
	AuthWPA2PSK    = "wpa2_psk"
	AuthWPA3SAE    = "wpa3_sae"
	AuthWPA2WPA3   = "wpa2_wpa3"
	AuthOWE        = "owe"
	AuthEnterprise = "enterprise"
)

// APObservation is the firmware's normalized beacon/probe-response view.
type APObservation struct {
	BSSID MAC
	SSID  []byte // raw bytes; empty for hidden
	Auth  string
}

const (
	akmEnterprise = 1 << iota
	akmPSK
	akmSAE
	akmOWE
)

func parseRSN(ie []byte) (uint32, bool) {
	if len(ie) < 8 || binary.LittleEndian.Uint16(ie) != 1 {
		return 0, false
	}
	c := 6
	ciphers := int(binary.LittleEndian.Uint16(ie[c:]))
	c += 2
	if ciphers == 0 || ciphers > (len(ie)-c)/4 {
		return 0, false
	}
	c += ciphers * 4
	if len(ie)-c < 2 {
		return 0, false
	}
	akms := int(binary.LittleEndian.Uint16(ie[c:]))
	c += 2
	if akms == 0 || akms > (len(ie)-c)/4 {
		return 0, false
	}
	var r uint32
	for i := 0; i < akms; i++ {
		s := ie[c+4*i:]
		if s[0] != 0 || s[1] != 0x0f || s[2] != 0xac {
			continue
		}
		switch s[3] {
		case 1, 3, 5, 11, 12, 13:
			r |= akmEnterprise
		case 2, 4, 6:
			r |= akmPSK
		case 8, 9:
			r |= akmSAE
		case 18:
			r |= akmOWE
		}
	}
	return r, true
}

func classifyAuth(privacy, rsn bool, akm uint32, legacyWPA bool) string {
	switch {
	case rsn:
		switch {
		case akm == akmOWE && !legacyWPA:
			return AuthOWE
		case akm&akmEnterprise != 0:
			return AuthEnterprise
		case akm&akmOWE == 0 && !legacyWPA:
			switch {
			case akm&(akmPSK|akmSAE) == akmPSK|akmSAE:
				return AuthWPA2WPA3
			case akm&akmSAE != 0:
				return AuthWPA3SAE
			case akm&akmPSK != 0:
				return AuthWPA2PSK
			}
		}
		return AuthUnknown
	case legacyWPA:
		return AuthWPA
	case privacy:
		return AuthWEP
	}
	return AuthOpen
}

// ParseAPObservation ports wifi_ap_observation_parse: a strict decoder that
// rejects malformed IEs, duplicate SSID/RSN elements, bad RSN suites and
// group BSSIDs. frame excludes the FCS.
func ParseAPObservation(frame []byte) (APObservation, bool) {
	var ap APObservation
	const ieOff = 36
	if len(frame) < ieOff {
		return ap, false
	}
	ctl := frame[0]
	if ctl != 0x80 && ctl != 0x50 {
		return ap, false
	}
	copy(ap.BSSID[:], frame[16:22])
	if ap.BSSID.Group() {
		return ap, false
	}
	privacy := binary.LittleEndian.Uint16(frame[34:])&0x0010 != 0
	var rsn, legacyWPA, ssidSeen bool
	var akm uint32
	c := ieOff
	for c < len(frame) {
		if len(frame)-c < 2 {
			return ap, false
		}
		id, l := frame[c], int(frame[c+1])
		c += 2
		if l > len(frame)-c {
			return ap, false
		}
		p := frame[c : c+l]
		switch {
		case id == 0:
			if ssidSeen || l > 32 {
				return ap, false
			}
			ssidSeen = true
			if l > 0 && !containsZero(p) {
				ap.SSID = append([]byte(nil), p...)
			}
		case id == 48:
			if rsn {
				return ap, false
			}
			a, ok := parseRSN(p)
			if !ok {
				return ap, false
			}
			akm, rsn = a, true
		case id == 221 && l >= 4 && p[0] == 0 && p[1] == 0x50 && p[2] == 0xf2 && p[3] == 1:
			legacyWPA = true
		}
		c += l
	}
	ap.Auth = classifyAuth(privacy, rsn, akm, legacyWPA)
	return ap, true
}

func containsZero(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

// IE is one information element.
type IE struct {
	ID   uint8
	Data []byte
}

// ParseIEs leniently walks an IE list, stopping at the first truncated one.
func ParseIEs(b []byte) []IE {
	var out []IE
	for len(b) >= 2 {
		l := int(b[1])
		if 2+l > len(b) {
			break
		}
		out = append(out, IE{ID: b[0], Data: b[2 : 2+l]})
		b = b[2+l:]
	}
	return out
}

// SSIDString renders raw SSID bytes safely for storage and display.
func SSIDString(b []byte) string {
	if len(b) > 32 {
		b = b[:32]
	}
	if utf8.Valid(b) {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return '?'
			}
			return r
		}, string(b))
	}
	return strings.ToValidUTF8(string(b), "?")
}

// MgmtInfo is what the lenient parser extracts from management frame IEs.
type MgmtInfo struct {
	SSID       []byte
	HasSSID    bool
	DSChannel  int
	Country    string
	WPS        map[string]string
	VendorIEs  []string // "oui:type"
	RemoteID   []byte   // ASTM F3411 Wi-Fi beacon message pack payload
	HT, VHT    bool
	HE         bool
	PMF        bool // RSN capabilities MFP required/capable
	RSNPresent bool
}

// ParseMgmtIEs extracts informational fields from an IE list.
func ParseMgmtIEs(ies []IE) MgmtInfo {
	var mi MgmtInfo
	for _, ie := range ies {
		d := ie.Data
		switch ie.ID {
		case 0:
			if !mi.HasSSID {
				mi.HasSSID = true
				mi.SSID = d
			}
		case 3:
			if len(d) >= 1 {
				mi.DSChannel = int(d[0])
			}
		case 7:
			if len(d) >= 2 && d[0] >= 'A' && d[0] <= 'Z' && d[1] >= 'A' && d[1] <= 'Z' {
				mi.Country = string(d[:2])
			}
		case 45:
			mi.HT = true
		case 191:
			mi.VHT = true
		case 255:
			if len(d) >= 1 && d[0] == 35 {
				mi.HE = true
			}
		case 48:
			mi.RSNPresent = true
			if caps, ok := rsnCapabilities(d); ok && caps&0x00c0 != 0 {
				mi.PMF = true
			}
		case 221:
			if len(d) >= 4 {
				key := fmt.Sprintf("%02x%02x%02x:%d", d[0], d[1], d[2], d[3])
				mi.VendorIEs = append(mi.VendorIEs, key)
				switch {
				case d[0] == 0x00 && d[1] == 0x50 && d[2] == 0xf2 && d[3] == 0x04:
					mi.WPS = parseWPS(d[4:])
				case d[0] == 0xfa && d[1] == 0x0b && d[2] == 0xbc && d[3] == 0x0d:
					mi.RemoteID = d[4:]
				}
			}
		}
	}
	return mi
}

func rsnCapabilities(ie []byte) (uint16, bool) {
	if len(ie) < 8 {
		return 0, false
	}
	c := 6
	n := int(binary.LittleEndian.Uint16(ie[c:]))
	c += 2 + 4*n
	if c+2 > len(ie) {
		return 0, false
	}
	n = int(binary.LittleEndian.Uint16(ie[c:]))
	c += 2 + 4*n
	if c+2 > len(ie) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(ie[c:]), true
}

// WPS attributes that identify the device.
var wpsAttrs = map[uint16]string{
	0x1011: "device_name",
	0x1021: "manufacturer",
	0x1023: "model_name",
	0x1024: "model_number",
	0x1042: "serial_number",
}

func parseWPS(b []byte) map[string]string {
	out := map[string]string{}
	for len(b) >= 4 {
		t := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		if 4+l > len(b) {
			break
		}
		if name, ok := wpsAttrs[t]; ok && l > 0 {
			v := strings.TrimSpace(SSIDStringN(b[4:4+l], 64))
			if v != "" {
				out[name] = v
			}
		}
		b = b[4+l:]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SSIDStringN is SSIDString with a different length cap.
func SSIDStringN(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	s := strings.ToValidUTF8(string(b), "?")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// ProbeFingerprint hashes the parts of a probe request that describe the
// client's radio and driver rather than the network it is looking for:
// the ordered IE IDs, supported rates, HT/VHT/extended capabilities and
// vendor IE identifiers. Randomized MACs from one physical device usually
// keep the same fingerprint. Returns "" when there is too little to hash.
func ProbeFingerprint(ies []IE) string {
	h := sha256.New()
	n := 0
	for _, ie := range ies {
		switch ie.ID {
		case 0, 3: // SSID, DS parameter (channel) vary per probe
			continue
		}
		h.Write([]byte{ie.ID})
		switch ie.ID {
		case 1, 50, 45, 127, 191, 59:
			h.Write(ie.Data)
		case 221:
			if len(ie.Data) >= 4 {
				h.Write(ie.Data[:4])
			}
		case 255:
			if len(ie.Data) >= 1 {
				h.Write(ie.Data[:1])
			}
		}
		n++
	}
	if n < 2 {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// EAPOLKey describes one EAPOL-Key frame of a 4-way handshake.
type EAPOLKey struct {
	Message int  // 1-4, 0 if unrecognized
	PMKID   bool // message 1 carries a PMKID KDE
}

// ParseEAPOL recognizes an unprotected LLC/SNAP EAPOL-Key data payload.
func ParseEAPOL(body []byte) (EAPOLKey, bool) {
	var k EAPOLKey
	if len(body) < 8+4+95 || body[0] != 0xaa || body[1] != 0xaa || body[2] != 0x03 ||
		body[6] != 0x88 || body[7] != 0x8e {
		return k, false
	}
	e := body[8:]
	if e[1] != 3 { // EAPOL-Key
		return k, false
	}
	d := e[4:]
	if d[0] != 2 && d[0] != 254 {
		return k, false
	}
	info := binary.BigEndian.Uint16(d[1:3])
	pairwise := info&0x0008 != 0
	install := info&0x0040 != 0
	ack := info&0x0080 != 0
	mic := info&0x0100 != 0
	secure := info&0x0200 != 0
	if !pairwise {
		return k, false
	}
	switch {
	case ack && !mic:
		k.Message = 1
	case !ack && mic && !secure:
		k.Message = 2
	case ack && mic && install:
		k.Message = 3
	case !ack && mic && secure:
		k.Message = 4
	}
	if k.Message == 1 && len(d) >= 95 {
		kdl := int(binary.BigEndian.Uint16(d[93:95]))
		kd := d[95:]
		if kdl <= len(kd) {
			kd = kd[:kdl]
			for _, ie := range ParseIEs(kd) {
				if ie.ID == 0xdd && len(ie.Data) >= 20 && ie.Data[0] == 0 && ie.Data[1] == 0x0f &&
					ie.Data[2] == 0xac && ie.Data[3] == 4 {
					pm := ie.Data[4:20]
					for _, b := range pm {
						if b != 0 {
							k.PMKID = true
							break
						}
					}
				}
			}
		}
	}
	return k, true
}
