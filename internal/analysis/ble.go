package analysis

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// BLE address types as reported by HCI.
const (
	AddrPublic = 0
	AddrRandom = 1
)

// Decoded protocol bits, matching rf_decoded_protocol_t.
const (
	DecodedAppleFindMy   = 1 << 0
	DecodedGoogleFindHub = 1 << 1
	DecodedOpenDroneID   = 1 << 2
)

// Firmware limits that affect matching (rf_observation.h).
const (
	bleNameMax        = 31 // RFSCOUT_DEVICE_NAME_MAX - 1
	bleServiceUUIDMax = 12 // RFSCOUT_BLE_SERVICE_UUID_MAX
	bleMfgDataMax     = 24 // RFSCOUT_MFG_DATA_MAX
)

// BLEReport is one LE advertising report recovered from an HCI H4 event.
type BLEReport struct {
	Address   MAC // display order
	AddrType  uint8
	EventType uint8
	RSSI      int
	Data      []byte // advertising data, verbatim
}

// ParseHCIAdvert decodes the frame RFScout's Wardriving app writes for each
// BLE report (capture.c build_radio_packet): a 4-byte direction
// pseudo-header, H4 type 0x04, LE Meta event 0x3E, LE Advertising Report
// subevent 0x02 with one report. Extended Advertising Reports (0x0D) are
// also accepted.
func ParseHCIAdvert(p []byte) (BLEReport, bool) {
	var r BLEReport
	if len(p) < 4+3 {
		return r, false
	}
	p = p[4:]
	if p[0] != 0x04 || p[1] != 0x3e {
		return r, false
	}
	plen := int(p[2])
	ev := p[3:]
	if plen < len(ev) {
		ev = ev[:plen]
	}
	if len(ev) < 2 {
		return r, false
	}
	switch ev[0] {
	case 0x02:
		if ev[1] != 1 || len(ev) < 2+1+1+6+1 {
			return r, false
		}
		rep := ev[2:]
		r.EventType = rep[0]
		r.AddrType = rep[1]
		for i := 0; i < 6; i++ {
			r.Address[i] = rep[2+5-i]
		}
		dl := int(rep[8])
		if 9+dl+1 > len(rep) {
			return r, false
		}
		r.Data = rep[9 : 9+dl]
		r.RSSI = int(int8(rep[9+dl]))
		return r, true
	case 0x0d:
		if ev[1] != 1 || len(ev) < 2+24 {
			return r, false
		}
		rep := ev[2:]
		r.EventType = rep[0]
		r.AddrType = rep[2] & 1
		for i := 0; i < 6; i++ {
			r.Address[i] = rep[3+5-i]
		}
		r.RSSI = int(int8(rep[13]))
		dl := int(rep[23])
		if 24+dl > len(rep) {
			return r, false
		}
		r.Data = rep[24 : 24+dl]
		return r, true
	}
	return r, false
}

// BLEAdvert is the normalized view of one advertisement. The fields up to
// HasRemoteID reproduce the firmware's parse_adv (ble_monitor.c) exactly,
// including its limits, because surveillance matching depends on them.
type BLEAdvert struct {
	Name         string
	NameRaw      []byte // C-string bytes the firmware matches against
	HasName      bool
	ServiceUUIDs []uint16 // first 12 distinct, as the firmware keeps
	UUID128s     []string // canonical uppercase hex, big-endian
	CompanyID    uint16   // last manufacturer AD's company (0 if none)
	HasMfg       bool
	MfgData      []byte // first 24 bytes after the company ID
	Decoded      uint8
	HasRemoteID  bool

	// Server-side extras.
	ServiceData map[uint16][]byte
	MfgFull     []byte
	TxPower     *int
	Flags       *uint8
	Tags        []string // e.g. "ibeacon", "eddystone", "tile", "smarttag"
	RemoteID    []RemoteIDMessage
}

// ParseAdvertisement walks AD structures the way parse_adv does.
func ParseAdvertisement(data []byte) BLEAdvert {
	var a BLEAdvert
	addUUID := func(u uint16) {
		for _, v := range a.ServiceUUIDs {
			if v == u {
				return
			}
		}
		if len(a.ServiceUUIDs) < bleServiceUUIDMax {
			a.ServiceUUIDs = append(a.ServiceUUIDs, u)
		}
	}
	addUUID128 := func(b []byte) {
		var sb strings.Builder
		for i := 15; i >= 0; i-- {
			fmt.Fprintf(&sb, "%02X", b[i])
		}
		a.UUID128s = append(a.UUID128s, sb.String())
	}
	off := 0
	for off < len(data) {
		l := int(data[off])
		if l == 0 || off+1+l > len(data) {
			break
		}
		t := data[off+1]
		d := data[off+2 : off+1+l]
		switch {
		case (t == 0x08 || t == 0x09) && len(d) > 0:
			n := d
			if len(n) > bleNameMax {
				n = n[:bleNameMax]
			}
			// The firmware stores a C string: an embedded NUL ends it.
			if i := indexZero(n); i >= 0 {
				n = n[:i]
			}
			a.NameRaw = append([]byte(nil), n...)
			a.Name = SSIDStringN(n, bleNameMax)
			a.HasName = true
		case t == 0x02 || t == 0x03:
			for i := 0; i+1 < len(d); i += 2 {
				addUUID(binary.LittleEndian.Uint16(d[i:]))
			}
		case t == 0x06 || t == 0x07:
			for i := 0; i+15 < len(d); i += 16 {
				addUUID128(d[i : i+16])
			}
		case t == 0x21 && len(d) >= 16:
			addUUID128(d[:16])
		case t == 0x16 && len(d) >= 2:
			u := binary.LittleEndian.Uint16(d)
			addUUID(u)
			a.Decoded |= decodeService16(u, d[2:])
			if u == 0xFFFA && len(d) >= 3 && d[2] == 0x0D {
				a.HasRemoteID = true
			}
			if a.ServiceData == nil {
				a.ServiceData = map[uint16][]byte{}
			}
			a.ServiceData[u] = d[2:]
		case t == 0xFF && len(d) >= 2:
			a.CompanyID = binary.LittleEndian.Uint16(d)
			a.Decoded |= decodeManufacturer(a.CompanyID, d[2:])
			m := d[2:]
			a.MfgFull = m
			if len(m) > bleMfgDataMax {
				m = m[:bleMfgDataMax]
			}
			a.MfgData = m
			a.HasMfg = true
		case t == 0x0A && len(d) >= 1:
			v := int(int8(d[0]))
			a.TxPower = &v
		case t == 0x01 && len(d) >= 1:
			f := d[0]
			a.Flags = &f
		}
		off += l + 1
	}
	a.tagExtras()
	return a
}

func indexZero(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}

// decodeService16 ports ble_protocol_decode_service16.
func decodeService16(uuid uint16, d []byte) uint8 {
	switch uuid {
	case 0xFEAA:
		if (len(d) == 21 || len(d) == 22 || len(d) == 33 || len(d) == 34) && (d[0] == 0x40 || d[0] == 0x41) {
			return DecodedGoogleFindHub
		}
	case 0xFFFA:
		if len(d) == 27 && d[0] == 0x0D && d[2]>>4 <= 5 {
			return DecodedOpenDroneID
		}
	}
	return 0
}

// decodeManufacturer ports ble_protocol_decode_manufacturer.
func decodeManufacturer(company uint16, d []byte) uint8 {
	if company == 0x004C && len(d) == 27 && d[0] == 0x12 && d[1] == 0x19 {
		return DecodedAppleFindMy
	}
	return 0
}

// tagExtras adds server-side labels for well-known advertisement formats.
// These never feed surveillance scoring, which stays data-driven.
func (a *BLEAdvert) tagExtras() {
	tag := func(s string) {
		for _, t := range a.Tags {
			if t == s {
				return
			}
		}
		a.Tags = append(a.Tags, s)
	}
	if a.Decoded&DecodedAppleFindMy != 0 {
		tag("apple_findmy")
	}
	if a.Decoded&DecodedGoogleFindHub != 0 {
		tag("google_find_hub")
	}
	if a.HasMfg && a.CompanyID == 0x004C && len(a.MfgFull) >= 2 {
		switch a.MfgFull[0] {
		case 0x02:
			if a.MfgFull[1] == 0x15 && len(a.MfgFull) >= 23 {
				tag("ibeacon")
			}
		case 0x07:
			tag("apple_proximity_pairing") // AirPods and Beats
		case 0x10:
			tag("apple_nearby")
		case 0x0c:
			tag("apple_handoff")
		case 0x12:
			if a.Decoded&DecodedAppleFindMy == 0 {
				tag("apple_findmy_nearby") // Find My while near its owner
			}
		}
	}
	if a.HasMfg && a.CompanyID == 0x0006 {
		tag("microsoft_cdp")
	}
	if a.HasMfg && a.CompanyID == 0x0075 {
		tag("samsung")
	}
	for u, d := range a.ServiceData {
		switch u {
		case 0xFEAA:
			if len(d) >= 1 && d[0] <= 0x30 {
				tag("eddystone")
			}
		case 0xFD5A:
			tag("samsung_smarttag")
		case 0xFEED, 0xFEEC:
			tag("tile")
		case 0xFE33:
			tag("chipolo")
		case 0xFD44:
			tag("apple_findmy_accessory") // third-party Find My network accessory
		case 0xFCB2:
			tag("google_fast_pair")
		case 0xFE2C:
			tag("google_fast_pair")
		case 0xFFFA:
			a.RemoteID = append(a.RemoteID, decodeODIDServiceData(d)...)
		}
	}
	for _, u := range a.ServiceUUIDs {
		switch u {
		case 0xFEED, 0xFEEC:
			tag("tile")
		case 0xFD5A:
			tag("samsung_smarttag")
		}
	}
	if len(a.RemoteID) > 0 {
		tag("open_drone_id")
	}
}

// IsTrackerTag reports server-side tags that mark item trackers.
func IsTrackerTag(t string) bool {
	switch t {
	case "apple_findmy", "apple_findmy_nearby", "google_find_hub", "tile", "samsung_smarttag",
		"chipolo", "apple_findmy_accessory":
		return true
	}
	return false
}

// BLERandomKind classifies a random BLE address by its top two bits.
func BLERandomKind(m MAC) string {
	switch m[0] >> 6 {
	case 3:
		return "static"
	case 1:
		return "resolvable"
	case 0:
		return "non_resolvable"
	}
	return "reserved"
}
