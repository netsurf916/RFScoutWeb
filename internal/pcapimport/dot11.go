package pcapimport

const (
	dot11TypeManagement   = 0
	dot11SubtypeBeacon    = 8
	dot11SubtypeProbeResp = 5

	dot11HeaderLen      = 24 // frame control + duration + 3 addresses + seq ctrl
	dot11FixedFieldsLen = 12 // timestamp(8) + beacon interval(2) + capability info(2)
)

// parseDot11ManagementFrame recognizes a Beacon or Probe Response frame
// and returns the BSSID (transmitter address) and advertised SSID, if
// any. Hidden/zero-length SSIDs return an empty string with ok=true: the
// BSSID itself is still a sighting worth keeping.
func parseDot11ManagementFrame(frame []byte) (bssid, ssid string, ok bool) {
	if len(frame) < dot11HeaderLen+dot11FixedFieldsLen {
		return "", "", false
	}

	fc0 := frame[0]
	frameType := (fc0 >> 2) & 0x3
	subtype := (fc0 >> 4) & 0xF
	if frameType != dot11TypeManagement || (subtype != dot11SubtypeBeacon && subtype != dot11SubtypeProbeResp) {
		return "", "", false
	}

	addr2 := frame[10:16] // transmitter address = BSSID for Beacon/Probe Response
	bssid = formatMAC(addr2)

	pos := dot11HeaderLen + dot11FixedFieldsLen
	for pos+2 <= len(frame) {
		id := frame[pos]
		length := int(frame[pos+1])
		if pos+2+length > len(frame) {
			break // truncated tag; stop without failing the whole frame
		}
		if id == 0 { // SSID element
			ssid = sanitizeSSID(frame[pos+2 : pos+2+length])
			return bssid, ssid, true
		}
		pos += 2 + length
	}
	return bssid, "", true
}

func formatMAC(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 17)
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hex[c>>4], hex[c&0xF])
	}
	return string(out)
}

// sanitizeSSID replaces invalid UTF-8 so an arbitrary (possibly
// malicious) over-the-air SSID can never break JSON/HTML downstream.
func sanitizeSSID(b []byte) string {
	if len(b) > 32 { // 802.11 SSIDs are at most 32 bytes
		b = b[:32]
	}
	out := make([]rune, 0, len(b))
	for _, r := range string(b) {
		if r == '�' {
			out = append(out, '?')
			continue
		}
		out = append(out, r)
	}
	return string(out)
}
