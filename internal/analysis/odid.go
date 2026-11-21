package analysis

import (
	"encoding/binary"
	"strings"
	"time"
)

// RemoteIDMessage is one decoded ASTM F3411 Open Drone ID message. Only the
// fields of its own message type are set.
type RemoteIDMessage struct {
	Type int `json:"type"` // 0 basic ID, 1 location, 3 self ID, 4 system, 5 operator ID

	IDType string `json:"id_type,omitempty"`
	UAType string `json:"ua_type,omitempty"`
	UASID  string `json:"uas_id,omitempty"`

	Status       string   `json:"status,omitempty"`
	Lat          *float64 `json:"lat,omitempty"`
	Lon          *float64 `json:"lon,omitempty"`
	AltGeoM      *float64 `json:"alt_geo_m,omitempty"`
	AltBaroM     *float64 `json:"alt_baro_m,omitempty"`
	HeightM      *float64 `json:"height_m,omitempty"`
	SpeedMS      *float64 `json:"speed_ms,omitempty"`
	VertSpeedMS  *float64 `json:"vert_speed_ms,omitempty"`
	DirectionDeg *int     `json:"direction_deg,omitempty"`

	SelfID string `json:"self_id,omitempty"`

	OperatorLat   *float64   `json:"operator_lat,omitempty"`
	OperatorLon   *float64   `json:"operator_lon,omitempty"`
	OperatorAltM  *float64   `json:"operator_alt_m,omitempty"`
	OperatorLocTy string     `json:"operator_location_type,omitempty"`
	SystemTime    *time.Time `json:"system_time,omitempty"`

	OperatorID string `json:"operator_id,omitempty"`
}

var odidIDTypes = []string{"none", "serial_number", "caa_registration", "utm_assigned", "specific_session"}
var odidUATypes = []string{"none", "aeroplane", "multirotor", "gyroplane", "hybrid_lift", "ornithopter",
	"glider", "kite", "free_balloon", "captive_balloon", "airship", "parachute", "rocket", "tethered", "ground_obstacle", "other"}
var odidStatus = []string{"undeclared", "ground", "airborne", "emergency", "remote_id_failure"}

func pick(list []string, i int) string {
	if i >= 0 && i < len(list) {
		return list[i]
	}
	return ""
}

// decodeODIDServiceData decodes BLE service data for UUID 0xFFFA (after the
// UUID): application code 0x0D, a counter, then one message or a pack.
func decodeODIDServiceData(d []byte) []RemoteIDMessage {
	if len(d) < 2+25 || d[0] != 0x0D {
		return nil
	}
	return decodeODIDMessages(d[2:])
}

// decodeODIDWiFi decodes the payload of the Wi-Fi beacon vendor IE
// (OUI FA:0B:BC, type 0x0D, already stripped): a counter then a pack.
func decodeODIDWiFi(d []byte) []RemoteIDMessage {
	if len(d) < 1+3 {
		return nil
	}
	return decodeODIDMessages(d[1:])
}

func decodeODIDMessages(b []byte) []RemoteIDMessage {
	if len(b) < 25 {
		return nil
	}
	if b[0]>>4 == 0xF { // message pack
		if len(b) < 3 || b[1] != 25 {
			return nil
		}
		n := int(b[2])
		var out []RemoteIDMessage
		for i := 0; i < n && 3+(i+1)*25 <= len(b); i++ {
			if m, ok := decodeODIDMessage(b[3+i*25 : 3+(i+1)*25]); ok {
				out = append(out, m)
			}
		}
		return out
	}
	if m, ok := decodeODIDMessage(b[:25]); ok {
		return []RemoteIDMessage{m}
	}
	return nil
}

func odidString(b []byte) string {
	if i := indexZero(b); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(SSIDStringN(b, len(b)))
}

func f64(v float64) *float64 { return &v }

func odidLatLon(b []byte) (*float64, *float64) {
	lat := float64(int32(binary.LittleEndian.Uint32(b))) * 1e-7
	lon := float64(int32(binary.LittleEndian.Uint32(b[4:]))) * 1e-7
	if (lat == 0 && lon == 0) || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return nil, nil
	}
	return &lat, &lon
}

func odidAlt(b []byte) *float64 {
	v := binary.LittleEndian.Uint16(b)
	if v == 0 {
		return nil // "invalid / no value"
	}
	return f64(float64(v)*0.5 - 1000)
}

func decodeODIDMessage(m []byte) (RemoteIDMessage, bool) {
	r := RemoteIDMessage{Type: int(m[0] >> 4)}
	switch r.Type {
	case 0:
		r.IDType = pick(odidIDTypes, int(m[1]>>4))
		r.UAType = pick(odidUATypes, int(m[1]&0xF))
		r.UASID = odidString(m[2:22])
	case 1:
		flags := m[1]
		r.Status = pick(odidStatus, int(flags>>4))
		dir := int(m[2])
		if flags&0x02 != 0 {
			dir += 180
		}
		if dir <= 360 {
			r.DirectionDeg = &dir
		}
		sp := float64(m[3]) * 0.25
		if flags&0x01 != 0 {
			sp = float64(m[3])*0.75 + 255*0.25
		}
		if m[3] != 255 {
			r.SpeedMS = &sp
		}
		vs := float64(int8(m[4])) * 0.5
		if int8(m[4]) != 63*2 {
			r.VertSpeedMS = &vs
		}
		r.Lat, r.Lon = odidLatLon(m[5:13])
		r.AltBaroM = odidAlt(m[13:15])
		r.AltGeoM = odidAlt(m[15:17])
		r.HeightM = odidAlt(m[17:19])
	case 3:
		r.SelfID = odidString(m[2:25])
	case 4:
		switch m[1] & 0x3 {
		case 0:
			r.OperatorLocTy = "takeoff"
		case 1:
			r.OperatorLocTy = "live_gnss"
		case 2:
			r.OperatorLocTy = "fixed"
		}
		r.OperatorLat, r.OperatorLon = odidLatLon(m[2:10])
		r.OperatorAltM = odidAlt(m[18:20])
		if ts := binary.LittleEndian.Uint32(m[20:24]); ts != 0 {
			t := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(ts) * time.Second)
			r.SystemTime = &t
		}
	case 5:
		r.OperatorID = odidString(m[2:22])
	case 2:
		return r, false // authentication pages carry nothing to show
	default:
		return r, false
	}
	return r, true
}
