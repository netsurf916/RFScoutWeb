// Package analysis turns an archived RFScout Wardriving PCAPNG capture into
// per-device observations, surveillance cases and events.
//
// The first half of the package mirrors the firmware's own analytics as
// closely as practical, so a capture analyzed here reaches the same
// conclusions the device would have reached live: the 802.11 address and
// role rules of main/services/wireless/radio_monitor.c, the access point
// metadata decoder of wifi_ap_observation.c, the BLE advertisement
// normalizer of ble_monitor.c with the validators of
// ble_protocol_decoder.c, IEEE vendor lookup, and surveillance fact
// matching and case scoring (surveillance_database.c, surveillance.c).
//
// The rest goes further than an ESP32 can: full Open Drone ID decoding,
// probe request network lists and fingerprints, hidden SSID recovery,
// EAPOL handshake and PMKID detection, deauthentication floods, evil twin
// and karma access points, and the receiver's GPS track.
package analysis

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

const (
	blockSHB = 0x0A0D0D0A
	blockIDB = 0x00000001
	blockEPB = 0x00000006
	blockSPB = 0x00000003

	LinkTypeRadiotap = 127 // IEEE 802.11 + Radiotap
	LinkTypeHCIH4    = 201 // Bluetooth HCI H4 with 4-byte direction pseudo-header

	optEndOfOpt   = 0
	optComment    = 1
	optIfTSResol  = 9
	optIfTSOffset = 14
	optCustomBin  = 2989

	maxBlockLen = 16 << 20
)

// Packet is one Enhanced Packet Block.
type Packet struct {
	LinkType uint16
	// Time is the packet's timestamp. When the section is marked
	// relative-only (no valid clock at capture start), Relative is true and
	// Time counts from the Unix epoch as a duration since capture start.
	Time     time.Time
	Relative bool
	HasGPS   bool
	Lat, Lon float64
	Data     []byte // valid until the next call to Next
}

type iface struct {
	linkType uint16
	// timestamp ticks per second, and the if_tsoffset in seconds
	unitsPerSec float64
	offsetSec   int64
}

// Reader streams packets out of a PCAPNG file without holding it in memory.
type Reader struct {
	r        *bufio.Reader
	order    binary.ByteOrder
	ifaces   []iface
	relative bool
	buf      []byte
	started  bool

	Sections  int
	Blocks    int
	Truncated bool // the file ended inside a block (a capture cut short)
}

// NewReader returns a Reader over r. The first block must be a Section
// Header Block.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: bufio.NewReaderSize(r, 1<<20)}
}

// ErrNotPCAPNG is returned when the stream does not start with a Section
// Header Block.
var ErrNotPCAPNG = errors.New("not a PCAPNG file (missing Section Header Block)")

// Sniff reports whether head (the first 12 or more bytes of a file) looks
// like PCAPNG.
func Sniff(head []byte) error {
	if len(head) < 12 || binary.BigEndian.Uint32(head) != blockSHB {
		return ErrNotPCAPNG
	}
	switch binary.LittleEndian.Uint32(head[8:12]) {
	case 0x1A2B3C4D, 0x4D3C2B1A:
		return nil
	}
	return fmt.Errorf("unrecognized PCAPNG byte-order magic")
}

// Next returns the next packet, or io.EOF.
func (rd *Reader) Next() (*Packet, error) {
	for {
		var hdr [8]byte
		if _, err := io.ReadFull(rd.r, hdr[:]); err != nil {
			if err == io.ErrUnexpectedEOF {
				rd.Truncated = true
				return nil, io.EOF
			}
			if err == io.EOF && !rd.started {
				return nil, ErrNotPCAPNG
			}
			return nil, err
		}
		if binary.BigEndian.Uint32(hdr[:4]) == blockSHB {
			magic, err := rd.r.Peek(4)
			if err != nil {
				rd.Truncated = true
				return nil, io.EOF
			}
			switch binary.LittleEndian.Uint32(magic) {
			case 0x1A2B3C4D:
				rd.order = binary.LittleEndian
			case 0x4D3C2B1A:
				rd.order = binary.BigEndian
			default:
				return nil, fmt.Errorf("unrecognized PCAPNG byte-order magic")
			}
		} else if !rd.started {
			return nil, ErrNotPCAPNG
		}
		rd.started = true
		blockType := rd.order.Uint32(hdr[:4])
		blockLen := rd.order.Uint32(hdr[4:8])
		if blockLen < 12 || blockLen > maxBlockLen || blockLen%4 != 0 {
			return nil, fmt.Errorf("corrupt block length %d", blockLen)
		}
		n := int(blockLen) - 8
		if cap(rd.buf) < n {
			rd.buf = make([]byte, n)
		}
		rest := rd.buf[:n]
		if _, err := io.ReadFull(rd.r, rest); err != nil {
			rd.Truncated = true
			return nil, io.EOF
		}
		body := rest[:n-4]
		rd.Blocks++

		switch blockType {
		case blockSHB:
			rd.Sections++
			rd.ifaces = rd.ifaces[:0]
			rd.relative = false
			if len(body) >= 16 {
				for _, o := range walkOptions(body[16:], rd.order) {
					if o.code == optComment && strings.Contains(strings.ToLower(string(o.value)), "relative") {
						rd.relative = true
					}
				}
			}
		case blockIDB:
			if len(body) >= 8 {
				ifc := iface{linkType: rd.order.Uint16(body[0:2]), unitsPerSec: 1e6}
				for _, o := range walkOptions(body[8:], rd.order) {
					switch {
					case o.code == optIfTSResol && len(o.value) >= 1:
						v := o.value[0]
						if v&0x80 != 0 {
							ifc.unitsPerSec = math.Pow(2, float64(v&0x7F))
						} else {
							ifc.unitsPerSec = math.Pow(10, float64(v))
						}
					case o.code == optIfTSOffset && len(o.value) >= 8:
						ifc.offsetSec = int64(rd.order.Uint64(o.value))
					}
				}
				rd.ifaces = append(rd.ifaces, ifc)
			}
		case blockEPB:
			if p, ok := rd.parseEPB(body); ok {
				return p, nil
			}
		}
	}
}

func (rd *Reader) parseEPB(body []byte) (*Packet, bool) {
	if len(body) < 20 {
		return nil, false
	}
	id := rd.order.Uint32(body[0:4])
	if int(id) >= len(rd.ifaces) {
		return nil, false
	}
	ifc := rd.ifaces[id]
	ts := uint64(rd.order.Uint32(body[4:8]))<<32 | uint64(rd.order.Uint32(body[8:12]))
	capLen := int(rd.order.Uint32(body[12:16]))
	if capLen > len(body)-20 {
		return nil, false
	}
	p := &Packet{LinkType: ifc.linkType, Data: body[20 : 20+capLen], Relative: rd.relative}
	sec := float64(ts) / ifc.unitsPerSec
	whole := math.Floor(sec)
	p.Time = time.Unix(int64(whole)+ifc.offsetSec, int64((sec-whole)*1e9)).UTC()
	optStart := 20 + (capLen+3)&^3
	if optStart < len(body) {
		p.Lat, p.Lon, p.HasGPS = parseKismetGPS(body[optStart:], rd.order)
	}
	return p, true
}

type option struct {
	code  uint16
	value []byte
}

func walkOptions(data []byte, order binary.ByteOrder) []option {
	var out []option
	pos := 0
	for pos+4 <= len(data) {
		code := order.Uint16(data[pos:])
		length := int(order.Uint16(data[pos+2:]))
		if code == optEndOfOpt {
			break
		}
		end := pos + 4 + length
		if end > len(data) {
			break
		}
		out = append(out, option{code: code, value: data[pos+4 : end]})
		pos += 4 + (length+3)&^3
	}
	return out
}

// Kismet GPS custom option (code 2989, PEN 55922): magic 'G', version,
// length, presence bitmask, then one u32 per present field in bit order.
// RFScout writes only longitude (bit 1) and latitude (bit 2).
func parseKismetGPS(opts []byte, order binary.ByteOrder) (lat, lon float64, ok bool) {
	for _, o := range walkOptions(opts, order) {
		v := o.value
		if o.code != optCustomBin || len(v) < 12 || order.Uint32(v[0:4]) != 55922 || v[4] != 'G' {
			continue
		}
		presence := order.Uint32(v[8:12])
		pos := 12
		var gotLat, gotLon bool
		for bit := uint(1); bit <= 11; bit++ {
			if bit == 9 || presence&(1<<bit) == 0 { // bit 9 is undefined
				continue
			}
			if pos+4 > len(v) {
				break
			}
			raw := order.Uint32(v[pos:])
			switch bit {
			case 1:
				lon, gotLon = (float64(raw)-1_800_000_000)/1e7, true
			case 2:
				lat, gotLat = (float64(raw)-1_800_000_000)/1e7, true
			}
			pos += 4
		}
		if gotLat && gotLon && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 {
			return lat, lon, true
		}
	}
	return 0, 0, false
}
