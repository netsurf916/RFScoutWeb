// Package pcapimport extracts Wi-Fi AP sightings (BSSID, SSID, RSSI, and
// GPS position when present) from a RFScout Wardriving PCAPNG capture.
//
// This is deliberately not a general-purpose PCAPNG/Radiotap/802.11
// parser. It targets exactly what RFScout's own Wardriving app writes
// (see docs/apps/Wardriving.md in the RFScout firmware repo): a
// synthesized Radiotap header carrying only channel/frequency and
// antenna-signal RSSI, and an optional Kismet-compatible GPS custom
// option (code 2989, enterprise number 55922) with just longitude and
// latitude. A capture from other tools, or one using Radiotap fields
// this package doesn't know about, may yield partial or no results
// rather than an error - unsupported interfaces, frame types, and
// Radiotap presence bits are skipped, not fatal.
//
// It does not run RFScout's own surveillance fact-matching: extracted
// sightings never carry a classification. That evidence only exists
// from the live on-device classifier, not from a raw capture after the
// fact.
package pcapimport

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Sighting is one Beacon/Probe-Response observation extracted from the
// capture.
type Sighting struct {
	BSSID string
	SSID  string
	RSSI  *int
	Lat   *float64
	Lon   *float64
	UTC   *int64 // unix seconds; nil if absent or the capture is marked relative-only
}

// Stats summarizes what Extract walked through, for reporting back to
// whoever uploaded the capture.
type Stats struct {
	Blocks             int
	WiFiInterfaces     int
	EnhancedPackets    int
	WiFiPackets        int
	ManagementFrames   int
	BeaconOrProbeResp  int
	SightingsExtracted int
	RelativeTimestamps bool
}

const (
	blockTypeSectionHeader = 0x0A0D0D0A
	blockTypeIDB           = 0x00000001
	blockTypeEPB           = 0x00000006

	linkTypeIEEE80211Radiotap = 127

	optEndOfOpt   = 0
	optComment    = 1
	optIfTSResol  = 9
	optCustomBin1 = 2989 // "do not copy" binary custom option, PEN-prefixed
)

type ifaceInfo struct {
	linkType uint16
	tsResolS float64 // seconds per timestamp tick
}

// Extract parses a full PCAPNG byte stream and returns every AP sighting
// it could identify.
func Extract(data []byte) ([]Sighting, Stats, error) {
	var stats Stats

	if len(data) < 12 {
		return nil, stats, fmt.Errorf("too short to be a PCAPNG file")
	}

	order, err := detectByteOrder(data)
	if err != nil {
		return nil, stats, err
	}

	interfaces := map[uint32]ifaceInfo{}
	var sightings []Sighting
	relativeTimestamps := false

	offset := 0
	for offset+8 <= len(data) {
		blockType := order.Uint32(data[offset:])
		blockLen := order.Uint32(data[offset+4:])
		if blockLen < 12 || offset+int(blockLen) > len(data) {
			break // truncated or corrupt; stop rather than misreading
		}
		body := data[offset+8 : offset+int(blockLen)-4]
		stats.Blocks++

		switch blockType {
		case blockTypeSectionHeader:
			if sectionHasRelativeTimestampComment(body, order) {
				relativeTimestamps = true
			}
		case blockTypeIDB:
			if len(body) >= 8 {
				idx := uint32(len(interfaces))
				linkType := order.Uint16(body[0:2])
				tsResol := parseTSResol(body[8:], order)
				interfaces[idx] = ifaceInfo{linkType: linkType, tsResolS: tsResol}
				if linkType == linkTypeIEEE80211Radiotap {
					stats.WiFiInterfaces++
				}
			}
		case blockTypeEPB:
			stats.EnhancedPackets++
			s, ok := parseEPB(body, order, interfaces, &stats)
			if ok {
				if relativeTimestamps {
					s.UTC = nil
				}
				sightings = append(sightings, s)
			}
		}

		offset += int(blockLen)
	}

	stats.SightingsExtracted = len(sightings)
	stats.RelativeTimestamps = relativeTimestamps
	return sightings, stats, nil
}

func detectByteOrder(data []byte) (binary.ByteOrder, error) {
	if binary.BigEndian.Uint32(data[0:4]) != blockTypeSectionHeader {
		return nil, fmt.Errorf("not a PCAPNG file (missing Section Header Block)")
	}
	if len(data) < 12 {
		return nil, fmt.Errorf("truncated Section Header Block")
	}
	magic := binary.LittleEndian.Uint32(data[8:12])
	switch magic {
	case 0x1A2B3C4D:
		return binary.LittleEndian, nil
	case 0x4D3C2B1A: // big-endian file: the LE read above sees the swapped magic
		return binary.BigEndian, nil
	default:
		return nil, fmt.Errorf("unrecognized PCAPNG byte-order magic")
	}
}

// sectionHasRelativeTimestampComment looks for an opt_comment in the
// Section Header Block mentioning relative-only timestamps, which
// RFScout's Wardriving app writes when it had no valid system clock at
// capture start (see docs/apps/Wardriving.md "GPS readiness and capture
// timing").
func sectionHasRelativeTimestampComment(body []byte, order binary.ByteOrder) bool {
	if len(body) < 16 {
		return false
	}
	for _, opt := range walkOptions(body[16:], order) {
		if opt.code == optComment && strings.Contains(strings.ToLower(string(opt.value)), "relative") {
			return true
		}
	}
	return false
}

func parseTSResol(options []byte, order binary.ByteOrder) float64 {
	for _, opt := range walkOptions(options, order) {
		if opt.code == optIfTSResol && len(opt.value) >= 1 {
			v := opt.value[0]
			if v&0x80 != 0 {
				return 1.0 / pow2(int(v&0x7F))
			}
			return 1.0 / pow10(int(v))
		}
	}
	return 1e-6 // PCAPNG default: microsecond resolution
}

func pow10(n int) float64 {
	r := 1.0
	for i := 0; i < n; i++ {
		r *= 10
	}
	return r
}

func pow2(n int) float64 {
	r := 1.0
	for i := 0; i < n; i++ {
		r *= 2
	}
	return r
}

type option struct {
	code  uint16
	value []byte
}

// walkOptions reads a PCAPNG option TLV list until opt_endofopt or the
// buffer is exhausted.
func walkOptions(data []byte, order binary.ByteOrder) []option {
	var out []option
	pos := 0
	for pos+4 <= len(data) {
		code := order.Uint16(data[pos:])
		length := int(order.Uint16(data[pos+2:]))
		if code == optEndOfOpt {
			break
		}
		valStart := pos + 4
		valEnd := valStart + length
		if valEnd > len(data) {
			break
		}
		out = append(out, option{code: code, value: data[valStart:valEnd]})
		// Options are padded to a 4-byte boundary.
		pos = valStart + ((length + 3) &^ 3)
	}
	return out
}

func parseEPB(body []byte, order binary.ByteOrder, interfaces map[uint32]ifaceInfo, stats *Stats) (Sighting, bool) {
	if len(body) < 20 {
		return Sighting{}, false
	}
	ifaceID := order.Uint32(body[0:4])
	tsHigh := order.Uint32(body[4:8])
	tsLow := order.Uint32(body[8:12])
	capturedLen := order.Uint32(body[12:16])
	if int(capturedLen) > len(body)-20 {
		return Sighting{}, false // truncated packet
	}
	packet := body[20 : 20+int(capturedLen)]
	optStart := 20 + int((capturedLen+3)&^3)

	iface, ok := interfaces[ifaceID]
	if !ok || iface.linkType != linkTypeIEEE80211Radiotap {
		return Sighting{}, false
	}
	stats.WiFiPackets++

	rssi, dot11Offset, ok := parseRadiotap(packet)
	if !ok {
		return Sighting{}, false
	}
	bssid, ssid, ok := parseDot11ManagementFrame(packet[dot11Offset:])
	if !ok {
		return Sighting{}, false
	}
	stats.BeaconOrProbeResp++

	s := Sighting{BSSID: bssid, SSID: ssid, RSSI: rssi}

	if optStart < len(body) {
		if lat, lon, ok := parseKismetGPSOption(body[optStart:], order); ok {
			s.Lat, s.Lon = &lat, &lon
		}
	}

	ts := uint64(tsHigh)<<32 | uint64(tsLow)
	utc := int64(float64(ts) * iface.tsResolS)
	s.UTC = &utc

	return s, true
}
