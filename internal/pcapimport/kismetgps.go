package pcapimport

import "encoding/binary"

// Kismet's pcapng GPS custom-option layout (option code 2989, enterprise
// number 55922): https://www.kismetwireless.net/docs/dev/pcapng_gps/
//
//	offset 0  (4 bytes): private enterprise number (55922)
//	offset 4  (1 byte):  magic 'G' (0x47)
//	offset 5  (1 byte):  version (0x01)
//	offset 6  (2 bytes): declared length of the GPS data that follows
//	offset 8  (4 bytes): field-presence bitmask
//	offset 12 (variable): one 4-byte value per set bit, in ascending bit order
//
// RFScout's own Wardriving app only ever sets the longitude/latitude
// bits (see docs/apps/Wardriving.md: "Only latitude and longitude are
// serialized"), but this walks every defined bit so a presence mask
// carrying other fields still stays correctly aligned.
const (
	kismetPEN      = 55922
	kismetGPSMagic = 0x47

	bitLongitude     = 0x2
	bitLatitude      = 0x4
	bitAltitude      = 0x8
	bitAltitudeG     = 0x10
	bitGPSTime       = 0x20
	bitGPSFracTime   = 0x40
	bitEPH           = 0x80
	bitEPV           = 0x100
	bitTimestampHigh = 0x400
	bitTimestampLow  = 0x800
)

// kismetFieldBitsAscending lists every defined field bit in the order
// they appear in the data section when present.
var kismetFieldBitsAscending = []uint32{
	bitLongitude, bitLatitude, bitAltitude, bitAltitudeG,
	bitGPSTime, bitGPSFracTime, bitEPH, bitEPV,
	bitTimestampHigh, bitTimestampLow,
}

// parseKismetGPSOption scans an Enhanced Packet Block's option list for
// the Kismet GPS custom option and decodes longitude/latitude from it.
func parseKismetGPSOption(optionsData []byte, order binary.ByteOrder) (lat, lon float64, ok bool) {
	for _, opt := range walkOptions(optionsData, order) {
		if opt.code != optCustomBin1 || len(opt.value) < 12 {
			continue
		}
		v := opt.value
		if order.Uint32(v[0:4]) != kismetPEN || v[4] != kismetGPSMagic {
			continue
		}
		presence := order.Uint32(v[8:12])

		pos := 12
		var gotLon, gotLat bool
		for _, bit := range kismetFieldBitsAscending {
			if presence&bit == 0 {
				continue
			}
			if pos+4 > len(v) {
				break // truncated option value; stop without guessing
			}
			raw := order.Uint32(v[pos : pos+4])
			switch bit {
			case bitLongitude:
				lon = decodeFixed3_7(raw)
				gotLon = true
			case bitLatitude:
				lat = decodeFixed3_7(raw)
				gotLat = true
			}
			pos += 4
		}
		if gotLon && gotLat {
			return lat, lon, true
		}
	}
	return 0, 0, false
}

// decodeFixed3_7 decodes a Kismet "fixed3_7" value: (degrees + 180) * 1e7.
func decodeFixed3_7(raw uint32) float64 {
	return (float64(raw) - 1_800_000_000) / 1e7
}
