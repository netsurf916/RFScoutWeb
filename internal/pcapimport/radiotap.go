package pcapimport

import "encoding/binary"

// Radiotap header fields are always little-endian, independent of the
// capture file's own byte order (per the Radiotap spec).
var radiotapOrder = binary.LittleEndian

// radiotapFieldSize gives (size, align) for the base-namespace presence
// bits this package understands, in bit order. It only needs to be
// correct through bit 5 (Antenna signal) - see parseRadiotap.
var radiotapFieldSize = map[uint]struct{ size, align int }{
	0: {8, 8}, // TSFT
	1: {1, 1}, // Flags
	2: {1, 1}, // Rate
	3: {4, 2}, // Channel (freq u16 + flags u16)
	4: {2, 2}, // FHSS
	5: {1, 1}, // Antenna signal (signed dBm)
}

// parseRadiotap reads a Radiotap header from the start of packet and
// returns the antenna-signal RSSI (if present) and the byte offset where
// the following 802.11 frame begins. It only walks far enough to resolve
// the Antenna Signal field (bit 5); anything else in the header is
// ignored. ok is false if the header is malformed or doesn't carry an
// antenna signal.
func parseRadiotap(packet []byte) (rssi *int, dot11Offset int, ok bool) {
	if len(packet) < 8 {
		return nil, 0, false
	}
	headerLen := int(radiotapOrder.Uint16(packet[2:4]))
	if headerLen < 8 || headerLen > len(packet) {
		return nil, 0, false
	}

	pos := 4
	var presence []uint32
	for {
		if pos+4 > headerLen {
			return nil, 0, false
		}
		word := radiotapOrder.Uint32(packet[pos:])
		presence = append(presence, word)
		pos += 4
		if word&0x80000000 == 0 {
			break
		}
	}
	word0 := presence[0]

	dataPos := pos
	var signal *int
	for bit := uint(0); bit <= 5; bit++ {
		if word0&(1<<bit) == 0 {
			continue
		}
		field, known := radiotapFieldSize[bit]
		if !known {
			// Shouldn't happen for bits 0-5, but stay defensive rather
			// than mis-align the rest of the header.
			return nil, 0, false
		}
		if field.align > 1 && dataPos%field.align != 0 {
			dataPos += field.align - dataPos%field.align
		}
		if dataPos+field.size > headerLen || dataPos+field.size > len(packet) {
			return nil, 0, false
		}
		if bit == 5 {
			v := int(int8(packet[dataPos])) // antenna signal is signed dBm
			signal = &v
		}
		dataPos += field.size
	}

	return signal, headerLen, true
}
