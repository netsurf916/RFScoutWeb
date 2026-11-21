package analysis

import "encoding/binary"

// Radiotap is the subset of a Radiotap header the analyzer uses.
type Radiotap struct {
	FCS     bool // the 802.11 frame ends with a 4-byte FCS
	BadFCS  bool
	FreqMHz int
	Channel int
	Signal  *int // dBm
	Noise   *int // dBm
}

// size and alignment of the base-namespace fields, by presence bit.
var radiotapFields = [...]struct{ size, align int }{
	0: {8, 8}, 1: {1, 1}, 2: {1, 1}, 3: {4, 2}, 4: {2, 1}, 5: {1, 1}, 6: {1, 1},
	7: {2, 2}, 8: {2, 2}, 9: {2, 2}, 10: {1, 1}, 11: {1, 1}, 12: {1, 1}, 13: {1, 1},
	14: {2, 2}, 15: {2, 2}, 16: {1, 1}, 17: {1, 1}, 18: {8, 4}, 19: {3, 1}, 20: {8, 4},
	21: {12, 2}, 22: {12, 8},
}

// ParseRadiotap decodes the header at the start of pkt and returns the
// 802.11 frame that follows it, with any FCS removed.
func ParseRadiotap(pkt []byte) (Radiotap, []byte, bool) {
	var rt Radiotap
	if len(pkt) < 8 || pkt[0] != 0 {
		return rt, nil, false
	}
	hlen := int(binary.LittleEndian.Uint16(pkt[2:4]))
	if hlen < 8 || hlen > len(pkt) {
		return rt, nil, false
	}
	pos := 4
	var words []uint32
	for {
		if pos+4 > hlen {
			return rt, nil, false
		}
		w := binary.LittleEndian.Uint32(pkt[pos:])
		words = append(words, w)
		pos += 4
		if w&(1<<31) == 0 {
			break
		}
	}
	present := words[0]
	data := pos
fields:
	for bit := 0; bit < 29; bit++ {
		if present&(1<<bit) == 0 {
			continue
		}
		if bit >= len(radiotapFields) {
			break // unknown field size: stop, keeping what was decoded
		}
		f := radiotapFields[bit]
		if rem := data % f.align; rem != 0 {
			data += f.align - rem
		}
		if data+f.size > hlen {
			break fields
		}
		v := pkt[data : data+f.size]
		switch bit {
		case 1:
			rt.FCS = v[0]&0x10 != 0
			rt.BadFCS = v[0]&0x40 != 0
		case 3:
			rt.FreqMHz = int(binary.LittleEndian.Uint16(v))
			rt.Channel = FreqToChannel(rt.FreqMHz)
		case 5:
			s := int(int8(v[0]))
			rt.Signal = &s
		case 6:
			n := int(int8(v[0]))
			rt.Noise = &n
		}
		data += f.size
	}
	frame := pkt[hlen:]
	if rt.FCS {
		if len(frame) < 4 {
			return rt, nil, false
		}
		frame = frame[:len(frame)-4]
	}
	return rt, frame, true
}

// FreqToChannel maps a 2.4/5/6 GHz center frequency to its channel number.
func FreqToChannel(f int) int {
	switch {
	case f == 2484:
		return 14
	case f >= 2412 && f <= 2472:
		return (f - 2407) / 5
	case f >= 5000 && f < 5925:
		return (f - 5000) / 5
	case f >= 5955 && f <= 7115:
		return (f - 5950) / 5
	}
	return 0
}
