package ha

// ACoder implements Harri Hirvola's 16-bit arithmetic decoder (HA / ARHANGEL).
type ACoder struct {
	data []byte
	pos  int
	h    uint16
	l    uint16
	v    uint16
	gpat int16
}

func NewACoder(data []byte) *ACoder {
	ac := &ACoder{
		data: data,
		h:    0xffff,
		l:    0,
		gpat: 0,
	}
	b0 := ac.getByte()
	b1 := ac.getByte()
	ac.v = uint16((b0 << 8) | (b1 & 0xff))
	return ac
}

func (ac *ACoder) getByte() int16 {
	if ac.pos >= len(ac.data) {
		return -1
	}
	b := ac.data[ac.pos]
	ac.pos++
	return int16(b)
}

func (ac *ACoder) getBit() uint16 {
	ac.gpat <<= 1
	if (ac.gpat & 0xff) == 0 {
		ac.gpat = ac.getByte()
		if (ac.gpat & 0x100) != 0 {
			ac.gpat = 0x100
		} else {
			ac.gpat <<= 1
			ac.gpat |= 1
		}
	}
	return uint16((ac.gpat & 0x100) >> 8)
}

func (ac *ACoder) ThresholdVal(tot uint16) uint16 {
	if tot == 0 {
		return 0
	}
	r := uint32(ac.h-ac.l) + 1
	return uint16(((uint32(ac.v-ac.l)+1)*uint32(tot) - 1) / r)
}

func (ac *ACoder) In(low, high, tot uint16) {
	if tot == 0 {
		return
	}
	r := uint32(ac.h-ac.l) + 1
	ac.h = uint16(r*uint32(high)/uint32(tot)-1) + ac.l
	ac.l += uint16(r * uint32(low) / uint32(tot))

	for ((ac.h ^ ac.l) & 0x8000) == 0 {
		ac.l <<= 1
		ac.h = (ac.h << 1) | 1
		ac.v = (ac.v << 1) | ac.getBit()
	}
	for (ac.l&0x4000) != 0 && (ac.h&0x4000) == 0 {
		ac.l = (ac.l << 1) & 0x7fff
		ac.h = (ac.h << 1) | 0x8001
		ac.v = ((ac.v << 1) ^ 0x8000) | ac.getBit()
	}
}
